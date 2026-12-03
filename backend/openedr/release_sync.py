"""Agent release importer: ``python -m openedr.release_sync [--once]`` (docs/features/agent-releases.md).

The agent's CI publishes, per release, ``payload-<version>-<arch>.tar.gz`` (the ``release/sign.sh``
payload), the AV content packs ``av-content-<channel>-<sequence>.savc``, ``release.json``
(``{"v":1, "version", "channel", "commit", "published_at", "assets":[{"name", "kind", "arch", "sha256",
"size", …}]}``) and ``release.json.sig`` (raw Ed25519 over the exact ``release.json`` bytes, the same
release key as the payload manifests). An asset's ``kind`` is ``agent_payload`` (name
``payload-<version>-<arch>.tar.gz``) or ``av_content`` (``arch: "any"`` plus ``channel``, ``sequence``
and ``min_engine``; read from those fields, never from the name, openedr/av_content.py); other assets
are ignored. An ``av_content`` asset that breaks the contract is refused alone and never stops the
release's payloads.

Windows (contract C1): ``payload-<version>-windows-x86_64.tar.gz`` (``kind: agent_payload``, ``arch``
``windows-x86_64``, ``os`` ``windows``) is imported like a Linux payload, as its own target (kept for the
future Windows updates); the MSI hosts install from, ``OpenEDRAgent-<version>-windows-x86_64.msi``
(``kind: windows_msi``, contract C2), is attached to the Windows release of the same version once that one is
stored (sha256 and size from the signed release.json, ``agent_release.check_msi``). The agent's CI may attach the
Windows assets to a release after its Linux ones and re-sign ``release.json``: every asset is imported on its own,
keyed by its signed SHA-256 and (version, target), so the Linux payloads already stored are skipped and the
Windows ones are imported on the next run. A Windows entry that breaks the contract is refused alone and never
stops the Linux payloads of the same release. This service pulls them from ONE source:

* GitHub Releases (``OPENEDR_AGENT_RELEASE_GITHUB_REPO`` + a fine-grained, read-only token): assets are
  downloaded through the API (``Accept: application/octet-stream``), which redirects to another host;
  the token is sent to the API origin only, never across a redirect to another origin;
* or an HTTPS index (``OPENEDR_AGENT_RELEASE_INDEX_URL``): a JSON list of ``release.json`` URLs; the
  signature is ``<url>.sig`` and the payloads sit next to it. Every entry must be on the index's own
  origin (scheme, host, port) and carry no credentials; others are refused. The bearer is sent to the index
  origin only: for a track of the SEGARK distribution server (``.../v1/<agent|content>-<stable|beta>/index.json``)
  it is ALWAYS the credential stored in the console (Administração › Licença: the license, else a maintenance
  credential for its stable tracks) and ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` is ignored with a warning; a
  third-party index gets that optional operator token (``licensing.import_authorization``).

Nothing from the source is trusted before it is verified: ``release.json`` must verify with a TRUSTED release
key (openedr/release_keys.py): the roots of ``OPENEDR_AGENT_RELEASE_PUBLIC_KEYS``, plus the keys learned through a
signed rotation chain (``release-key-chain.json``, read by name before the release.json a new key signed) or the
``release-keyring.json`` of a verified release, minus the revoked ones. A release.json signed by a revoked key is
refused, and the releases already stored that a revoked key signed are withdrawn. Keyrings apply in ascending
signed version, before any payload of the run is imported, so a revocation learned in a run holds for every
release of that run (docs/features/release-key-rotation.md). The GPL source of a release (``kind: gpl_source``)
is stored with its payloads and served at ``/pkg/gpl/<name>``; a stable release.json listing a payload already
stored from a beta one promotes that row to ``stable`` (never back). Each payload must have the size and SHA-256
that the signed ``release.json`` gives, pass ``agent_release.verify_payload`` (the same check as an upload) and
carry the version and architecture of its asset name. Ordering (which releases to import, ``_KEEP``, and later
the selection) uses the signed version only, never the source's order, flags or dates. A refused
release is recorded in the sync status and audited, and is never stored.

One instance runs at a time: each run takes a lease on the ``agent_release_sync`` row (``LEASE_S``),
renewed about once a minute while a payload downloads and after each asset, and checked in the same
transaction that stores a release. An instance that finds the lease held by another stops with
``LEASE_HELD`` and stores nothing more. Each payload download has a total deadline
(``OPENEDR_AGENT_RELEASE_DOWNLOAD_TIMEOUT_S``). The console's "Sincronizar agora" sets ``requested_at``;
the loop polls for it.
"""

import argparse
import contextlib
import hashlib
import json
import logging
import os
import re
import signal
import socket
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import IO, Any
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from openedr import agent_release, agent_updates, audit, av_content, content_rings, licensing, release_keys
from openedr.agent_release import (
    HEX64,
    MAX_MSI_BYTES,
    TARGETS,
    VERSION_RE,
    WINDOWS_TARGETS,
    ReleaseError,
    VerifiedRelease,
    check_msi,
    gpl_stored_name,
    msi_stored_name,
    release_dir,
    stored_name,
    target_os,
    verify_payload,
    version_key,
)
from openedr.db import session_scope
from openedr.install_links import selections
from openedr.logs import configure_logging, log_event, quiet_http_clients
from openedr.models import (
    AgentRelease,
    AgentReleaseGplSource,
    AgentReleaseSync,
    AuditEvent,
    AvContentPack,
    ReleaseTrackStamp,
)
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso, to_utc, utc_now
from openedr.updates import package_dir

logger = logging.getLogger("openedr.release_sync")

# Lazy version: ``payload-4.0.0-windows-x86_64.tar.gz`` is 4.0.0 of windows-x86_64, never "4.0.0-windows" of x86_64.
ASSET_RE = re.compile(r"^payload-(?P<version>[A-Za-z0-9.+_-]{1,64}?)-(?P<arch>x86_64|aarch64|windows-x86_64)\.tar\.gz$")
MSI_RE = re.compile(r"^OpenEDRAgent-(?P<version>[A-Za-z0-9.+_-]{1,64}?)-(?P<arch>windows-x86_64)\.msi$")
MSI_KIND = "windows_msi"
GPL_KIND = "gpl_source"
GPL_RE = re.compile(r"^ebpf-gpl-sources-(?P<version>[A-Za-z0-9.+_-]{1,64})\.tar\.gz$")
GPL_ACTION = "agent_release.gpl_import"
TRUST_ACTION = "agent_release.key_trust"
CHANNEL_ACTION = "agent_release.channel_promote"
MSI_ACTION = "agent_release.msi_import"
RESTORE_ACTION = "agent_release.restore"
RELEASE_JSON = "release.json"
RELEASE_SIG = "release.json.sig"
MAX_LIST_BYTES = 8 * 1024 * 1024  # GitHub release list with its assets
MAX_INDEX_BYTES = 1024 * 1024
MAX_INDEX_ENTRIES = 200
MAX_RELEASE_JSON_BYTES = 256 * 1024
MAX_SIG_BYTES = 1024
MAX_ASSETS = 32
MAX_REDIRECTS = 5
LEASE_S = 900
LEASE_HELD = "lease held by another instance"
KEEPALIVE_S = 60  # lease renewal and liveness file while a payload downloads
DOWNLOAD_CHUNK = 1024 * 1024
POLL_S = 15
SERVICE_STALE_S = 120  # the console says the service is not running after this long without a heartbeat
MAX_REJECTIONS_SHOWN = 50
MAX_REJECTIONS_CACHED = 200
MISMATCH_RETRY_S = 86400
ALIVE_FILENAME = "openedr-release-sync.alive"
USER_AGENT = "openedr-release-sync"
CONTENT_ACTION = "av_content.import"


class SignatureError(ReleaseError):
    """release.json does not verify with any of the keys given."""


class SyncError(RuntimeError):
    """A transient problem (network, HTTP status, missing asset): retried on the next run."""


class NotFound(SyncError):
    """HTTP 404 (a file the source may legitimately not have, such as an index's timestamp.json)."""


class LeaseLost(RuntimeError):
    """Another instance holds the run lease (ours expired and it took it): stop now, store nothing more."""

    def __init__(self) -> None:
        super().__init__(LEASE_HELD)


_clock = time.monotonic  # the download deadline and keepalive cadence (replaced in tests)


# ----------------------------------------------------------------------------- HTTP


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


def _safe_url(url: str) -> str:
    """For messages: no query string (pre-signed object URLs carry signatures there), no credentials."""
    parts = urlsplit(url)
    try:
        port = f":{parts.port}" if parts.port else ""
    except ValueError:  # not a valid port: leave it out of the message
        port = ""
    return f"{parts.scheme}://{parts.hostname}{port}{parts.path}"


def _origin_text(url: str) -> str:
    scheme, host, port = _origin(url)
    default = {"https": 443, "http": 80}.get(scheme)
    return f"{scheme}://{host}" + ("" if port == default else f":{port}")


class Http:
    """GET over HTTPS only, following redirects by hand: the bearer token goes to its own origin only,
    an https -> http redirect is refused, and every body is read with a size ceiling."""

    def __init__(
        self,
        client: httpx.Client,
        *,
        token: str | None,
        token_origin: str | None,
        download_deadline_s: float | None = None,
        user_agent: str = USER_AGENT,
    ) -> None:
        self.client = client
        self.token = token
        self.token_origin = _origin(token_origin) if token_origin else None
        self.download_deadline_s = download_deadline_s
        self.user_agent = user_agent

    def _headers(self, url: str, accept: str) -> dict[str, str]:
        headers = {"Accept": accept, "User-Agent": self.user_agent}
        if self.token and self.token_origin == _origin(url):
            headers["Authorization"] = f"Bearer {self.token}"
        if accept.startswith("application/vnd.github"):
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        return headers

    @contextlib.contextmanager
    def open(self, url: str, accept: str) -> Iterator[httpx.Response]:
        for _ in range(MAX_REDIRECTS + 1):
            if urlsplit(url).scheme != "https":
                raise SyncError(f"refused a non-https URL: {_safe_url(url)}")
            request = self.client.build_request("GET", url, headers=self._headers(url, accept))
            try:
                response = self.client.send(request, stream=True, follow_redirects=False)
            except httpx.HTTPError as exc:
                raise SyncError(f"{type(exc).__name__} on {_safe_url(url)}") from exc
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location", "")
                response.close()
                if not location:
                    raise SyncError(f"redirect without a location from {_safe_url(url)}")
                url = urljoin(url, location)
                continue
            try:
                if response.status_code != 200:
                    kind = NotFound if response.status_code == 404 else SyncError
                    raise kind(f"HTTP {response.status_code} from {_safe_url(url)}")
                try:
                    yield response
                except httpx.HTTPError as exc:  # while reading the body: transient, and no URL leaks
                    raise SyncError(f"{type(exc).__name__} while reading {_safe_url(url)}") from exc
            finally:
                response.close()
            return
        raise SyncError(f"too many redirects from {_safe_url(url)}")

    def get_bytes(self, url: str, limit: int, accept: str = "application/json") -> bytes:
        with self.open(url, accept) as response:
            data = bytearray()
            for chunk in response.iter_bytes():
                data += chunk
                if len(data) > limit:
                    raise SyncError(f"{_safe_url(url)} is larger than {limit} bytes")
            return bytes(data)

    def download(
        self,
        url: str,
        out: IO[bytes],
        limit: int,
        accept: str = "application/octet-stream",
        *,
        keepalive: Callable[[], None] | None = None,
    ) -> int:
        """Stream to ``out``; returns the size. Raises ReleaseError above ``limit`` (the signed size) and
        SyncError past the total deadline. ``keepalive`` (the lease renewal; it may raise LeaseLost) runs
        about every ``KEEPALIVE_S`` while bytes arrive (each read also has the client's read timeout)."""
        started = last = _clock()
        size = 0
        with self.open(url, accept) as response:
            for chunk in response.iter_bytes(DOWNLOAD_CHUNK):
                size += len(chunk)
                if size > limit:
                    raise ReleaseError(f"the download is larger than the {limit} bytes release.json gives")
                out.write(chunk)
                now = _clock()
                if self.download_deadline_s is not None and now - started > self.download_deadline_s:
                    raise SyncError(
                        f"download of {_safe_url(url)} passed its deadline of {int(self.download_deadline_s)} s "
                        "(OPENEDR_AGENT_RELEASE_DOWNLOAD_TIMEOUT_S)"
                    )
                if now - last >= KEEPALIVE_S:
                    last = now
                    (keepalive or _alive)()
        return size


# ----------------------------------------------------------------------------- sources


@dataclass
class RemoteRelease:
    """One release on the source. Everything here is unsigned metadata except what ``get`` returns
    and is then verified."""

    ref: str  # "owner/repo@tag" or the release.json URL
    has: Callable[[str], bool]
    get: Callable[[str, int], bytes]
    download: Callable[[str, IO[bytes], int, Callable[[], None]], int]  # name, out, limit, keepalive
    refused: str | None = None  # why the source's entry is refused before anything is fetched
    # The IndexSource whose signed timestamp vouches (or not) for this release.json (None: other sources).
    stamp: Any = None
    # K3: an entry of the AV content track (OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL): only its av_content assets
    # count.
    content_only: bool = False


class GitHubSource:
    kind = "github"

    def __init__(self, http: Http, api_url: str, repo: str, per_page: int) -> None:
        self.http, self.api, self.repo, self.per_page = http, api_url.rstrip("/"), repo, per_page

    @property
    def name(self) -> str:
        return self.repo

    def _asset_url(self, asset_id: int) -> str:
        # Built from the numeric id: never send the token to a URL taken from the listing.
        return f"{self.api}/repos/{self.repo}/releases/assets/{int(asset_id)}"

    def releases(self) -> list[RemoteRelease]:
        raw = self.http.get_bytes(
            f"{self.api}/repos/{self.repo}/releases?per_page={self.per_page}",
            MAX_LIST_BYTES,
            accept="application/vnd.github+json",
        )
        try:
            listing = json.loads(raw)
        except ValueError as exc:
            raise SyncError("the GitHub release list is not JSON") from exc
        if not isinstance(listing, list):
            raise SyncError("unexpected GitHub release list")
        out = []
        for rel in listing:
            if not isinstance(rel, dict) or rel.get("draft"):
                continue
            assets: dict[str, int] = {}
            for asset in rel.get("assets") or []:
                if isinstance(asset, dict) and isinstance(asset.get("name"), str) and isinstance(asset.get("id"), int):
                    assets[asset["name"]] = asset["id"]
            tag = str(rel.get("tag_name") or rel.get("id") or "?")[:128]
            out.append(self._remote(tag, assets))
        return out

    def _remote(self, tag: str, assets: dict[str, int]) -> RemoteRelease:
        def get(name: str, limit: int) -> bytes:
            return self.http.get_bytes(self._asset_url(assets[name]), limit, accept="application/octet-stream")

        def download(name: str, out: IO[bytes], limit: int, keepalive: Callable[[], None]) -> int:
            return self.http.download(self._asset_url(assets[name]), out, limit, keepalive=keepalive)

        return RemoteRelease(ref=f"{self.repo}@{tag}", has=assets.__contains__, get=get, download=download)


class IndexSource:
    kind = "index"

    def __init__(self, http: Http, index_url: str, *, content_only: bool = False) -> None:
        self.http, self.index_url, self.content_only = http, index_url, content_only
        self.stamp_raw: bytes | None = None  # timestamp.json next to the index (TUF timestamp, T5.3)
        self.stamp_sig: bytes | None = None
        self.allowed: set[str] | None = None  # filled once the Importer verified the timestamp
        self.stamp_issued_at: datetime | None = None  # issued_at of the verified timestamp
        # The oldest version the verified timestamp vouches for: an index entry older than it is outside the signed
        # window for good (the agent's CI signs a bounded list of recent releases), not "not signed yet".
        self.stamp_oldest: str | None = None

    def fetch_stamp(self) -> None:
        """``timestamp.json`` (+ ``.sig``) next to the index, when the source has one (404: legacy source)."""
        url = urljoin(self.index_url, STAMP_NAME)
        try:
            self.stamp_raw = self.http.get_bytes(url, MAX_STAMP_BYTES)
            self.stamp_sig = self.http.get_bytes(url + ".sig", MAX_SIG_BYTES, accept="application/octet-stream")
        except NotFound:
            self.stamp_raw = self.stamp_sig = None

    @property
    def name(self) -> str:
        return urlsplit(self.index_url).hostname or self.index_url

    def releases(self) -> list[RemoteRelease]:
        self.fetch_stamp()
        raw = self.http.get_bytes(self.index_url, MAX_INDEX_BYTES)
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise SyncError("the release index is not JSON") from exc
        urls = doc.get("releases") if isinstance(doc, dict) else doc
        if not isinstance(urls, list) or len(urls) > MAX_INDEX_ENTRIES:
            raise SyncError(f"the release index must be a JSON list of at most {MAX_INDEX_ENTRIES} URLs")
        out = []
        for entry in urls:
            if not isinstance(entry, str) or len(entry) > 2048:
                continue
            url = urljoin(self.index_url, entry)
            refused = self._refusal(url)
            if refused is not None:
                out.append(self._refused(url, refused))
                continue
            out.append(self._remote(url))
        return out

    def _refusal(self, url: str) -> str | None:
        """Index entries stay on the index's origin: whoever can edit the index must not be able to point
        the importer (and the index token's scope) at another host, scheme or port."""
        parts = urlsplit(url)
        try:
            parts.port  # noqa: B018 - raises ValueError for a port that is not a number in range
        except ValueError:
            return "index entry is not a valid URL"
        if parts.username is not None or parts.password is not None:
            return "index entry carries credentials in its URL; entries must be plain URLs on the index origin"
        if _origin(url) != _origin(self.index_url):
            return f"index entry outside the index origin {_origin_text(self.index_url)}: {_safe_url(url)}"
        return None

    def _refused(self, url: str, reason: str) -> RemoteRelease:
        def nothing(*_args: Any) -> Any:
            raise SyncError("refused index entry")  # never called: the importer skips refused entries

        return RemoteRelease(
            ref=_safe_url(url)[:512],
            has=lambda _n: False,
            get=nothing,
            download=nothing,
            refused=reason,
            content_only=self.content_only,
        )

    def _remote(self, url: str) -> RemoteRelease:
        def target(name: str) -> str:
            if name == RELEASE_JSON:
                found = url
            elif name == RELEASE_SIG:
                found = url + ".sig"
            else:
                found = urljoin(url, name)  # payloads sit next to release.json
            if self._refusal(found) is not None:  # cannot happen for checked names; never fetch it anyway
                raise SyncError(f"refused a URL outside the index origin: {_safe_url(found)}")
            return found

        def get(name: str, limit: int) -> bytes:
            return self.http.get_bytes(target(name), limit, accept="application/octet-stream")

        def download(name: str, out: IO[bytes], limit: int, keepalive: Callable[[], None]) -> int:
            return self.http.download(target(name), out, limit, keepalive=keepalive)

        return RemoteRelease(
            ref=_safe_url(url)[:512],
            has=lambda _name: True,
            get=get,
            download=download,
            stamp=self,
            content_only=self.content_only,
        )


STAMP_NAME = "timestamp.json"
MAX_STAMP_BYTES = 256 * 1024
MAX_STAMP_WINDOW_S = 14 * 86400
_TRACK_RE = re.compile(r"/(agent|content)-(stable|beta)/[^/]*$")


def verify_stamp(source: IndexSource, keys: list[str], now: datetime) -> set[str]:
    """Check an index's signed timestamp (release/make_track_timestamp.sh of the agent; dist K1): Ed25519 with a
    trusted release key over the exact bytes, v1, the track of the index URL (when it names one), a window of at
    most 14 days that has not expired and was not issued in the future. Returns the release.json SHA-256 it vouches
    for. A broken or expired timestamp is a SyncError for the whole run: the index may be frozen (TUF)."""
    raw, sig_raw = source.stamp_raw or b"", source.stamp_sig or b""
    try:
        sig = _signature(sig_raw)
    except ReleaseError as exc:
        raise SyncError(f"{STAMP_NAME}.sig of {source.name}: {exc}") from exc
    ok = False
    for key in keys:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(sig, raw)
            ok = True
            break
        except (InvalidSignature, ValueError):
            continue
    if not ok:
        raise SyncError(f"{STAMP_NAME} of {source.name} does not verify with any trusted release key")
    try:
        doc = json.loads(raw)
        iat = datetime.strptime(doc["issued_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=now.tzinfo)
        exp = datetime.strptime(doc["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=now.tzinfo)
        listed = {r["release_json_sha256"] for r in doc["releases"]}
        versions = [
            r["version"]
            for r in doc["releases"]
            if isinstance(r.get("version"), str) and VERSION_RE.match(r["version"])
        ]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SyncError(f"{STAMP_NAME} of {source.name} is malformed") from exc
    if doc.get("v") != 1:
        raise SyncError(f"{STAMP_NAME} of {source.name}: unsupported v")
    track = _TRACK_RE.search(urlsplit(source.index_url).path)
    if track and doc.get("track") != f"{track[1]}-{track[2]}":
        raise SyncError(f"{STAMP_NAME} is for track {str(doc.get('track'))[:40]!r}, not {track[1]}-{track[2]}")
    if exp <= iat or (exp - iat).total_seconds() > MAX_STAMP_WINDOW_S:
        raise SyncError(f"{STAMP_NAME} of {source.name}: invalid issued_at..expires_at window (at most 14 days)")
    if now >= exp:
        raise SyncError(f"{STAMP_NAME} of {source.name} expired at {doc['expires_at']}: the index may be frozen")
    if (iat - now).total_seconds() > 300:
        raise SyncError(f"{STAMP_NAME} of {source.name} issued in the future ({doc['issued_at']})")
    source.stamp_issued_at = iat
    source.stamp_oldest = min(versions, key=version_key) if versions else None
    return {h for h in listed if isinstance(h, str)}


# A track of the SEGARK distribution server (contract K1): ``.../v1/<agent|content>-<stable|beta>/index.json``.
_DIST_INDEX_RE = licensing._DIST_TRACK_RE  # one definition: it also decides whose bearer a track gets


def stamp_required(settings: Settings, index_url: str) -> bool:
    """Whether an index must serve a signed timestamp: OPENEDR_AGENT_RELEASE_REQUIRE_TIMESTAMP when set; unset, true
    for a track of the distribution server (its CI re-signs every track daily) and false for other HTTPS indexes
    (security review M2, 05/11/2026)."""
    if settings.agent_release_require_timestamp is not None:
        return settings.agent_release_require_timestamp
    return _DIST_INDEX_RE.search(urlsplit(index_url).path) is not None


def stamp_key(source: IndexSource) -> str:
    """The persisted anti-rollback key of an index: its host and the directory of its index.json (the track)."""
    parts = urlsplit(source.index_url)
    return f"{parts.hostname or ''}{parts.path.rsplit('/', 1)[0]}"[:255]


class CombinedSource:
    """The agent release source (GitHub or index) plus the AV content track (K3), read in one importer run:
    one lease, one trust state, one catalog refresh. The content track's entries are ``content_only``; each
    index keeps its own origin rule and signed timestamp, and the token goes to its own origin only (K1)."""

    def __init__(self, primary: "GitHubSource | IndexSource | None", content: IndexSource) -> None:
        self.primary, self.content = primary, content
        self.kind = primary.kind if primary is not None else content.kind

    @property
    def name(self) -> str:
        return self.primary.name if self.primary is not None else self.content.name

    @property
    def index_sources(self) -> list[IndexSource]:
        return [*([self.primary] if isinstance(self.primary, IndexSource) else []), self.content]

    def releases(self) -> list[RemoteRelease]:
        return [*(self.primary.releases() if self.primary is not None else []), *self.content.releases()]


def _index_urls(settings: Settings) -> list[str]:
    return licensing.index_urls(settings)


def warn_index_token(settings: Settings) -> str | None:
    """Log (WARNING) that ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` is ignored for the distribution server when it is set
    next to one of its tracks, and return the text (the console shows it too, :func:`heartbeat`). Never the value."""
    warning = licensing.index_token_warning(settings)
    if warning is not None:
        log_event(logger, logging.WARNING, "release_sync.index_token_ignored", detail=warning)
    return warning


def build_source(
    settings: Settings, client: httpx.Client, auth: "licensing.ImportAuth | None" = None
) -> "GitHubSource | IndexSource | CombinedSource | None":
    """The configured source. ``auth`` (licensing.import_authorization, read now when not given) decides the bearer
    of each HTTPS index: a track of the distribution server gets the credential stored in the console (the license,
    or a maintenance credential for the stable tracks in its scope), never ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN``; a
    third-party index gets that operator token. An index ``auth`` does not cover is left out (never asked with a
    bearer that cannot open it). Read from the database at each run: a license pasted in the console is used by the
    next run."""
    deadline = settings.agent_release_download_timeout_s
    primary: GitHubSource | IndexSource | None = None
    grant = auth if auth is not None else licensing.import_authorization_now(settings)

    def bearer(url: str) -> str | None:
        return grant.bearer_for(url)

    def covered(url: str) -> bool:
        return grant.covers(url)

    if settings.agent_release_github_repo:
        token = settings.require_github_token()
        api = settings.agent_release_github_api_url
        http = Http(client, token=token, token_origin=api, download_deadline_s=deadline)
        per_page = min(100, max(30, settings.agent_release_keep * 6))
        primary = GitHubSource(http, api, settings.agent_release_github_repo, per_page)
    elif settings.agent_release_index_url and covered(settings.agent_release_index_url):
        url = settings.agent_release_index_url
        http = Http(client, token=bearer(url), token_origin=url, download_deadline_s=deadline)
        primary = IndexSource(http, url)
    if settings.agent_release_content_index_url and covered(settings.agent_release_content_index_url):
        url = settings.agent_release_content_index_url
        # The same Bearer rule (a dist track: the stored license); Http sends it only to this URL's origin.
        http = Http(client, token=bearer(url), token_origin=url, download_deadline_s=deadline)
        return CombinedSource(primary, IndexSource(http, url, content_only=True))
    return primary


# ----------------------------------------------------------------------------- release.json


@dataclass
class AssetRef:
    name: str
    arch: str
    sha256: str
    size: int
    # Optional ``engine_abi`` of a payload asset (the build's av_content::ENGINE_ABI): which content packs its
    # catalog may offer (min_engine). Absent or malformed = unknown; it never refuses the payload.
    engine_abi: int | None = None


@dataclass
class ReleaseDoc:
    version: str
    channel: str
    commit: str
    published_at: datetime
    assets: list[AssetRef]
    key: str
    # ``kind: av_content`` assets (AV content packs, openedr/av_content.py); a release may carry only these.
    content: list[av_content.ContentAsset] = field(default_factory=list)
    # av_content assets that do not follow the contract, as (name, reason): refused one by one, they never
    # stop the release's payloads.
    content_refused: list[tuple[str, str]] = field(default_factory=list)
    # ``kind: windows_msi`` assets (contract C2), and Windows entries refused one by one (name, reason).
    msis: list[AssetRef] = field(default_factory=list)
    windows_refused: list[tuple[str, str]] = field(default_factory=list)
    raw: bytes = b""
    signature: bytes = b""
    # Release-key trust (release_keys): the rotation chain and the keyring this release.json lists, if any.
    chain: AssetRef | None = None
    keyring: AssetRef | None = None
    # ``kind: gpl_source``: the GPL source tarball (served for the offer inside the payloads); refused alone.
    gpl: AssetRef | None = None
    gpl_refused: list[tuple[str, str]] = field(default_factory=list)


def _signature(raw: bytes) -> bytes:
    if len(raw) == 64:
        return raw
    try:
        sig = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReleaseError("release.json.sig is not a raw 64-byte (or 128-hex) Ed25519 signature") from exc
    if len(sig) != 64:
        raise ReleaseError("release.json.sig is not a raw 64-byte (or 128-hex) Ed25519 signature")
    return sig


def _engine_abi(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= av_content.MAX_ENGINE:
        return None
    return value


# The top-level keys of release.json v1, all required (none is optional today).
RELEASE_DOC_KEYS = frozenset({"v", "version", "channel", "commit", "published_at", "assets"})


def verify_release_doc(
    raw: bytes, sig_raw: bytes, keys: list[str], max_bytes: int, max_content_bytes: int = 1024 * 1024 * 1024
) -> ReleaseDoc:
    """Authenticate ``release.json`` (Ed25519 over its exact bytes) BEFORE interpreting it, then check
    its schema. Asset names that are not payloads (an SBOM, sums) are ignored; a payload name must
    carry the document's version and the asset's architecture. ``kind: av_content`` assets are AV
    content packs (av_content.parse_asset)."""
    sig = _signature(sig_raw)
    key = None
    for candidate in keys:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(candidate)).verify(sig, raw)
            key = candidate
            break
        except (InvalidSignature, ValueError):
            continue
    if key is None:
        raise SignatureError("release.json signature does not verify with any trusted release key")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ReleaseError("release.json is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("v") != 1:
        raise ReleaseError('release.json must be an object with "v": 1')
    # Exactly the known schema (agent release/make_release_index.sh, docs/RELEASE.md): a document of another kind
    # signed by the same key (an in-toto statement has "_type", its own "channel"...) is never read as a release.
    unknown = set(doc) - RELEASE_DOC_KEYS
    if unknown:
        raise ReleaseError(f"release.json: unknown top-level keys {sorted(k[:40] for k in unknown)[:8]}")
    version, channel, commit, published = (doc.get(k) for k in ("version", "channel", "commit", "published_at"))
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise ReleaseError("release.json: invalid version")
    if channel not in ("stable", "beta"):
        raise ReleaseError("release.json: channel must be stable or beta")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9A-Za-z]{1,64}", commit):
        raise ReleaseError("release.json: invalid commit")
    try:
        published_at = datetime.fromisoformat(published) if isinstance(published, str) else None
    except ValueError:
        published_at = None
    if published_at is None or published_at.tzinfo is None:
        raise ReleaseError("release.json: published_at must be an RFC 3339 time with a zone")
    assets_doc = doc.get("assets")
    if not isinstance(assets_doc, list) or not assets_doc or len(assets_doc) > MAX_ASSETS:
        raise ReleaseError("release.json: assets must be a non-empty list")
    assets: list[AssetRef] = []
    content: list[av_content.ContentAsset] = []
    content_refused: list[tuple[str, str]] = []
    msis: list[AssetRef] = []
    windows_refused: list[tuple[str, str]] = []
    trust: dict[str, AssetRef] = {}
    gpl: AssetRef | None = None
    gpl_refused: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in assets_doc:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise ReleaseError("release.json: invalid asset")
        name = item["name"]
        if item.get("kind") in (release_keys.CHAIN_KIND, release_keys.KEYRING_KIND):
            # Trust material: a broken entry refuses the whole release (it cannot be half applied).
            fixed = release_keys.CHAIN_NAME if item["kind"] == release_keys.CHAIN_KIND else release_keys.KEYRING_NAME
            if name != fixed or item["kind"] in trust:
                raise ReleaseError(f"release.json: a {item['kind']} asset must be the one {fixed}")
            trust[item["kind"]] = _any_ref(item, seen, release_keys.MAX_DOC_BYTES)
            continue
        if item.get("kind") == GPL_KIND:
            gpl_match = GPL_RE.match(name)
            try:
                if gpl is not None or gpl_match is None or gpl_match["version"] != version:
                    raise ReleaseError(f"release.json: {name[:128]} is not the one ebpf-gpl-sources-{version}.tar.gz")
                gpl = _any_ref(item, seen, max_bytes)
            except ReleaseError as exc:
                gpl_refused.append((name[:128], str(exc)))
            continue
        if item.get("kind") == av_content.KIND:
            if name in seen:
                content_refused.append((name[:128], f"release.json: duplicate asset {name[:128]}"))
                continue
            seen.add(name)
            try:
                content.append(av_content.parse_asset(item, max_content_bytes))
            except ReleaseError as exc:
                content_refused.append((name[:128], str(exc)))
            continue
        msi = MSI_RE.match(name) if item.get("kind") == MSI_KIND else None
        match = ASSET_RE.match(name)
        if msi is None and match is None:
            continue
        windows = msi is not None or (match is not None and match["arch"] in WINDOWS_TARGETS)
        try:
            ref = _asset_ref(item, (msi or match), version, seen, MAX_MSI_BYTES if msi else max_bytes)
        except ReleaseError as exc:
            if not windows:
                raise
            windows_refused.append((name[:128], str(exc)))
            continue
        (msis if msi is not None else assets).append(ref)
    if not assets and not content and not content_refused and not msis and not windows_refused:
        raise ReleaseError("release.json lists no payload-<version>-<arch>.tar.gz asset")
    return ReleaseDoc(
        version=version,
        channel=channel,
        commit=commit,
        published_at=published_at,
        assets=assets,
        key=key,
        content=content,
        content_refused=content_refused,
        msis=msis,
        windows_refused=windows_refused,
        raw=raw,
        signature=sig,
        chain=trust.get(release_keys.CHAIN_KIND),
        keyring=trust.get(release_keys.KEYRING_KIND),
        gpl=gpl,
        gpl_refused=gpl_refused,
    )


def _any_ref(item: dict[str, Any], seen: set[str], max_bytes: int) -> AssetRef:
    """An architecture-independent asset (``arch: "any"``) of a verified release.json: sha256 and size sane."""
    name, sha, size = item["name"], item.get("sha256"), item.get("size")
    if item.get("arch") != "any":
        raise ReleaseError(f'release.json: asset {name[:128]} must have arch "any"')
    if not isinstance(sha, str) or not HEX64.match(sha):
        raise ReleaseError(f"release.json: invalid sha256 for {name[:128]}")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= max_bytes:
        raise ReleaseError(f"release.json: size of {name[:128]} is missing or above {max_bytes} bytes")
    if name in seen:
        raise ReleaseError(f"release.json: duplicate asset {name[:128]}")
    seen.add(name)
    return AssetRef(name=name, arch="any", sha256=sha.lower(), size=size)


def _asset_ref(item: dict[str, Any], match: re.Match[str], version: str, seen: set[str], max_bytes: int) -> AssetRef:
    """A payload or setup asset of a verified release.json: name, version and target agree, sha256 and size
    are sane, ``os`` (when present, contract C1) matches the target, no duplicate name."""
    name = item["name"]
    arch, sha, size = item.get("arch"), item.get("sha256"), item.get("size")
    if match["version"] != version or match["arch"] != arch or arch not in TARGETS:
        raise ReleaseError(f"release.json: asset {name} does not match version {version} and arch {arch}")
    if "os" in item and item.get("os") != target_os(arch):
        raise ReleaseError(f"release.json: asset {name} says os {str(item.get('os'))[:16]!r}, not {target_os(arch)}")
    if not isinstance(sha, str) or not HEX64.match(sha):
        raise ReleaseError(f"release.json: invalid sha256 for {name}")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= max_bytes:
        raise ReleaseError(f"release.json: size of {name} is missing or above {max_bytes} bytes")
    if name in seen:
        raise ReleaseError(f"release.json: duplicate asset {name}")
    seen.add(name)
    return AssetRef(name=name, arch=arch, sha256=sha.lower(), size=size, engine_abi=_engine_abi(item.get("engine_abi")))


# ----------------------------------------------------------------------------- the run


@dataclass
class Outcome:
    imported: list[dict[str, str]] = field(default_factory=list)
    skipped: int = 0
    ignored: int = 0  # releases without release.json (not from the CI pipeline)
    failed: list[dict[str, str]] = field(default_factory=list)  # transient: retried next run
    rejected: list[dict[str, str]] = field(default_factory=list)  # refused by verification
    # Refused by an earlier run for the same bytes and keys: not downloaded again, still reported.
    rejected_known: list[dict[str, str]] = field(default_factory=list)
    pruned: int = 0
    content_imported: list[dict[str, str]] = field(default_factory=list)  # AV content packs
    content_pruned: int = 0
    msi_imported: list[dict[str, str]] = field(default_factory=list)  # Windows MSIs
    # Pruned by an earlier run and back within the newest kept (e.g. a higher version was withdrawn).
    restored: list[dict[str, str]] = field(default_factory=list)
    # Index entries older than every release the signed timestamp vouches for: outside the signed window for good.
    # Not an error and not retried as one: the platform would prune them anyway (it keeps the newest).
    outside_window: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {
            "imported": len(self.imported),
            "skipped": self.skipped,
            "ignored": self.ignored,
            "failed": len(self.failed),
            "rejected": len(self.rejected) + len(self.rejected_known),
            "pruned": self.pruned,
            "content_imported": len(self.content_imported),
            "content_pruned": self.content_pruned,
            # Windows MSIs: only once there were any (the Linux-only counts are unchanged).
            **({"msi_imported": len(self.msi_imported)} if self.msi_imported else {}),
            **({"restored": len(self.restored)} if self.restored else {}),
            **({"outside_window": len(self.outside_window)} if self.outside_window else {}),
        }


def _rules_fingerprint() -> str:
    """The verification rules of this platform build: the source of the modules that decide whether a release is
    accepted. A refusal is remembered with it, so an upgrade that changes a rule (e.g. the Windows agent's binary
    renamed, accepted since 2026-11-19) re-checks what an older build refused, once, instead of repeating
    "já recusada antes" for releases the platform now accepts."""
    digest = hashlib.sha256()
    for module in (agent_release, av_content, release_keys):
        digest.update(Path(str(module.__file__)).read_bytes())
    digest.update(Path(__file__).read_bytes())
    return digest.hexdigest()[:16]


RULES = _rules_fingerprint()


def _keys_fingerprint(keys: list[str]) -> str:
    return hashlib.sha256(",".join(sorted(keys)).encode()).hexdigest()[:16]


def _audit(
    db: Session, *, outcome: str, target_id: str | None, detail: dict[str, Any], action: str = "agent_release.import"
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="system",
        actor_id="release-sync",
        tenant_id=None,
        outcome=outcome,
        target_type="agent_release",
        target_id=target_id,
        detail=detail,
    )


@dataclass
class Verified:
    """A release.json that verified, with the trust material it brought (fetched and checked against it)."""

    doc: ReleaseDoc
    remote: RemoteRelease
    digest: str
    chain_raw: bytes | None = None  # release-key-chain.json, when the source had it
    keyring: release_keys.Keyring | None = None


def _older_than(raw: bytes, oldest: str | None) -> bool:
    """Whether an UNVERIFIED release.json names a version older than ``oldest`` (the signed timestamp's oldest).
    Only decides how a release that is refused anyway is reported: a forged version can at most move it between
    "outside the signed window" and "not signed yet", never get it imported."""
    if oldest is None:
        return False
    try:
        version = json.loads(raw).get("version")
    except (ValueError, AttributeError):
        return False
    if not isinstance(version, str) or not VERSION_RE.match(version):
        return False
    return version_key(version) < version_key(oldest)


class Importer:
    def __init__(self, settings: Settings, source: "GitHubSource | IndexSource | CombinedSource", owner: str) -> None:
        self.settings = settings
        self.source = source
        self.owner = owner
        self.roots = [k.lower() for k in settings.agent_release_public_keys]
        self.trust = release_keys.TrustState(roots=self.roots, learned={}, revoked={})
        self.keys = list(self.roots)
        self.keys_fp = _keys_fingerprint(self.keys)
        self.out = Outcome()
        self.cache: dict[str, Any] = {}

    def _reload_trust(self) -> None:
        """Trusted keys (roots + learned - revoked) from the database; the cache stamp follows them."""
        with session_scope() as db:
            self.trust = release_keys.load(db, self.roots)
        self.keys = self.trust.trusted
        self.keys_fp = self.trust.stamp()

    def _reject(
        self,
        ref: str,
        asset: str,
        reason: str,
        *,
        sha256: str | None = None,
        cache: bool = False,
        retry_after_s: int | None = None,
        action: str = "agent_release.import",
    ) -> None:
        """Record a refusal (status + audit). ``cache``: do not download or audit these bytes again
        while the keys and the verification rules stay the same (or for ``retry_after_s`` only)."""
        entry = {"release": ref, "asset": asset, "reason": reason[:300]}
        self.out.rejected.append(entry)
        if cache and sha256:
            now = utc_now()
            remembered: dict[str, Any] = {**entry, "keys": self.keys_fp, "rules": RULES, "at": iso(now)}
            if retry_after_s is not None:
                remembered["until"] = iso(now + timedelta(seconds=retry_after_s))
            self.cache[sha256] = remembered
        with session_scope() as db:
            _audit(
                db,
                outcome="denied",
                target_id=None,
                detail={**entry, "sha256": sha256, "source": self.source.kind},
                action=action,
            )
        log_event(logger, logging.WARNING, "release_sync.rejected", release=ref, asset=asset, reason=reason[:300])

    def _known(self, sha256: str) -> bool:
        known = self.cache.get(sha256)
        # Refused by another set of trusted keys or by other verification rules (an older platform build): check
        # again. Entries written before the rules were remembered have none, so they are checked once more too.
        if not known or known.get("keys") != self.keys_fp or known.get("rules") != RULES:
            return False
        until = known.get("until")
        if until and datetime.fromisoformat(until) <= utc_now():
            return False
        entry = {k: str(known.get(k, "")) for k in ("release", "asset", "reason")}
        self.out.rejected_known.append({**entry, "known": "since " + str(known.get("at", ""))})
        return True

    def run(self) -> Outcome:
        if not self.roots:
            raise SyncError("no release public key configured (OPENEDR_AGENT_RELEASE_PUBLIC_KEYS)")
        self._reload_trust()
        with session_scope() as db:
            row = db.get(AgentReleaseSync, 1)
            self.cache = dict(row.rejected or {}) if row else {}
        candidates: list[tuple[ReleaseDoc, RemoteRelease, AssetRef]] = []
        content: list[tuple[ReleaseDoc, RemoteRelease, av_content.ContentAsset]] = []
        msis: list[tuple[ReleaseDoc, RemoteRelease, AssetRef]] = []
        verified: list[Verified] = []
        remotes = self.source.releases()
        self._check_stamps()
        for remote in remotes:
            if remote.refused is not None:
                # Remembered by the entry's URL, so it is audited once and not on every run.
                key = hashlib.sha256(b"index-entry\0" + remote.ref.encode()).hexdigest()
                if not self._known(key):
                    self._reject(remote.ref, RELEASE_JSON, remote.refused, sha256=key, cache=True)
                continue
            if not (remote.has(RELEASE_JSON) and remote.has(RELEASE_SIG)):
                self.out.ignored += 1
                continue
            try:
                raw = remote.get(RELEASE_JSON, MAX_RELEASE_JSON_BYTES)
                sig = remote.get(RELEASE_SIG, MAX_SIG_BYTES)
            except SyncError as exc:
                self.out.failed.append({"release": remote.ref, "asset": RELEASE_JSON, "reason": str(exc)[:300]})
                continue
            stamp = remote.stamp
            if stamp is not None and stamp.allowed is not None and hashlib.sha256(raw).hexdigest() not in stamp.allowed:
                if _older_than(raw, stamp.stamp_oldest):
                    # Older than every release the timestamp vouches for: the index still lists it, but it left the
                    # signed window for good. Nothing to retry and nothing wrong: it is counted, not reported.
                    self.out.outside_window.append(remote.ref)
                    continue
                # Published after the last timestamp: retried on the next run (the CI re-signs it daily).
                reason = f"release.json is not in the index's signed {STAMP_NAME} (yet)"
                self.out.failed.append({"release": remote.ref, "asset": RELEASE_JSON, "reason": reason})
                continue
            digest = hashlib.sha256(raw + b"\0" + sig).hexdigest()
            if self._known(digest):
                continue
            try:
                found = self._verify(remote, raw, sig, digest)
            except SyncError as exc:
                self.out.failed.append({"release": remote.ref, "asset": RELEASE_JSON, "reason": str(exc)[:300]})
                continue
            except (ReleaseError, release_keys.KeyringError) as exc:
                self._reject(remote.ref, RELEASE_JSON, str(exc), sha256=digest, cache=True)
                continue
            verified.append(found)
        # Trust first, in ascending signed version (the newest keyring has the last word), before any payload:
        # what a release of this run revokes holds for every other release of the run.
        # K3: a content-track release.json never changes the release-key trust (only the agent track does).
        accepted = [
            v
            for v in sorted(verified, key=lambda v: version_key(v.doc.version))
            if (self._content_only_trusted(v) if v.remote.content_only else self._apply_trust(v))
        ]
        self._withdraw_revoked()
        for v in accepted:
            doc, remote, digest = v.doc, v.remote, v.digest
            if doc.key in self.trust.revoked:  # revoked by a newer release of this same run
                self._reject(remote.ref, RELEASE_JSON, self._revoked_reason(doc.key), sha256=digest, cache=True)
                continue
            if remote.content_only:
                if doc.assets or doc.msis or doc.gpl is not None:
                    log_event(
                        logger,
                        logging.WARNING,
                        "release_sync.content_track_agent_assets_ignored",
                        release=remote.ref,
                        version=doc.version,
                    )
                content.extend((doc, remote, pack) for pack in doc.content)
                for name, reason in doc.content_refused:
                    key = hashlib.sha256(digest.encode() + b"\0content\0" + name.encode()).hexdigest()
                    if not self._known(key):
                        self._reject(remote.ref, name, reason, sha256=key, cache=True, action=CONTENT_ACTION)
                continue
            candidates.extend((doc, remote, asset) for asset in doc.assets)
            content.extend((doc, remote, pack) for pack in doc.content)
            msis.extend((doc, remote, msi) for msi in doc.msis)
            for name, reason in doc.windows_refused:
                key = hashlib.sha256(digest.encode() + b"\0windows\0" + name.encode()).hexdigest()
                if not self._known(key):
                    self._reject(remote.ref, name, reason, sha256=key, cache=True)
            for name, reason in doc.content_refused:
                # Remembered per release.json and asset, so it is reported and audited once, not every run.
                key = hashlib.sha256(digest.encode() + b"\0content\0" + name.encode()).hexdigest()
                if not self._known(key):
                    self._reject(remote.ref, name, reason, sha256=key, cache=True, action=CONTENT_ACTION)
            for name, reason in doc.gpl_refused:
                key = hashlib.sha256(digest.encode() + b"\0gpl\0" + name.encode()).hexdigest()
                if not self._known(key):
                    self._reject(remote.ref, name, reason, sha256=key, cache=True, action=GPL_ACTION)
        for doc, remote, asset in self._newest(candidates):
            self._import(doc, remote, asset)
            self._renew()
        for doc, remote, pack in self._newest_content(content):
            self._import_content(doc, remote, pack)
            self._renew()
        for doc, remote, msi in self._newest(msis):  # after the payloads: an MSI joins its stored release
            self._import_msi(doc, remote, msi)
            self._renew()
        for v in accepted:  # after the payloads: the GPL source of each release the platform stores
            if v.doc.gpl is not None and v.doc.key not in self.trust.revoked and not v.remote.content_only:
                self._import_gpl(v.doc, v.remote, v.doc.gpl)
                self._renew()
        self._renew()  # never prune without the lease
        self.out.pruned = prune(self.settings.agent_release_keep)
        self.out.content_pruned = av_content.prune(self.settings.av_content_keep)
        # Imports, auto-promotions and prunes change what the per-arch update catalogs offer.
        with session_scope() as db:
            agent_updates.refresh_catalogs(db, actor_type="system", actor_id="release-sync", reason="release_sync")
        return self.out

    def _check_stamps(self) -> None:
        """Signed timestamps of the HTTPS indexes: mandatory for the distribution server's tracks (or as
        OPENEDR_AGENT_RELEASE_REQUIRE_TIMESTAMP says), and never older than the newest one accepted for that track
        (persisted: an index served frozen or rolled back with an older, still valid timestamp is refused)."""
        if isinstance(self.source, CombinedSource):
            sources = self.source.index_sources
        else:
            sources = [self.source] if isinstance(self.source, IndexSource) else []
        for src in sources:
            if src.stamp_raw is None:
                if stamp_required(self.settings, src.index_url):
                    raise SyncError(
                        f"{src.name} has no {STAMP_NAME} (404) and its timestamp is required "
                        "(a distribution server track, or OPENEDR_AGENT_RELEASE_REQUIRE_TIMESTAMP)"
                    )
                src.allowed = None
                continue
            src.allowed = verify_stamp(src, self.trust.trusted, utc_now())
            self._remember_stamp(src)

    def _remember_stamp(self, src: IndexSource) -> None:
        issued = src.stamp_issued_at
        if issued is None:
            return
        key = stamp_key(src)
        with session_scope() as db:
            row = db.get(ReleaseTrackStamp, key, with_for_update=True)
            if row is not None and issued < to_utc(row.issued_at):
                raise SyncError(
                    f"{STAMP_NAME} of {src.name} was issued at {iso(issued)}, before the one already accepted for "
                    f"that track ({iso(to_utc(row.issued_at))}): the index may be rolled back or frozen"
                )
            if row is None:
                db.add(ReleaseTrackStamp(track=key, issued_at=issued, updated_at=utc_now()))
            elif issued > to_utc(row.issued_at):
                row.issued_at, row.updated_at = issued, utc_now()

    # ------------------------------------------------------------------------- release-key trust

    def _content_only_trusted(self, v: Verified) -> bool:
        """A content-track release.json: signed by a currently trusted release key; its rotation chain and keyring,
        if any, are NOT applied (trust changes come only from the agent track)."""
        if v.doc.key in self.trust.trusted and v.doc.key not in self.trust.revoked:
            return True
        self._reject(
            v.remote.ref,
            RELEASE_JSON,
            "content release.json is not signed by a trusted release key (the content track never rotates keys)",
            sha256=v.digest,
            cache=True,
        )
        return False

    def _revoked_reason(self, key: str) -> str:
        return f"release.json is signed by the revoked release key {release_keys.fingerprint(key)}"

    def _small(self, remote: RemoteRelease, ref: AssetRef) -> bytes:
        """A trust asset the verified release.json lists: fetched and checked against its sha256/size."""
        if not remote.has(ref.name):
            raise SyncError(f"{ref.name} is not in the release (yet)")
        data = remote.get(ref.name, release_keys.MAX_DOC_BYTES)  # other bytes than signed: refused, not retried
        if len(data) != ref.size or hashlib.sha256(data).hexdigest() != ref.sha256:
            raise ReleaseError(f"{ref.name} does not match the sha256/size of release.json")
        return data

    def _verify(self, remote: RemoteRelease, raw: bytes, sig: bytes, digest: str) -> Verified:
        """Authenticate a release.json with the trusted keys or, failing that, with the keys its rotation chain
        (``release-key-chain.json``, self-authenticating) adds; then fetch the trust assets it lists."""
        limits = (self.settings.max_agent_release_bytes, self.settings.max_package_bytes)
        chain_raw: bytes | None = None
        try:
            # Revoked keys too: a release they signed is refused with that reason, not "unknown key".
            doc = verify_release_doc(raw, sig, self.trust.known, *limits)
        except SignatureError:
            # K3: the content track never rotates keys, so it never fetches a rotation chain either.
            if remote.content_only or not remote.has(release_keys.CHAIN_NAME):
                raise
            try:
                chain_raw = remote.get(release_keys.CHAIN_NAME, release_keys.MAX_DOC_BYTES)
            except SyncError:
                raise
            added = release_keys.extend(
                set(self.trust.trusted), set(self.trust.revoked), release_keys.parse_chain(chain_raw)
            )
            if not added:
                raise
            doc = verify_release_doc(raw, sig, [*self.trust.known, *added], *limits)
        if doc.key in self.trust.revoked:
            raise ReleaseError(self._revoked_reason(doc.key))
        found = Verified(doc=doc, remote=remote, digest=digest, chain_raw=chain_raw)
        if doc.chain is not None:
            listed = self._small(remote, doc.chain)
            if chain_raw is not None and listed != chain_raw:
                raise ReleaseError(f"{release_keys.CHAIN_NAME} changed while it was read")
            found.chain_raw = listed
        if doc.keyring is not None:
            found.keyring = release_keys.parse_keyring(self._small(remote, doc.keyring))
        return found

    def _apply_trust(self, v: Verified) -> bool:
        """Check a verified release against the CURRENT trust (an older release of the run may have revoked its
        key or the key its chain starts from) and apply what it brings: the keys of its chain and keyring, its
        revocations. False (refused, nothing applied) when it may not be used."""
        doc, remote = v.doc, v.remote
        trusted, revoked = set(self.trust.trusted), set(self.trust.revoked)
        links = release_keys.parse_chain(v.chain_raw) if v.chain_raw else []
        via_chain = release_keys.extend(trusted, revoked, links)
        reason = None
        if doc.key in revoked:
            reason = self._revoked_reason(doc.key)
        elif doc.key not in trusted and doc.key not in via_chain:
            reason = (
                "release.json is signed by a key that is no longer trusted (its rotation link starts at a revoked key)"
            )
        ring = v.keyring
        if reason is None and ring is not None:
            if doc.key in ring.revoked:
                reason = f"{release_keys.KEYRING_NAME} revokes the key that signed this release.json"
            elif not ((trusted | set(via_chain) | set(ring.keys)) - revoked - set(ring.revoked)):
                reason = f"{release_keys.KEYRING_NAME} would leave no trusted release key"
        if reason is not None:
            self._reject(remote.ref, RELEASE_JSON, reason, sha256=v.digest, cache=True)
            return False
        changes: list[dict[str, str]] = []
        with session_scope() as db:
            if not renew_lease(db, self.owner):
                raise LeaseLost
            # Chain keys are learned when the release needed them or lists the chain (authenticated twice then).
            if doc.key in via_chain or doc.chain is not None:
                for key, source in via_chain.items():
                    if release_keys.learn(
                        db, key, via="chain", learned_from=source, version=doc.version, ref=remote.ref
                    ):
                        changes.append({"key": key, "change": "trusted", "via": "chain", "learned_from": source})
            for key in ring.keys if ring else []:
                if key in revoked or key in ring.revoked or key in trusted:
                    continue  # a root stays a root: taking it out of the environment still untrusts it
                if release_keys.learn(
                    db, key, via="keyring", learned_from=doc.key, version=doc.version, ref=remote.ref
                ):
                    changes.append({"key": key, "change": "trusted", "via": "keyring", "learned_from": doc.key})
            for key in ring.revoked if ring else []:
                if release_keys.revoke(db, key, revoked_by=doc.key, version=doc.version, ref=remote.ref):
                    changes.append({"key": key, "change": "revoked", "via": "keyring", "learned_from": doc.key})
            for change in changes:
                _audit(
                    db,
                    outcome="success",
                    target_id=None,
                    action=TRUST_ACTION,
                    detail={
                        **change,
                        "fingerprint": release_keys.fingerprint(change["key"]),
                        "version": doc.version,
                        "release": remote.ref,
                        "root": change["key"] in self.roots,
                    },
                )
        if changes:
            for change in changes:
                log_event(logger, logging.WARNING, "release_sync.key_trust", release=remote.ref, **change)
            self._reload_trust()
        return True

    def _withdraw_revoked(self) -> None:
        """Releases already stored whose payload a revoked key signed stop being installable and served now (the
        operator's withdrawal: an import never brings them back)."""
        if not self.trust.revoked:
            return
        with session_scope() as db:
            if not renew_lease(db, self.owner):
                raise LeaseLost
            doomed = (
                db.execute(
                    select(AgentRelease)
                    .where(AgentRelease.release_key.in_(list(self.trust.revoked)), AgentRelease.withdrawn_at.is_(None))
                    .with_for_update()
                )
                .scalars()
                .all()
            )
            for row in doomed:
                row.withdrawn_at = utc_now()
                _audit(
                    db,
                    outcome="success",
                    target_id=str(row.id),
                    action="agent_release.withdraw",
                    detail={
                        "version": row.version,
                        "arch": row.arch,
                        "channel": row.channel,
                        "reason": "release_key_revoked",
                        "release_key": row.release_key,
                    },
                )
                log_event(logger, logging.WARNING, "release_sync.withdrawn_revoked", version=row.version, arch=row.arch)

    def _newest(
        self, candidates: list[tuple[ReleaseDoc, RemoteRelease, AssetRef]]
    ) -> list[tuple[ReleaseDoc, RemoteRelease, AssetRef]]:
        """Per (arch, channel), the ``_KEEP`` newest by SIGNED version; the same payload listed twice
        is considered once."""
        by_group: dict[tuple[str, str], dict[str, tuple[ReleaseDoc, RemoteRelease, AssetRef]]] = {}
        for doc, remote, asset in candidates:
            group = by_group.setdefault((asset.arch, doc.channel), {})
            group.setdefault(asset.sha256, (doc, remote, asset))
        chosen = []
        for group in by_group.values():
            ordered = sorted(group.values(), key=lambda c: version_key(c[0].version), reverse=True)
            chosen.extend(ordered[: self.settings.agent_release_keep])
        return sorted(chosen, key=lambda c: version_key(c[0].version), reverse=True)

    def _renew(self) -> None:
        """Extend the lease (and the liveness file); LeaseLost when another instance holds it."""
        with session_scope() as db:
            held = renew_lease(db, self.owner)
        if not held:
            raise LeaseLost
        _alive()

    def _import(self, doc: ReleaseDoc, remote: RemoteRelease, asset: AssetRef) -> None:
        target_dir = release_dir(package_dir())
        with session_scope() as db:
            same = db.execute(select(AgentRelease).where(AgentRelease.sha256 == asset.sha256)).scalar_one_or_none()
            clash = db.execute(
                select(AgentRelease).where(AgentRelease.version == doc.version, AgentRelease.arch == asset.arch)
            ).scalar_one_or_none()
            # A release this importer pruned (never one an operator withdrew) whose file is gone comes back
            # when it is again among the newest kept: e.g. a higher version from another source was withdrawn.
            restore = (
                same.id
                if same is not None
                and not (target_dir / stored_name(asset.sha256)).exists()
                and _pruned_by_sync(db, same)
                else None
            )
        if same is not None and restore is None:
            if (
                doc.channel == "stable"
                and same.channel == "beta"
                and (same.version, same.arch) == (doc.version, asset.arch)
            ):
                self._promote_channel(same.id, doc, remote)
            self.out.skipped += 1
            return
        if restore is None and clash is not None:
            self._reject(
                remote.ref,
                asset.name,
                f"version {doc.version} ({asset.arch}) is already registered with other bytes",
                sha256=asset.sha256,
                cache=True,
            )
            return
        if self._known(asset.sha256):
            return
        if not remote.has(asset.name):
            self.out.failed.append({"release": remote.ref, "asset": asset.name, "reason": "not in the release (yet)"})
            return
        target_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".import-")
        try:
            try:
                with os.fdopen(fd, "wb") as fh:
                    size = remote.download(asset.name, fh, asset.size, self._renew)
            except SyncError as exc:
                self.out.failed.append({"release": remote.ref, "asset": asset.name, "reason": str(exc)[:300]})
                return
            except ReleaseError as exc:
                self._reject(
                    remote.ref, asset.name, str(exc), sha256=asset.sha256, cache=True, retry_after_s=MISMATCH_RETRY_S
                )
                return
            digest = _sha256_file(Path(tmp))
            if size != asset.size or digest != asset.sha256:
                # TLS rules out transfer corruption: the source serves other bytes than the signed
                # release.json says. Tried again after a day (the CI may re-upload the asset).
                self._reject(
                    remote.ref,
                    asset.name,
                    "the download does not match the sha256/size of release.json",
                    sha256=asset.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                )
                return
            try:
                verified = verify_payload(Path(tmp), self.keys)
            except ReleaseError as exc:
                self._reject(remote.ref, asset.name, str(exc), sha256=asset.sha256, cache=True)
                return
            if verified.version != doc.version or verified.arch != asset.arch:
                self._reject(
                    remote.ref,
                    asset.name,
                    f"the signed manifest says {verified.version} ({verified.arch}), the asset name says "
                    f"{doc.version} ({asset.arch})",
                    sha256=asset.sha256,
                    cache=True,
                )
                return
            if restore is not None:
                self._restore(Path(tmp), target_dir, restore, remote, asset)
            else:
                self._store(Path(tmp), target_dir, doc, remote, asset, verified)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _promote_channel(self, release_id: uuid.UUID, doc: ReleaseDoc, remote: RemoteRelease) -> None:
        """The agent's ``promote_to_stable.sh`` re-signs the SAME payloads in a stable release.json: the stored beta
        row becomes stable (never the other way round) and follows the auto-promotion of its architecture."""
        with session_scope() as db:
            if not renew_lease(db, self.owner):
                raise LeaseLost
            row = db.get(AgentRelease, release_id, with_for_update=True)
            if row is None or row.channel != "beta":
                return
            auto = selections(db, default_auto_promote=self.settings.agent_release_auto_promote)
            promote = row.promoted_at is None and row.arch in auto and auto[row.arch].auto_promote
            row.channel = "stable"
            if promote:
                row.promoted_at = utc_now()
            _audit(
                db,
                outcome="success",
                target_id=str(row.id),
                action=CHANNEL_ACTION,
                detail={
                    "version": row.version,
                    "arch": row.arch,
                    "from": "beta",
                    "to": "stable",
                    "release": remote.ref,
                    "commit": doc.commit,
                    "auto_promoted": promote,
                },
            )
            entry = {"release": remote.ref, "version": row.version, "arch": row.arch}
        log_event(logger, logging.INFO, "release_sync.channel_promoted", **entry)

    def _import_gpl(self, doc: ReleaseDoc, remote: RemoteRelease, asset: AssetRef) -> None:
        """The GPL source of a release whose payloads the platform stores: once per version, checked against the
        signed release.json, served at ``/pkg/gpl/<name>`` (the offer the payloads carry points there)."""
        with session_scope() as db:
            stored_versions = db.execute(
                select(AgentRelease.id).where(AgentRelease.version == doc.version, AgentRelease.source != "upload")
            ).first()
            row = db.get(AgentReleaseGplSource, asset.name)
            other = db.execute(
                select(AgentReleaseGplSource).where(AgentReleaseGplSource.sha256 == asset.sha256)
            ).scalar_one_or_none()
        target_dir = release_dir(package_dir())
        if stored_versions is None:
            return  # no payload of this version here: nothing to offer the source of
        if row is not None and row.sha256 == asset.sha256 and (target_dir / gpl_stored_name(row.sha256)).exists():
            self.out.skipped += 1
            return
        if (row is not None and row.sha256 != asset.sha256) or (other is not None and other.name != asset.name):
            self._reject(
                remote.ref,
                asset.name,
                f"GPL source {asset.name} is already registered with other bytes",
                sha256=asset.sha256,
                cache=True,
                action=GPL_ACTION,
            )
            return
        if self._known(asset.sha256):
            return
        if not remote.has(asset.name):
            self.out.failed.append({"release": remote.ref, "asset": asset.name, "reason": "not in the release (yet)"})
            return
        target_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".import-")
        try:
            try:
                with os.fdopen(fd, "wb") as fh:
                    size = remote.download(asset.name, fh, asset.size, self._renew)
            except SyncError as exc:
                self.out.failed.append({"release": remote.ref, "asset": asset.name, "reason": str(exc)[:300]})
                return
            except ReleaseError as exc:
                self._reject(
                    remote.ref,
                    asset.name,
                    str(exc),
                    sha256=asset.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                    action=GPL_ACTION,
                )
                return
            with open(tmp, "rb") as fh:
                magic = fh.read(2)
            if size != asset.size or _sha256_file(Path(tmp)) != asset.sha256:
                self._reject(
                    remote.ref,
                    asset.name,
                    "the download does not match the sha256/size of release.json",
                    sha256=asset.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                    action=GPL_ACTION,
                )
                return
            if magic != b"\x1f\x8b":
                self._reject(
                    remote.ref, asset.name, "not a gzip file", sha256=asset.sha256, cache=True, action=GPL_ACTION
                )
                return
            with session_scope() as db:
                if not renew_lease(db, self.owner):
                    raise LeaseLost
                if db.get(AgentReleaseGplSource, asset.name) is None:
                    db.add(
                        AgentReleaseGplSource(
                            name=asset.name,
                            version=doc.version,
                            sha256=asset.sha256,
                            size=asset.size,
                            source=self.source.kind,
                            source_ref=remote.ref[:512],
                        )
                    )
                    db.flush()
                os.replace(tmp, target_dir / gpl_stored_name(asset.sha256))
                _audit(
                    db,
                    outcome="success",
                    target_id=None,
                    action=GPL_ACTION,
                    detail={"name": asset.name, "version": doc.version, "sha256": asset.sha256, "release": remote.ref},
                )
            log_event(logger, logging.INFO, "release_sync.gpl_imported", release=remote.ref, asset=asset.name)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _restore(
        self, tmp: Path, target_dir: Path, release_id: uuid.UUID, remote: RemoteRelease, asset: AssetRef
    ) -> None:
        """Bring back a release this importer pruned: the verified payload returns to the store and the row is
        installable again (prune runs right after, per source, and decides with the current set)."""
        with session_scope() as db:
            if not renew_lease(db, self.owner):
                raise LeaseLost
            row = db.get(AgentRelease, release_id, with_for_update=True)
            if row is None or row.withdrawn_at is None or row.sha256 != asset.sha256 or not _pruned_by_sync(db, row):
                self.out.skipped += 1
                return
            os.replace(tmp, target_dir / stored_name(asset.sha256))
            row.withdrawn_at = None
            _audit(
                db,
                outcome="success",
                target_id=str(row.id),
                action=RESTORE_ACTION,
                detail={"version": row.version, "arch": row.arch, "channel": row.channel, "release": remote.ref},
            )
            entry = {"release": remote.ref, "asset": asset.name, "version": row.version, "id": str(row.id)}
        self.out.restored.append(entry)
        log_event(logger, logging.INFO, "release_sync.restored", **entry)

    def _store(
        self, tmp: Path, target_dir: Path, doc: ReleaseDoc, remote: RemoteRelease, asset: AssetRef, v: VerifiedRelease
    ) -> None:
        now = utc_now()
        with session_scope() as db:
            # Under the lease, in this transaction: the row lock taken by the renewal keeps another
            # instance from taking the lease until this release is committed.
            if not renew_lease(db, self.owner):
                raise LeaseLost
            auto = selections(db, default_auto_promote=self.settings.agent_release_auto_promote)
            promote = auto[asset.arch].auto_promote if asset.arch in auto else False
            release = AgentRelease(
                version=v.version,
                arch=v.arch,
                sha256=asset.sha256,
                size=asset.size,
                manifest_sha256=v.manifest_sha256,
                installer_sha256=v.installer_sha256,
                release_key=v.release_key,
                mode=v.mode,
                contents=v.contents,
                uploaded_by=None,
                uploaded_at=now,
                channel=doc.channel,
                source=self.source.kind,
                source_ref=remote.ref[:512],
                published_at=to_utc(doc.published_at),
                promoted_at=now if promote else None,
                engine_abi=asset.engine_abi,
            )
            db.add(release)
            db.flush()
            os.replace(tmp, target_dir / stored_name(asset.sha256))
            _audit(
                db,
                outcome="success",
                target_id=str(release.id),
                detail={
                    "version": release.version,
                    "arch": release.arch,
                    "channel": release.channel,
                    "sha256": release.sha256,
                    "release": remote.ref,
                    "commit": doc.commit,
                    "release_key": release.release_key,
                    "auto_promoted": promote,
                    **({"engine_abi": asset.engine_abi} if asset.engine_abi is not None else {}),
                    # agent W1.7: the content packs the same release.json lists (stored and audited on
                    # their own, av_content.import) and how many of its av_content assets were refused
                    **({"av_content": [c.summary() for c in doc.content]} if doc.content else {}),
                    **({"av_content_refused": len(doc.content_refused)} if doc.content_refused else {}),
                },
            )
            entry = {"release": remote.ref, "asset": asset.name, "version": release.version, "id": str(release.id)}
        self.out.imported.append(entry)
        log_event(logger, logging.INFO, "release_sync.imported", **entry)

    # ------------------------------------------------------------------------- Windows MSIs

    def _import_msi(self, doc: ReleaseDoc, remote: RemoteRelease, asset: AssetRef) -> None:
        """Attach ``OpenEDRAgent-<v>-windows-x86_64.msi`` to the stored Windows release of the same version: once,
        idempotently (the same bytes again are skipped; other bytes for a release that has an MSI are refused)."""
        with session_scope() as db:
            release = db.execute(
                select(AgentRelease).where(AgentRelease.version == doc.version, AgentRelease.arch == asset.arch)
            ).scalar_one_or_none()
            current = release.msi_sha256 if release is not None else None
        if release is None:
            # Its payload is not stored (refused, pruned or not imported yet): nothing to attach it to.
            self.out.skipped += 1
            return
        refill = (
            current == asset.sha256
            and release.withdrawn_at is None
            and not (release_dir(package_dir()) / msi_stored_name(asset.sha256)).exists()
        )
        if current == asset.sha256 and not refill:
            # Existing imports can acquire the independently verified vendor proof without
            # changing their immutable MSI bytes. This also upgrades older stored releases.
            if doc.raw and len(doc.signature) == 64:
                with session_scope() as db:
                    row = db.get(AgentRelease, release.id, with_for_update=True)
                    if (
                        row is not None
                        and row.msi_sha256 == asset.sha256
                        and (row.msi_release_document != doc.raw or row.msi_release_signature != doc.signature)
                    ):
                        row.msi_release_document = doc.raw
                        row.msi_release_signature = doc.signature
            self.out.skipped += 1
            return
        if current is not None and not refill:
            self._reject(
                remote.ref,
                asset.name,
                f"the {doc.version} ({asset.arch}) release already has another MSI",
                sha256=asset.sha256,
                cache=True,
                action=MSI_ACTION,
            )
            return
        if self._known(asset.sha256):
            return
        if not remote.has(asset.name):
            self.out.failed.append({"release": remote.ref, "asset": asset.name, "reason": "not in the release (yet)"})
            return
        target_dir = release_dir(package_dir())
        target_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".import-")
        try:
            try:
                with os.fdopen(fd, "wb") as fh:
                    size = remote.download(asset.name, fh, asset.size, self._renew)
            except SyncError as exc:
                self.out.failed.append({"release": remote.ref, "asset": asset.name, "reason": str(exc)[:300]})
                return
            except ReleaseError as exc:
                self._reject(
                    remote.ref,
                    asset.name,
                    str(exc),
                    sha256=asset.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                    action=MSI_ACTION,
                )
                return
            if size != asset.size or _sha256_file(Path(tmp)) != asset.sha256:
                self._reject(
                    remote.ref,
                    asset.name,
                    "the download does not match the sha256/size of release.json",
                    sha256=asset.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                    action=MSI_ACTION,
                )
                return
            try:
                check_msi(Path(tmp))
            except ReleaseError as exc:
                self._reject(remote.ref, asset.name, str(exc), sha256=asset.sha256, cache=True, action=MSI_ACTION)
                return
            with session_scope() as db:
                if not renew_lease(db, self.owner):
                    raise LeaseLost
                row = db.execute(
                    select(AgentRelease)
                    .where(AgentRelease.version == doc.version, AgentRelease.arch == asset.arch)
                    .with_for_update()
                ).scalar_one_or_none()
                if row is None or (row.msi_sha256 is not None and not (refill and row.msi_sha256 == asset.sha256)):
                    self.out.skipped += 1
                    return
                row.msi_sha256, row.msi_size = asset.sha256, asset.size
                if doc.raw and len(doc.signature) == 64:
                    row.msi_release_document, row.msi_release_signature = doc.raw, doc.signature
                os.replace(tmp, target_dir / msi_stored_name(asset.sha256))
                _audit(
                    db,
                    outcome="success",
                    target_id=str(row.id),
                    action=MSI_ACTION,
                    detail={
                        "version": row.version,
                        "arch": row.arch,
                        "msi_sha256": asset.sha256,
                        "size": asset.size,
                        "release": remote.ref,
                        **({"restored": True} if refill else {}),
                    },
                )
                entry = {"release": remote.ref, "asset": asset.name, "version": row.version, "id": str(row.id)}
            self.out.msi_imported.append(entry)
            log_event(logger, logging.INFO, "release_sync.msi_imported", **entry)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ------------------------------------------------------------------------- AV content packs

    def _newest_content(
        self, candidates: list[tuple[ReleaseDoc, RemoteRelease, av_content.ContentAsset]]
    ) -> list[tuple[ReleaseDoc, RemoteRelease, av_content.ContentAsset]]:
        """Per content slot (K3: a legacy name and its ``*-authored`` twin are one), the ``KEEP`` highest SIGNED
        sequences; the same pack listed twice once."""
        by_channel: dict[str, dict[str, tuple[ReleaseDoc, RemoteRelease, av_content.ContentAsset]]] = {}
        for doc, remote, pack in candidates:
            by_channel.setdefault(av_content.slot(pack.channel), {}).setdefault(pack.sha256, (doc, remote, pack))
        chosen = []
        for group in by_channel.values():
            ordered = sorted(group.values(), key=lambda c: c[2].sequence, reverse=True)
            chosen.extend(ordered[: self.settings.av_content_keep])
        return sorted(chosen, key=lambda c: (c[2].channel, -c[2].sequence))

    def _import_content(self, doc: ReleaseDoc, remote: RemoteRelease, pack: av_content.ContentAsset) -> None:
        with session_scope() as db:
            same = db.execute(select(AvContentPack).where(AvContentPack.sha256 == pack.sha256)).scalar_one_or_none()
            # K3: equivocation and the sequence jump are judged per SLOT (the host keeps one floor per slot).
            same_slot = AvContentPack.channel.in_(av_content.slot_channels(pack.channel))
            clash = (
                db.execute(select(AvContentPack).where(same_slot, AvContentPack.sequence == pack.sequence).limit(1))
                .scalars()
                .first()
            )
            top = db.execute(
                select(AvContentPack.sequence, AvContentPack.imported_at)
                .where(same_slot)
                .order_by(AvContentPack.sequence.desc())
                .limit(1)
            ).first()
            highest, highest_at = (top[0], top[1]) if top is not None else (None, None)
        if same is not None:
            self.out.skipped += 1
            return
        if clash is not None:
            self._reject(
                remote.ref,
                pack.name,
                f"content {pack.channel} sequence {pack.sequence} is already registered with other bytes",
                sha256=pack.sha256,
                cache=True,
                action=CONTENT_ACTION,
            )
            return
        if self._known(pack.sha256):
            return
        jump = av_content.sequence_jump(highest, pack, highest_at=highest_at)
        if jump is not None:
            # refused before any download; remembered for a day only, because the plausible bound of the
            # scheme grows with time and with the packs stored meanwhile
            self._reject(
                remote.ref,
                pack.name,
                jump,
                sha256=pack.sha256,
                cache=True,
                retry_after_s=MISMATCH_RETRY_S,
                action=CONTENT_ACTION,
            )
            return
        if not remote.has(pack.name):
            self.out.failed.append({"release": remote.ref, "asset": pack.name, "reason": "not in the release (yet)"})
            return
        target_dir = av_content.content_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".import-")
        try:
            try:
                with os.fdopen(fd, "wb") as fh:
                    size = remote.download(pack.name, fh, pack.size, self._renew)
            except SyncError as exc:
                self.out.failed.append({"release": remote.ref, "asset": pack.name, "reason": str(exc)[:300]})
                return
            except ReleaseError as exc:
                self._reject(
                    remote.ref,
                    pack.name,
                    str(exc),
                    sha256=pack.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                    action=CONTENT_ACTION,
                )
                return
            if size != pack.size or _sha256_file(Path(tmp)) != pack.sha256:
                self._reject(
                    remote.ref,
                    pack.name,
                    "the download does not match the sha256/size of release.json",
                    sha256=pack.sha256,
                    cache=True,
                    retry_after_s=MISMATCH_RETRY_S,
                    action=CONTENT_ACTION,
                )
                return
            try:
                header = av_content.read_header(Path(tmp))
                av_content.check_matches(header, pack)
            except ReleaseError as exc:
                self._reject(remote.ref, pack.name, str(exc), sha256=pack.sha256, cache=True, action=CONTENT_ACTION)
                return
            self._store_content(Path(tmp), target_dir, doc, remote, pack, header)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _store_content(
        self,
        tmp: Path,
        target_dir: Path,
        doc: ReleaseDoc,
        remote: RemoteRelease,
        pack: av_content.ContentAsset,
        header: av_content.PackHeader,
    ) -> None:
        with session_scope() as db:
            if not renew_lease(db, self.owner):
                raise LeaseLost
            row = AvContentPack(
                channel=pack.channel,
                sequence=pack.sequence,
                version=header.version,
                min_engine=pack.min_engine,
                sha256=pack.sha256,
                size=pack.size,
                release_version=doc.version,
                source="index" if remote.content_only else self.source.kind,
                source_ref=remote.ref[:512],
                imported_at=utc_now(),
            )
            db.add(row)
            db.flush()
            os.replace(tmp, target_dir / av_content.stored_name(pack.sha256))
            audit.record(
                db,
                action="av_content.import",
                actor_type="system",
                actor_id="release-sync",
                tenant_id=None,
                outcome="success",
                target_type="av_content_pack",
                target_id=str(row.id),
                detail={
                    "channel": row.channel,
                    "sequence": row.sequence,
                    "version": row.version,
                    "min_engine": row.min_engine,
                    "sha256": row.sha256,
                    "release": remote.ref,
                    "release_version": doc.version,
                    "content_key_id": header.key_id,
                },
            )
            entry = {
                "release": remote.ref,
                "asset": pack.name,
                "channel": row.channel,
                "sequence": str(row.sequence),
                "id": str(row.id),
            }
        self.out.content_imported.append(entry)
        log_event(logger, logging.INFO, "release_sync.content_imported", **entry)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _pruned_by_sync(db: Session, row: AgentRelease) -> bool:
    """Withdrawn by this importer's prune, not by an operator: its latest withdrawal-type audit says so."""
    if row.withdrawn_at is None or row.source == "upload":
        return False
    last = db.execute(
        select(AuditEvent.action)
        .where(
            AuditEvent.target_type == "agent_release",
            AuditEvent.target_id == str(row.id),
            AuditEvent.action.in_(("agent_release.prune", "agent_release.withdraw", RESTORE_ACTION)),
        )
        .order_by(AuditEvent.at.desc(), AuditEvent.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    return last == "agent_release.prune"


def prune(keep: int) -> int:
    """Per arch, channel and source, keep the ``keep`` newest imported releases (signed version). Older ones are
    withdrawn and their payload file deleted, unless a selection uses or pins them. Uploads are never
    pruned. Returns how many were pruned.

    The files are deleted only once the withdrawal is committed: if the transaction fails, the rows stay
    installable and so must their files."""
    doomed: list[Path] = []
    pruned = 0
    with session_scope() as db:
        sels = selections(db)
        in_use = {s.release.id for s in sels.values() if s.release is not None}
        in_use |= {s.release_id for s in sels.values() if s.release_id is not None}
        rows = (
            db.execute(
                select(AgentRelease)
                .where(AgentRelease.source != "upload", AgentRelease.withdrawn_at.is_(None))
                .with_for_update()
            )
            .scalars()
            .all()
        )
        # Per source too: releases of another source (e.g. a lab index with its own version line) never push
        # the GitHub releases out of the window, nor the other way round.
        groups: dict[tuple[str, str, str], list[AgentRelease]] = {}
        for row in rows:
            groups.setdefault((row.arch, row.channel, row.source), []).append(row)
        for group in groups.values():
            group.sort(key=lambda r: version_key(r.version), reverse=True)
            for row in group[keep:]:
                if row.id in in_use:
                    continue
                row.withdrawn_at = utc_now()
                pruned += 1
                audit.record(
                    db,
                    action="agent_release.prune",
                    actor_type="system",
                    actor_id="release-sync",
                    tenant_id=None,
                    target_type="agent_release",
                    target_id=str(row.id),
                    detail={"version": row.version, "arch": row.arch, "channel": row.channel, "keep": keep},
                )
                doomed.append(release_dir(package_dir()) / stored_name(row.sha256))
                if row.msi_sha256:
                    doomed.append(release_dir(package_dir()) / msi_stored_name(row.msi_sha256))
    for path in doomed:  # committed: nothing selects these releases any more
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
    return pruned


# ----------------------------------------------------------------------------- lease and status


def _ensure_row(db: Session) -> None:
    db.execute(text("INSERT INTO agent_release_sync (id) VALUES (1) ON CONFLICT (id) DO NOTHING"))


def acquire_lease(db: Session, owner: str, now: datetime | None = None) -> bool:
    """Take the single run lease (free, expired, or already ours). Committed by the caller."""
    now = now or utc_now()
    _ensure_row(db)
    got = db.execute(
        update(AgentReleaseSync)
        .where(
            AgentReleaseSync.id == 1,
            (AgentReleaseSync.lease_until.is_(None))
            | (AgentReleaseSync.lease_until < now)
            | (AgentReleaseSync.lease_owner == owner),
        )
        .values(lease_owner=owner, lease_until=now + timedelta(seconds=LEASE_S))
        .returning(AgentReleaseSync.id)
    ).first()
    return got is not None


def renew_lease(db: Session, owner: str) -> bool:
    """Extend our lease. False when another instance holds it (ours expired and it took it over)."""
    result = db.execute(
        update(AgentReleaseSync)
        .where(AgentReleaseSync.id == 1, AgentReleaseSync.lease_owner == owner)
        .values(lease_until=utc_now() + timedelta(seconds=LEASE_S), heartbeat_at=utc_now())
    )
    return bool(getattr(result, "rowcount", 0))


def _source_info(settings: Settings) -> tuple[str | None, str | None]:
    if settings.agent_release_github_repo:
        return "github", settings.agent_release_github_repo
    urls = _index_urls(settings)
    if urls:
        return "index", ",".join(dict.fromkeys(urlsplit(u).hostname or "" for u in urls))[:255]
    return None, None


def heartbeat(settings: Settings | None = None) -> None:
    """The service is alive: what it is configured with (never the token), the configuration warnings the console
    shows (``config_warnings``: an ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` ignored for the distribution server) and when
    it last looked."""
    settings = settings or get_settings()
    kind, name = _source_info(settings)
    warning = licensing.index_token_warning(settings)
    with session_scope() as db:
        _ensure_row(db)
        db.execute(
            update(AgentReleaseSync)
            .where(AgentReleaseSync.id == 1)
            .values(
                heartbeat_at=utc_now(),
                source=kind,
                source_name=name,
                interval_s=settings.agent_release_sync_interval_s,
                config_warnings=[warning] if warning is not None else [],
            )
        )
    _alive()


def _alive() -> None:
    with contextlib.suppress(OSError):
        (Path(tempfile.gettempdir()) / ALIVE_FILENAME).touch()


@dataclass
class _Box:
    """What a run hands back to the status writer: the importer (for its outcome and rejection cache)."""

    importer: "Importer | None" = None


def run_locked(
    settings: Settings,
    owner: str,
    work: Callable[[_Box], tuple[str, str | None]],
    *,
    source: tuple[str | None, str | None] | None = None,
) -> dict[str, Any] | None:
    """One import run under the lease, whatever its source: ``work(box)`` returns ``(outcome, error)`` (and sets
    ``box.importer``); every exception is turned into the run's status, which is then recorded (outcome, error,
    counts, rejections, content age and failure count). None when another instance holds the lease. Used by the
    connected run (:func:`run_once`) and by the air-gap bundle import (``openedr.release_airgap``)."""
    kind, name = source if source is not None else _source_info(settings)
    started = utc_now()
    with session_scope() as db:
        if not acquire_lease(db, owner, started):
            return None
        values: dict[str, Any] = {
            "last_started_at": started,
            "requested_at": None,
            "heartbeat_at": started,
            "interval_s": settings.agent_release_sync_interval_s,
        }
        if source is None:
            values.update(source=kind, source_name=name)
        db.execute(update(AgentReleaseSync).where(AgentReleaseSync.id == 1).values(**values))
    box = _Box()
    outcome, error = "ok", None
    lost = False
    try:
        outcome, error = work(box)
    except LeaseLost:
        # Our lease expired and another instance holds it now: it runs, records the status and imports
        # what we did not. Stop cleanly; the status row is not ours to write.
        lost, outcome, error = True, "busy", LEASE_HELD
        log_event(logger, logging.WARNING, "release_sync.lease_lost", owner=owner)
    except (SyncError, ValueError) as exc:  # ValueError: a refused token (secret_policy), message without it
        outcome, error = "error", str(exc)[:500]
    except Exception as exc:  # the status must say the run failed; the loop goes on
        logger.exception("release sync failed")
        outcome, error = "error", f"{type(exc).__name__}"
    importer = box.importer
    result = importer.out if importer is not None else Outcome()
    finished = utc_now()
    status = {
        "outcome": outcome,
        "error": error,
        "counts": result.counts(),
        "imported": result.imported,
        "rejections": (
            [{**r, "kind": "rejected"} for r in result.rejected + result.rejected_known]
            + [{**r, "kind": "failed"} for r in result.failed]
        )[:MAX_REJECTIONS_SHOWN],
    }
    if lost:
        return status
    cache = importer.cache if importer is not None else None
    with session_scope() as db:
        values = {
            "last_finished_at": finished,
            "last_outcome": outcome,
            "last_error": error,
            "last_counts": status["counts"],
            "last_rejections": status["rejections"],
            "lease_owner": None,
            "lease_until": None,
            "heartbeat_at": finished,
        }
        if outcome in ("ok", "partial"):
            # The source was reached and verified: content is as fresh as the source (the console's content age).
            values["content_updated_at"] = finished
            values["failures_since_ok"] = 0
        elif outcome in ("error", "no_license"):
            values["failures_since_ok"] = AgentReleaseSync.failures_since_ok + 1
        if cache is not None:
            newest = sorted(cache.items(), key=lambda kv: kv[1].get("at", ""), reverse=True)
            values["rejected"] = dict(newest[:MAX_REJECTIONS_CACHED])
        db.execute(
            update(AgentReleaseSync)
            .where(AgentReleaseSync.id == 1, AgentReleaseSync.lease_owner == owner)
            .values(**values)
        )
    log_event(logger, logging.INFO, "release_sync.run", outcome=outcome, error=error, **status["counts"])
    return status


def run_once(
    *, transport: httpx.BaseTransport | None = None, owner: str | None = None, settings: Settings | None = None
) -> dict[str, Any] | None:
    """One import run under the lease. None when another instance holds the lease."""
    quiet_http_clients()  # httpx would log the pre-signed redirect URLs (credentials in the query)
    settings = settings or get_settings()
    owner = owner or f"{socket.gethostname()[:64]}:{os.getpid()}:{uuid.uuid4().hex[:8]}"

    def work(box: _Box) -> tuple[str, str | None]:
        # Once per run at most: the operator token is ignored for the distribution server's tracks.
        ignored = warn_index_token(settings)
        with httpx.Client(transport=transport, timeout=httpx.Timeout(30.0, read=120.0)) as client:
            auth = licensing.import_authorization_now(settings)
            no_auth = (
                f"no authorization to import ({licensing.NO_IMPORT.get(auth.reason, auth.reason)}): "
                f"get the free license at {settings.license_signup_url}, or import a bundle with a maintenance "
                "credential" + (f". {ignored}" if ignored else "")
            )[:500]
            if not auth.allowed:
                # Every installation holds a SEGARK license (licensing.py): without an EDR license, or a maintenance
                # credential for the tracks, no new release is pulled. What was imported before keeps being served
                # and enrolled devices keep working.
                return "no_license", no_auth
            if (source := build_source(settings, client, auth)) is None:
                if auth.kind == "maintenance":
                    return "no_license", "the maintenance credential does not cover the configured release tracks"
                if auth.kind == "none" and _index_urls(settings):
                    # Only the operator token authorizes, and it does not open the distribution server's tracks.
                    return "no_license", no_auth
                return "not_configured", "no source: set OPENEDR_AGENT_RELEASE_GITHUB_REPO or _INDEX_URL"
            box.importer = Importer(settings, source, owner)
            result = box.importer.run()
            return ("partial" if result.failed or result.rejected or result.rejected_known else "ok"), None

    return run_locked(settings, owner, work)


def due(row: AgentReleaseSync | None, interval_s: int, now: datetime) -> bool:
    if row is None or row.last_started_at is None or row.requested_at is not None:
        return True
    return now >= to_utc(row.last_started_at) + timedelta(seconds=interval_s)


# ----------------------------------------------------------------------------- API helpers


def status_view(db: Session, now: datetime | None = None) -> dict[str, Any]:
    """GET /api/agent-releases/sync. Never contains the token (the API does not even have it)."""
    now = now or utc_now()
    row = db.get(AgentReleaseSync, 1)
    if row is None:
        return {"configured": False, "service_running": False}
    seen = to_utc(row.heartbeat_at) if row.heartbeat_at else None
    if row.requested_at is not None:
        next_run = row.requested_at
    elif row.last_started_at is not None and row.interval_s:
        next_run = to_utc(row.last_started_at) + timedelta(seconds=row.interval_s)
    else:
        next_run = None
    return {
        "configured": row.source is not None,
        "source": row.source,
        "source_name": row.source_name,
        "interval_s": row.interval_s,
        "service_seen_at": iso(seen),
        "service_running": seen is not None and (now - seen).total_seconds() <= SERVICE_STALE_S,
        "running": row.lease_until is not None and to_utc(row.lease_until) > now,
        "requested_at": iso(row.requested_at),
        "next_run_at": iso(next_run),
        "last_started_at": iso(row.last_started_at),
        "last_finished_at": iso(row.last_finished_at),
        "last_outcome": row.last_outcome,
        "last_error": row.last_error,
        "counts": row.last_counts or {},
        "rejections": row.last_rejections or [],
        # imported releases kept per arch, channel and source (the older ones are withdrawn, the rows stay)
        "keep": get_settings().agent_release_keep,
        # configuration warnings of the service (its heartbeat): e.g. OPENEDR_AGENT_RELEASE_INDEX_TOKEN ignored for
        # the distribution server, whose tracks take the license from Administração › Licença. Never a token.
        "warnings": list(row.config_warnings or []),
        # release-key trust (docs/features/release-key-rotation.md): roots, learned and revoked keys
        "release_keys": release_keys.view(db, get_settings().agent_release_public_keys),
    }


def content_view(db: Session, now: datetime | None = None) -> dict[str, Any]:
    """The console's content freshness: when content was last brought up to date (a run that reached and verified the
    source, or an air-gap bundle), its age in days, the last outcome and the failures since the last good run."""
    now = now or utc_now()
    row = db.get(AgentReleaseSync, 1)
    if row is None:
        return {"updated_at": None, "age_days": None, "last_outcome": None, "last_error": None, "failures": 0}
    updated = to_utc(row.content_updated_at) if row.content_updated_at else None
    return {
        "updated_at": iso(updated),
        "age_days": max(0, int((now - updated).total_seconds() // 86400)) if updated is not None else None,
        "last_outcome": row.last_outcome,
        "last_error": row.last_error,
        "last_finished_at": iso(row.last_finished_at),
        "failures": int(row.failures_since_ok or 0),
    }


def request_run(db: Session, user_id: uuid.UUID) -> None:
    """The console's "Sincronizar agora": the service picks it up at its next poll (``POLL_S``)."""
    _ensure_row(db)
    db.execute(
        update(AgentReleaseSync).where(AgentReleaseSync.id == 1).values(requested_at=utc_now(), requested_by=user_id)
    )


# ----------------------------------------------------------------------------- service


def content_rollback_once() -> list[uuid.UUID]:
    """The content rollback job (openedr/content_rings.py) in its own transaction: it only pauses a slot's track and
    opens a request for a platform administrator (security review A1); it never withdraws a pack by itself. Returns
    the ids of the packs whose request it opened."""
    with session_scope() as db:
        return content_rings.check_rollback(db)


def serve(stop: Callable[[], bool], *, sleep: Callable[[float], None] = time.sleep) -> None:
    settings = get_settings()
    next_rollback_check = 0.0
    while not stop():
        try:
            heartbeat(settings)
            with session_scope() as db:
                row = db.get(AgentReleaseSync, 1)
                run = due(row, settings.agent_release_sync_interval_s, utc_now())
            if run:
                run_once(settings=settings)
            else:
                # Cheap and idempotent: catches any change whose own catalog refresh did not happen.
                with session_scope() as db:
                    agent_updates.refresh_catalogs(db, actor_type="system", actor_id="release-sync", reason="reconcile")
            if time.monotonic() >= next_rollback_check:
                next_rollback_check = time.monotonic() + settings.content_rollback_interval_s
                content_rollback_once()
        except Exception:  # a database outage must not end the service
            logger.exception("release sync loop error")
        for _ in range(POLL_S):
            if stop():
                return
            sleep(1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m openedr.release_sync", description=__doc__.split("\n")[0])
    parser.add_argument("--once", action="store_true", help="run one import now and exit")
    parser.add_argument(
        "--import-bundle",
        metavar="FILE.tar",
        help="air-gap: import a /v1/bundle/<track>/<release-id>.tar file (same checks as a connected run, no network)",
    )
    args = parser.parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    if args.import_bundle:
        from openedr import release_airgap

        result = release_airgap.import_bundle(Path(args.import_bundle), settings=settings)
        print(json.dumps({k: result[k] for k in ("outcome", "error", "counts")}))
        return 0 if result["outcome"] in ("ok", "partial") else 1
    if args.once:
        heartbeat(settings)
        result = run_once(settings=settings)
        if result is None or result["outcome"] == "busy":
            print(json.dumps({"outcome": "busy", "error": LEASE_HELD}))
            return 75
        print(json.dumps({k: result[k] for k in ("outcome", "error", "counts")}))
        return 0 if result["outcome"] in ("ok", "partial") else 1
    stopping = False

    def _stop(*_: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log_event(logger, logging.INFO, "release_sync.start", source=_source_info(settings)[0], arches=list(TARGETS))
    warn_index_token(settings)  # at start, then once per run at most (run_once)
    serve(lambda: stopping)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
