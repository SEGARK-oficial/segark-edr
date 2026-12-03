"""The release importer against the SEGARK distribution server (``dist``, contract K1; docs/features/
agent-releases.md §3.3): the license JWT as Bearer, absolute same-origin index entries, two indexes (the
``agent-*`` and ``content-*`` tracks) in one run, and large assets redirected to a bucket on another origin
that never sees the license.

``test_imports_from_a_real_dist_process`` is opt-in: it runs only when a real ``dist`` process is up
(``OPENEDR_DIST_E2E_*``, set by the commercial repository's ``tools/dist_e2e/run_e2e.sh``), publishes with
the agent's ``release/dist_publish.sh`` and imports through real HTTP."""

import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from sqlalchemy import select

from openedr import licensing, release_sync
from openedr.db import session_scope
from openedr.models import AvContentPack
from openedr.settings import get_settings
from tests.release_helpers import make_savc, sha256_hex
from tests.test_release_sync import ci_release, rows
from tests.test_release_sync import no_packs as no_packs  # a fixture

HOST = "dl.segark.test"
BUCKET = "bucket.storage.test"


def content_release(site: dict[str, Any], version: str, sequence: int) -> dict[str, bytes]:
    """A content-only release.json (contract K3: only ``kind: av_content`` assets)."""
    packs = {
        f"av-content-{ch}-{sequence}.savc": make_savc(channel=ch, sequence=sequence) for ch in ("signatures", "hashes")
    }
    assets = []
    for name, data in packs.items():
        ch = name.split("-")[2]
        assets.append(
            {
                "name": name,
                "arch": "any",
                "kind": "av_content",
                "sha256": sha256_hex(data),
                "size": len(data),
                "sequence": sequence,
                "channel": ch,
                "min_engine": 1,
            }
        )
    doc = {
        "v": 1,
        "version": version,
        "channel": "beta",
        "commit": "0123456789abcdef",
        "published_at": "2026-11-02T12:00:00Z",
        "assets": assets,
    }
    raw = json.dumps(doc, indent=2).encode()
    return {"release.json": raw, "release.json.sig": site["sk"].sign(raw), **packs}


class FakeDist:
    """The K1 read side: index.json per track (absolute URLs), release.json/.sig inline, assets by 302 to a
    pre-signed bucket URL. Only the license opens anything on the dist host."""

    def __init__(self, license_jwt: str) -> None:
        self.license = license_jwt
        self.tracks: dict[str, list[str]] = {}
        self.releases: dict[str, dict[str, bytes]] = {}
        self.blobs: dict[str, bytes] = {}
        self.stamps: dict[str, tuple[bytes, bytes]] = {}
        self.requests: list[httpx.Request] = []

    def publish(self, track: str, release_id: str, files: dict[str, bytes]) -> None:
        self.releases[release_id] = files
        for data in files.values():
            self.blobs[hashlib.sha256(data).hexdigest()] = data
        self.tracks.setdefault(track, []).insert(0, f"https://{HOST}/v1/r/{release_id}/release.json")

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if request.url.host == BUCKET:
            if "X-Amz-Signature" not in str(request.url):
                return httpx.Response(403)
            data = self.blobs.get(path.rsplit("/", 1)[1])
            return httpx.Response(200, content=data) if data is not None else httpx.Response(404)
        if request.url.host != HOST:
            return httpx.Response(404)
        if request.headers.get("authorization") != f"Bearer {self.license}":
            return httpx.Response(401, json={"error": "licença inválida"})
        parts = path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "v1" and parts[2] in ("timestamp.json", "timestamp.json.sig"):
            found = self.stamps.get(parts[1])
            if found is None:
                return httpx.Response(404)
            return httpx.Response(200, content=found[1] if parts[2].endswith(".sig") else found[0])
        if len(parts) == 3 and parts[0] == "v1" and parts[2] == "index.json":
            return httpx.Response(200, json=self.tracks.get(parts[1], []))  # a track with nothing yet
        if len(parts) == 4 and parts[:2] == ["v1", "r"] and parts[2] in self.releases:
            files = self.releases[parts[2]]
            name = parts[3]
            if name not in files:
                return httpx.Response(404)
            if name in ("release.json", "release.json.sig"):
                return httpx.Response(200, content=files[name])
            sha = hashlib.sha256(files[name]).hexdigest()
            return httpx.Response(
                302, headers={"Location": f"https://{BUCKET}/blobs/sha256/{sha[:2]}/{sha}?X-Amz-Signature=abc"}
            )
        return httpx.Response(404)


@pytest.fixture
def dist(site, monkeypatch):
    # The license lives in the database only (console: Administração › Licença; the suite stores one, conftest).
    license_jwt = licensing.read_stored_token()
    assert license_jwt
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"https://{HOST}/v1/agent-beta/index.json")
    monkeypatch.setattr(s, "agent_release_content_index_url", f"https://{HOST}/v1/content-beta/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", None)
    # Optional here so the transport tests need no timestamp; unset, a dist track requires one (tests below).
    monkeypatch.setattr(s, "agent_release_require_timestamp", False)
    monkeypatch.setattr(s, "agent_release_auto_promote", True)
    monkeypatch.setattr(s, "agent_release_keep", 5)
    return FakeDist(license_jwt)


def test_imports_agent_and_content_tracks_with_the_license_never_sent_to_the_bucket(dist, site, no_packs):
    dist.publish("agent-beta", "v3.9.0", ci_release(site, "3.9.0", channel="beta", arches=("x86_64",)))
    dist.publish("content-beta", "content-7100", content_release(site, "content-7100", 7100))
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out is not None and out["outcome"] == "ok", out
    assert out["counts"]["imported"] == 1 and out["counts"]["content_imported"] == 2, out
    row = rows()[("3.9.0", "x86_64")]
    assert row.source == "index" and row.source_ref == f"https://{HOST}/v1/r/v3.9.0/release.json"
    with session_scope() as db:
        packs = {(p.channel, p.sequence) for p in db.execute(select(AvContentPack)).scalars()}
    assert packs == {("signatures", 7100), ("hashes", 7100)}
    on_dist = [r for r in dist.requests if r.url.host == HOST]
    on_bucket = [r for r in dist.requests if r.url.host == BUCKET]
    assert on_dist and all(r.headers.get("authorization") == f"Bearer {dist.license}" for r in on_dist)
    assert on_bucket and all("authorization" not in r.headers for r in on_bucket)
    # both index URLs were read in one run; the status names the host once
    assert {r.url.path for r in on_dist if r.url.path.endswith("index.json")} == {
        "/v1/agent-beta/index.json",
        "/v1/content-beta/index.json",
    }
    with session_scope() as db:
        from openedr.models import AgentReleaseSync

        st = db.get(AgentReleaseSync, 1)
        assert st.source == "index" and st.source_name == HOST
    # second run: everything already stored, nothing downloaded from the bucket again
    before = len(on_bucket)
    again = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert again["outcome"] == "ok", again
    assert again["counts"]["imported"] == 0 and again["counts"]["content_imported"] == 0, again
    assert len([r for r in dist.requests if r.url.host == BUCKET]) == before


def test_a_refused_license_is_an_error_run_and_imports_nothing(dist, site, monkeypatch):
    dist.publish("agent-beta", "v3.9.1", ci_release(site, "3.9.1", channel="beta", arches=("x86_64",)))
    stored = dist.license
    dist.license = "eyJ" + secrets.token_urlsafe(60)  # the dist only takes another (reissued) license now
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "error" and "HTTP 401" in out["error"], out
    assert ("3.9.1", "x86_64") not in rows()
    assert stored not in json.dumps(out) and dist.license not in json.dumps(out)


def _stale_env_license(monkeypatch) -> str:
    """The incident of 15/11/2026: deploy/.env kept a copy of the license after it was reissued in the console."""
    stale = "eyJhbGciOiJFZERTQSJ9." + secrets.token_urlsafe(48) + "." + secrets.token_urlsafe(64)
    monkeypatch.setattr(get_settings(), "agent_release_index_token", stale)
    return stale


def test_the_dist_tracks_take_the_stored_license_even_with_the_env_token_set(dist, site, no_packs, monkeypatch):
    stale = _stale_env_license(monkeypatch)
    dist.publish("agent-beta", "v3.9.8", ci_release(site, "3.9.8", channel="beta", arches=("x86_64",)))
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out is not None and out["outcome"] == "ok", out
    assert ("3.9.8", "x86_64") in rows()
    on_dist = [r for r in dist.requests if r.url.host == HOST]
    # every request to the dist (both indexes, their timestamp.json, release.json) carries the console's license
    assert {r.url.path for r in on_dist} >= {"/v1/agent-beta/index.json", "/v1/content-beta/index.json"}
    assert any(r.url.path.endswith("/timestamp.json") for r in on_dist)
    assert on_dist and all(r.headers.get("authorization") == f"Bearer {dist.license}" for r in on_dist)
    assert all(stale not in r.headers.get("authorization", "") for r in dist.requests)
    assert stale not in json.dumps(out)
    auth = licensing.import_authorization_now(get_settings())
    assert auth.kind == "license" and auth.operator_token is None  # not even read: no third-party index here
    assert auth.bearer_for(f"https://{HOST}/v1/agent-stable/index.json") == dist.license


def test_without_a_valid_stored_license_the_env_token_imports_nothing_from_the_dist(dist, site, monkeypatch):
    from sqlalchemy import update

    from openedr.models import PlatformLicense

    stale = _stale_env_license(monkeypatch)
    dist.license = stale  # even a dist that would still take it is never asked with it
    dist.publish("agent-beta", "v3.9.9", ci_release(site, "3.9.9", channel="beta", arches=("x86_64",)))
    with session_scope() as db:
        db.execute(update(PlatformLicense).where(PlatformLicense.id == 1).values(token=None))
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "no_license", out
    assert licensing.IGNORED_INDEX_VAR_NOTICE in out["error"] and stale not in out["error"]
    assert dist.requests == [] and ("3.9.9", "x86_64") not in rows()


def test_the_ignored_env_token_is_warned_in_the_log_and_the_console(dist, site, api, monkeypatch, caplog):
    import logging

    from tests.conftest import auth, login, make_tenant, make_user

    stale = _stale_env_license(monkeypatch)
    caplog.set_level(logging.WARNING, logger="openedr.release_sync")
    release_sync.heartbeat(get_settings())
    release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    warned = [r for r in caplog.records if r.getMessage() == "release_sync.index_token_ignored"]
    assert len(warned) == 1 and warned[0].levelno == logging.WARNING  # once per run
    detail = warned[0].fields["detail"]
    assert detail.startswith(licensing.IGNORED_INDEX_VAR_NOTICE) and "JWT" in detail
    logged = caplog.text + "".join(str(r.__dict__) for r in caplog.records)
    assert stale not in logged
    # the console's release-sync card (GET /api/agent-releases/sync) shows it, without the value
    t = make_tenant()
    _, name = make_user(t, "admin", platform_admin=True)
    view = api.get("/api/agent-releases/sync", headers=auth(login(api, name))).json()
    assert view["warnings"] == [detail] and stale not in json.dumps(view)
    # a value that is not a JWT: the same warning, without the JWT remark
    monkeypatch.setattr(get_settings(), "agent_release_index_token", "test-only-" + secrets.token_hex(20))
    assert licensing.index_token_warning(get_settings()) == licensing.IGNORED_INDEX_VAR_NOTICE
    # unset, or only third-party indexes: no warning, and the heartbeat clears it
    monkeypatch.setattr(get_settings(), "agent_release_index_token", None)
    assert licensing.index_token_warning(get_settings()) is None
    release_sync.heartbeat(get_settings())
    assert api.get("/api/agent-releases/sync", headers=auth(login(api, name))).json()["warnings"] == []
    monkeypatch.setattr(get_settings(), "agent_release_index_token", stale)
    monkeypatch.setattr(get_settings(), "agent_release_index_url", "https://mirror.example.test/agent/index.json")
    monkeypatch.setattr(get_settings(), "agent_release_content_index_url", None)
    assert licensing.index_token_warning(get_settings()) is None


def test_settings_accept_the_content_index_with_either_agent_source():
    from openedr.settings import Settings

    base = {"database_url": get_settings().database_url, "environment": "test"}
    with pytest.raises(ValueError, match="one agent release source"):
        Settings(**base, agent_release_github_repo="o/r", agent_release_index_url=f"https://{HOST}/x.json")
    # the content track (K3) is content-only: next to the GitHub source it is allowed
    Settings(**base, agent_release_github_repo="o/r", agent_release_content_index_url=f"https://{HOST}/x.json")
    with pytest.raises(ValueError, match="https"):
        Settings(**base, agent_release_content_index_url=f"http://{HOST}/x.json")
    ok = Settings(
        **base,
        agent_release_index_url=f"https://{HOST}/v1/agent-stable/index.json",
        agent_release_content_index_url=f"https://{HOST}/v1/content-stable/index.json",
    )
    assert release_sync._index_urls(ok) == [
        f"https://{HOST}/v1/agent-stable/index.json",
        f"https://{HOST}/v1/content-stable/index.json",
    ]


# ----------------------------------------------------------------------------- signed track timestamp (TUF, T5.3)


def _version(raw: bytes) -> str:
    """The version a release.json names, as the agent's script writes it in the timestamp ("0.0.0" for test bytes
    that are not a release.json)."""
    try:
        return str(json.loads(raw)["version"])
    except (ValueError, KeyError, TypeError):
        return "0.0.0"


def stamp(site: dict[str, Any], track: str, raws: list[bytes], *, issued: int, days: int = 7, key: Any = None):
    """The agent's release/make_track_timestamp.sh format: v1, track, issued_at/expires_at, release.json SHA-256."""
    fmt = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    doc = {
        "v": 1,
        "track": track,
        "issued_at": fmt(issued),
        "expires_at": fmt(issued + days * 86400),
        "releases": [{"version": _version(r), "release_json_sha256": sha256_hex(r)} for r in raws],
    }
    raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    return raw, (key or site["sk"]).sign(raw)


def test_a_signed_timestamp_gates_what_the_index_offers(dist, site, no_packs):
    old = ci_release(site, "3.9.2", channel="beta", arches=("x86_64",))
    new = ci_release(site, "3.9.3", channel="beta", arches=("x86_64",))
    dist.publish("agent-beta", "v3.9.2", old)
    dist.publish("agent-beta", "v3.9.3", new)  # published after the last timestamp
    now = int(time.time())
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [old["release.json"]], issued=now - 60)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "partial", out
    assert ("3.9.2", "x86_64") in rows() and ("3.9.3", "x86_64") not in rows()
    assert any("timestamp.json" in r["reason"] for r in out["rejections"])
    # the next timestamp covers it
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [old["release.json"], new["release.json"]], issued=now)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "ok" and ("3.9.3", "x86_64") in rows(), out


def test_an_index_entry_older_than_the_signed_window_is_not_an_error(dist, site, no_packs):
    """The agent's CI signs a bounded list of recent releases, while the track's index may keep older ones. An entry
    older than everything the timestamp vouches for left the signed window for good: it is counted, not reported as a
    failure on every run. One newer than the timestamp is still "not signed yet"."""
    old = ci_release(site, "3.8.0-dev.302.g77a3dc2", channel="beta", arches=("x86_64",))
    kept = ci_release(site, "3.8.1", channel="beta", arches=("x86_64",))
    dist.publish("agent-beta", "v3.8.0-dev.302.g77a3dc2", old)
    dist.publish("agent-beta", "v3.8.1", kept)
    now = int(time.time())
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [kept["release.json"]], issued=now - 60)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "ok", out
    assert out["rejections"] == [] and out["counts"]["outside_window"] == 1
    assert ("3.8.1", "x86_64") in rows() and ("3.8.0-dev.302.g77a3dc2", "x86_64") not in rows()
    # a release newer than the timestamp is still waiting for the next one, reported as a (transient) failure
    newer = ci_release(site, "3.8.2", channel="beta", arches=("x86_64",))
    dist.publish("agent-beta", "v3.8.2", newer)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "partial" and out["counts"]["outside_window"] == 1, out
    assert [(r["kind"], "(yet)" in r["reason"]) for r in out["rejections"]] == [("failed", True)]
    # a release.json that does not say its version cleanly is never assumed to be old
    assert release_sync._older_than(b"not json", "3.8.1") is False
    assert release_sync._older_than(b'{"version": "../x"}', "3.8.1") is False
    assert release_sync._older_than(b'{"version": "3.8.0"}', None) is False


@pytest.mark.parametrize(
    "case, reason",
    [("expired", "expired"), ("forged", "does not verify"), ("other_track", "is for track"), ("too_long", "window")],
)
def test_a_bad_timestamp_stops_the_run(dist, site, case, reason):
    from tests.release_helpers import new_key

    rel = ci_release(site, "3.9.4", channel="beta", arches=("x86_64",))
    dist.publish("agent-beta", "v3.9.4", rel)
    now = int(time.time())
    kw: dict[str, Any] = {"issued": now - 60}
    track = "agent-beta"
    if case == "expired":
        kw = {"issued": now - 9 * 86400, "days": 7}
    elif case == "forged":
        kw["key"] = new_key()[0]
    elif case == "other_track":
        track = "agent-stable"
    elif case == "too_long":
        kw["days"] = 20
    dist.stamps["agent-beta"] = stamp(site, track, [rel["release.json"]], **kw)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "error" and reason in out["error"], out
    assert ("3.9.4", "x86_64") not in rows()


def test_require_timestamp_refuses_an_index_without_one(dist, site, monkeypatch):
    dist.publish("agent-beta", "v3.9.5", ci_release(site, "3.9.5", channel="beta", arches=("x86_64",)))
    monkeypatch.setattr(get_settings(), "agent_release_require_timestamp", True)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "error" and "no timestamp.json" in out["error"], out


def test_a_dist_track_requires_its_timestamp_by_default(dist, site, monkeypatch):
    """M2 (security review 05/11/2026): unset, the timestamp is mandatory for the distribution server's tracks
    (a 404 on timestamp.json is an error run), optional for any other HTTPS index."""
    from openedr.settings import Settings

    s = get_settings()
    monkeypatch.setattr(s, "agent_release_require_timestamp", None)
    rel = ci_release(site, "3.9.6", channel="beta", arches=("x86_64",))
    dist.publish("agent-beta", "v3.9.6", rel)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "error" and "no timestamp.json (404)" in out["error"], out
    assert ("3.9.6", "x86_64") not in rows()
    assert release_sync.stamp_required(s, f"https://{HOST}/v1/content-stable/index.json")
    assert not release_sync.stamp_required(s, "https://cdn.example.test/openedr/index.json")
    monkeypatch.setattr(s, "agent_release_require_timestamp", False)  # explicit opt-out still possible
    assert not release_sync.stamp_required(s, f"https://{HOST}/v1/agent-beta/index.json")
    # compose passes an unset variable as "": it means "unset" (the default), not false
    base = {"database_url": s.database_url, "environment": "test"}
    assert Settings(**base, agent_release_require_timestamp="").agent_release_require_timestamp is None
    monkeypatch.setattr(s, "agent_release_require_timestamp", None)
    now = int(time.time())
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [rel["release.json"]], issued=now - 60)
    dist.stamps["content-beta"] = stamp(site, "content-beta", [], issued=now - 60)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "ok" and ("3.9.6", "x86_64") in rows(), out


def test_an_older_timestamp_than_one_accepted_is_refused(dist, site):
    """M2: the newest accepted issued_at is persisted per track; an older timestamp, even inside its window, is a
    rolled-back or frozen index."""
    from openedr.models import ReleaseTrackStamp

    first = ci_release(site, "3.9.7", channel="beta", arches=("x86_64",))
    dist.publish("agent-beta", "v3.9.7", first)
    now = int(time.time())
    key = f"{HOST}/v1/agent-beta"
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [first["release.json"]], issued=now - 60)
    assert release_sync.run_once(transport=httpx.MockTransport(dist.handler))["outcome"] == "ok"
    with session_scope() as db:
        accepted = db.get(ReleaseTrackStamp, key).issued_at
    # an older (still valid) timestamp: refused, the stored one stays
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [first["release.json"]], issued=now - 3600)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "error" and "before the one already accepted" in out["error"], out
    with session_scope() as db:
        assert db.get(ReleaseTrackStamp, key).issued_at == accepted
    # the same one again, then a newer one: accepted, and the newer one is remembered
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [first["release.json"]], issued=now - 60)
    assert release_sync.run_once(transport=httpx.MockTransport(dist.handler))["outcome"] == "ok"
    dist.stamps["agent-beta"] = stamp(site, "agent-beta", [first["release.json"]], issued=now - 10)
    assert release_sync.run_once(transport=httpx.MockTransport(dist.handler))["outcome"] == "ok"
    with session_scope() as db:
        assert db.get(ReleaseTrackStamp, key).issued_at > accepted


# ----------------------------------------------------------------------------- opt-in e2e against a real dist

E2E = os.environ.get("OPENEDR_DIST_E2E_BASE")
E2E_HOST = "dist.e2e.test"


class Forward(httpx.BaseTransport):
    """https://dist.e2e.test/... → the real dist process on http://127.0.0.1:<port> (the importer insists on
    https; the forwarding is the only thing that is not production)."""

    def __init__(self, base: str) -> None:
        self.base = httpx.URL(base)
        self.inner = httpx.HTTPTransport()
        self.seen: list[tuple[str, str, int, bool]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == E2E_HOST:
            request.url = request.url.copy_with(scheme="http", host=self.base.host, port=self.base.port)
        response = self.inner.handle_request(request)
        self.seen.append((host, request.url.path, response.status_code, "authorization" in request.headers))
        return response


@pytest.mark.skipif(not E2E, reason="opt-in: set OPENEDR_DIST_E2E_* (tools/dist_e2e/run_e2e.sh in the commercial repo)")
def test_imports_from_a_real_dist_process(site, monkeypatch, tmp_path, no_packs):
    key_pem = Path(os.environ["OPENEDR_DIST_E2E_RELEASE_KEY"]).read_bytes()
    sk = serialization.load_pem_private_key(key_pem, password=None)
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    site = {**site, "sk": sk, "pub": pub}
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_public_keys", [pub])
    license_jwt = Path(os.environ["OPENEDR_DIST_E2E_LICENSE_FILE"]).read_text().strip()
    publish = os.environ["OPENEDR_DIST_E2E_PUBLISH"]
    token_file = os.environ["OPENEDR_DIST_E2E_TOKEN_FILE"]
    version = os.environ.get("OPENEDR_DIST_E2E_VERSION", "3.9.7")
    seq = int(os.environ.get("OPENEDR_DIST_E2E_SEQUENCE", "7201"))
    log: list[str] = []

    def push(track: str, release_id: str, files: dict[str, bytes]) -> None:
        d = tmp_path / release_id
        d.mkdir()
        for name, data in files.items():
            (d / name).write_bytes(data)
        cmd = [
            publish,
            "release",
            "--base",
            E2E,
            "--token-file",
            token_file,
            "--track",
            track,
            "--dir",
            str(d),
            "--release-id",
            release_id,
        ]
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        log.append(f"$ dist_publish.sh release --track {track} --release-id {release_id}\n{done.stdout}{done.stderr}")
        assert done.returncode == 0, done.stderr

    agent_files = ci_release(site, version, channel="beta", arches=("x86_64", "aarch64"))
    push("agent-beta", f"v{version}", agent_files)
    # signed track timestamp (TUF), published with the agent's client: the importer checks it
    raw, sig = stamp(site, "agent-beta", [agent_files["release.json"]], issued=int(time.time()) - 30)
    (tmp_path / "timestamp.json").write_bytes(raw)
    (tmp_path / "timestamp.json.sig").write_bytes(sig)
    done = subprocess.run(
        [
            publish,
            "timestamp",
            "--base",
            E2E,
            "--token-file",
            token_file,
            "--track",
            "agent-beta",
            "--file",
            str(tmp_path / "timestamp.json"),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    log.append(f"$ dist_publish.sh timestamp --track agent-beta\n{done.stdout}{done.stderr}")
    assert done.returncode == 0, done.stderr
    push("content-beta", f"content-{seq}", content_release(site, f"content-{seq}", seq))
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"https://{E2E_HOST}/v1/agent-beta/index.json")
    monkeypatch.setattr(s, "agent_release_content_index_url", f"https://{E2E_HOST}/v1/content-beta/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", None)
    monkeypatch.setattr(s, "agent_release_auto_promote", True)

    def stored_license(token: str) -> None:
        # The dist tracks take the license from the database only; the e2e license is signed by the commercial
        # repository's key (not this suite's keyring), so the stored credential is given as already verified.
        grant = licensing.ImportAuth("license", "ok", token)
        monkeypatch.setattr(licensing, "import_authorization_now", lambda _settings=None: grant)

    stored_license(license_jwt)
    fwd = Forward(E2E)
    out = release_sync.run_once(transport=fwd)
    evidence = os.environ.get("OPENEDR_DIST_E2E_EVIDENCE")
    if evidence:
        with open(evidence, "a") as fh:
            fh.write("\n".join(log) + "\n")
            fh.write("# release_sync.run_once (importador da plataforma) contra o dist real\n")
            fh.write(json.dumps({k: out[k] for k in ("outcome", "error", "counts")}, indent=2) + "\n")
            for host, path, code, auth in fwd.seen:
                fh.write(f"GET https://{host}{path} -> {code} (Authorization: {'sim' if auth else 'não'})\n")
    assert out["outcome"] == "ok", out
    assert out["counts"]["imported"] == 2 and out["counts"]["content_imported"] == 2, out
    found = rows()
    assert found[(version, "x86_64")].source_ref == f"https://{E2E_HOST}/v1/r/v{version}/release.json"
    assert (version, "aarch64") in found
    with session_scope() as db:
        packs = {(p.channel, p.sequence) for p in db.execute(select(AvContentPack)).scalars()}
    assert packs == {("signatures", seq), ("hashes", seq)}
    # without the license the dist answers 401
    stored_license("eyJ" + secrets.token_urlsafe(60))
    denied = release_sync.run_once(transport=Forward(E2E))
    if evidence:
        with open(evidence, "a") as fh:
            fh.write(f"# mesma execução com licença inválida: {denied['outcome']} / {denied['error']}\n")
    assert denied["outcome"] == "error" and "HTTP 401" in denied["error"]
