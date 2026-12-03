"""Air-gap release import (docs/licensing-contract-v2.md §5, last paragraph).

The distribution server offers ``GET /v1/bundle/<track>/<release-id>.tar``: one release of a track with
``release.json``, ``release.json.sig``, its assets and the track's ``timestamp.json`` (+ ``.sig``). An operator
carries the file to the platform and imports it here (console upload, or ``python -m openedr.release_sync
--import-bundle FILE``).

The import is the connected run with another source: the SAME :class:`openedr.release_sync.Importer`, so the same
checks apply and nothing is trusted before it is verified:

* ``release.json`` verifies with a trusted release key (roots + learned - revoked) or a rotation chain it carries;
* the signed ``timestamp.json`` of the track (signature, track, window of at most 14 days, not expired, not issued in
  the future, never older than the newest accepted for that track) vouches for the SHA-256 of ``release.json``;
* every asset has the size and SHA-256 that the signed ``release.json`` gives, passes ``agent_release.verify_payload``
  and carries the version and architecture of its name; version ordering and channels follow the signed version only.

The archive itself is untrusted input: only flat, regular, size-capped members are read (no path, link, device or
absolute name), into a fresh private directory, and nothing is executed. NO network I/O happens on this path: the
source never opens a socket.
"""

import logging
import os
import re
import shutil
import socket
import tarfile
import tempfile
import uuid
from pathlib import Path
from typing import IO, Any

from openedr import release_sync as rs
from openedr.agent_release import ReleaseError
from openedr.settings import Settings, get_settings

logger = logging.getLogger("openedr.release_airgap")

MAX_MEMBERS = 64
NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$")
REQUIRED = (rs.RELEASE_JSON, rs.RELEASE_SIG, rs.STAMP_NAME, rs.STAMP_NAME + ".sig")


class BundleFileError(ValueError):
    """The archive is not a release bundle (structure, size, missing member). Stable ``code`` for the console."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def extract(path: Path, workdir: Path, settings: Settings) -> dict[str, Path]:
    """Copy the members of the tar into ``workdir`` (fresh, private) under indexed names and return ``{member: file}``.
    Refuses anything but flat regular files, more than :data:`MAX_MEMBERS` of them, or sizes above the limits."""
    per_file = settings.max_agent_release_bytes
    budget = 2 * per_file
    files: dict[str, Path] = {}
    total = 0
    try:
        with tarfile.open(path, "r:*") as tar:
            for index, member in enumerate(tar):
                if len(files) >= MAX_MEMBERS:
                    raise BundleFileError("too_many_members", f"more than {MAX_MEMBERS} members")
                name = member.name.removeprefix("./")
                if not member.isreg() or not NAME_OK.match(name) or name in files:
                    raise BundleFileError("unsafe_member", f"member {name[:60]!r} is not a plain file name")
                if member.size > per_file or total + member.size > budget:
                    raise BundleFileError("too_large", f"member {name[:60]!r} is larger than the limits")
                total += member.size
                src = tar.extractfile(member)
                if src is None:
                    raise BundleFileError("unsafe_member", f"member {name[:60]!r} cannot be read")
                target = workdir / f"m{index:03d}"
                with src, target.open("wb") as out:
                    shutil.copyfileobj(src, out, rs.DOWNLOAD_CHUNK)
                os.chmod(target, 0o600)
                files[name] = target
    except (tarfile.TarError, EOFError, OSError) as exc:
        if isinstance(exc, BundleFileError):
            raise
        raise BundleFileError("not_a_tar", "the file is not a readable tar archive") from exc
    missing = [n for n in REQUIRED if n not in files]
    if missing:
        raise BundleFileError("incomplete", f"missing members: {', '.join(missing)}")
    return files


def _track_of(stamp_raw: bytes) -> str:
    import json

    try:
        track = json.loads(stamp_raw).get("track")
    except (ValueError, AttributeError) as exc:
        raise BundleFileError("bad_timestamp", "timestamp.json is not valid") from exc
    if not isinstance(track, str) or not re.fullmatch(r"(agent|content)-(stable|beta)", track):
        raise BundleFileError("bad_timestamp", "timestamp.json names no known track")
    return track


class BundleSource(rs.IndexSource):
    """A release bundle seen as an index source: one release, no network. Its synthetic index URL is the configured
    index of the same track when there is one (so the anti-rollback memory of the track is shared with the connected
    runs), else a reserved host name that is never contacted."""

    kind = "index"  # stored as source=index (the registry has no more kinds); source_ref says "bundle:<digest>"

    def __init__(self, files: dict[str, Path], track: str, settings: Settings) -> None:
        configured = next(
            (u for u in rs._index_urls(settings) if f"/{track}/" in u and rs._DIST_INDEX_RE.search(u.split("?")[0])),
            None,
        )
        url = configured or f"https://bundle.invalid/v1/{track}/index.json"
        super().__init__(None, url, content_only=track.startswith("content-"))  # type: ignore[arg-type]
        self.files = files
        self.stamp_raw = files[rs.STAMP_NAME].read_bytes()
        self.stamp_sig = files[rs.STAMP_NAME + ".sig"].read_bytes()

    def fetch_stamp(self) -> None:  # already read from the archive; never fetched
        return

    @property
    def name(self) -> str:
        return "bundle"

    def releases(self) -> list[rs.RemoteRelease]:
        files = self.files

        def get(name: str, limit: int) -> bytes:
            path = files.get(name)
            if path is None:
                raise rs.SyncError(f"{name} is not in the bundle")
            if path.stat().st_size > limit:
                raise rs.SyncError(f"{name} is larger than {limit} bytes")
            return path.read_bytes()

        def download(name: str, out: IO[bytes], limit: int, keepalive: Any) -> int:
            path = files.get(name)
            if path is None:
                raise rs.SyncError(f"{name} is not in the bundle")
            size = 0
            with path.open("rb") as src:
                while chunk := src.read(rs.DOWNLOAD_CHUNK):
                    size += len(chunk)
                    if size > limit:
                        raise ReleaseError(f"the file is larger than the {limit} bytes release.json gives")
                    out.write(chunk)
            return size

        return [
            rs.RemoteRelease(
                ref="bundle:" + rs.hashlib.sha256(files[rs.RELEASE_JSON].read_bytes()).hexdigest()[:16],
                has=files.__contains__,
                get=get,
                download=download,
                stamp=self,
                content_only=self.content_only,
            )
        ]


def import_bundle(path: Path, *, settings: Settings | None = None, owner: str | None = None) -> dict[str, Any]:
    """Import one release bundle under the importer's lease. Returns the run status
    (``outcome`` ``ok|partial|error|busy``, ``error``, ``counts``, ``imported``, ``rejections``); an unreadable archive
    is ``outcome`` ``error`` with a stable ``code``. Nothing outside the archive is read and no network is used."""
    settings = settings or get_settings()
    owner = owner or f"{socket.gethostname()[:64]}:{os.getpid()}:bundle:{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory(prefix="openedr-bundle-") as tmp:
        workdir = Path(tmp)
        os.chmod(workdir, 0o700)
        try:
            files = extract(path, workdir, settings)
            track = _track_of(files[rs.STAMP_NAME].read_bytes())
        except BundleFileError as exc:
            return {
                "outcome": "error",
                "error": str(exc),
                "code": exc.code,
                "counts": {},
                "imported": [],
                "rejections": [],
            }

        def work(box: rs._Box) -> tuple[str, str | None]:
            box.importer = rs.Importer(settings, BundleSource(files, track, settings), owner)
            result = box.importer.run()
            return ("partial" if result.failed or result.rejected or result.rejected_known else "ok"), None

        status = rs.run_locked(settings, owner, work, source=(None, None))
    if status is None:
        return {"outcome": "busy", "error": rs.LEASE_HELD, "counts": {}, "imported": [], "rejections": []}
    return status
