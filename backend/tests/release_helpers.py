"""Signed agent payloads for tests, in the exact format of the agent's ``release/sign.sh``.

Shared by the thin installer tests (test_installer.py) and the release importer tests
(test_release_sync.py). The ``site`` fixture that configures a platform around them is in conftest.py.
"""

import hashlib
import io
import itertools
import json
import struct
import tarfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import func, select

from openedr.av_content import MAGIC as SAVC_MAGIC
from openedr.db import session_scope
from openedr.models import AuditEvent

GATEWAY = "https://edr.example.com:9080"
PINS = ["a" * 64, "b" * 64]
CA = b"-----BEGIN CERTIFICATE-----\nMIIBfakeCAcert\n-----END CERTIFICATE-----\n"
RING = json.dumps({"keys": [{"key_id": "k1", "public_key_hex": "c" * 64}], "revoked_key_ids": []}).encode()
FAKE_INSTALLER = b"""#!/bin/sh
# fake sensor-installer: records argv, SENSOR_BTF_PATH and the token file (mode, content), exits with $FAKE_RC
log=${FAKE_LOG:?}
printf '%s\\n' "$@" > "$log"
printf '%s' "${SENSOR_BTF_PATH-<unset>}" > "$log.btf"
while [ $# -gt 0 ]; do
  if [ "$1" = --enroll-token-file ]; then
    (stat -c %a "$2" 2>/dev/null || stat -f %Lp "$2") > "$log.mode"
    cat "$2" > "$log.token"
    echo "$2" > "$log.tokenpath"
  fi
  shift
done
exit "${FAKE_RC:-0}"
"""

# Default versions only grow during a run: the platform orders releases by their signed version, so
# "the release a test just uploaded" is also the newest one.
_VERSIONS = itertools.count(int(time.time()))


def make_savc(
    *,
    channel: str = "signatures",
    sequence: int = 1,
    min_engine: int = 1,
    signed: bool = True,
    magic: bytes | None = None,
    content_files: dict[str, bytes] | None = None,
) -> bytes:
    """A pack in the frame of agent 19_av_content/CONTENT_FORMAT.md (the signature is not the platform's
    to check, the host does it with the content keyring: here it only has the right shape)."""
    files = (
        content_files
        if content_files is not None
        else {"rules.yar": f"rule r{sequence} {{ condition: false }}\n".encode()}
    )
    manifest = {
        "format": 1,
        "channel": channel,
        "sequence": sequence,
        "version": f"2026.10.22.{sequence}",
        "created_at": "2026-10-22T00:00:00Z",
        "not_before": "2026-10-22T00:00:00Z",
        "not_after": "2027-10-22T00:00:00Z",
        "min_engine": min_engine,
        "files": [{"name": n, "size": len(b), "sha256": sha256_hex(b)} for n, b in files.items()],
    }
    header: dict[str, Any] = {"manifest": manifest}
    if signed:
        header["signature"] = {"key_id": "content-20261022", "sig": "ab" * 64}
    raw = json.dumps(header).encode()
    return (magic or SAVC_MAGIC) + struct.pack("<I", len(raw)) + raw + b"".join(files.values())


def av_files(
    sequence: int = 7000, channels: tuple[str, ...] = ("signatures", "hashes")
) -> dict[str, tuple[bytes, int]]:
    """What the agent's ``sign.sh --av-dir`` adds (W1.7): the engine config and the content keyring in
    ``etc-av/`` and one initial content pack per channel in ``share/av-content/`` (the same bytes the
    release publishes as ``av-content-<channel>-<sequence>.savc``)."""
    files: dict[str, tuple[bytes, int]] = {
        "etc-av/av-engine.json": (b'{"max_scan_mb": 64}\n', 0o644),
        "etc-av/av-content-keys.json": (RING + b"\n", 0o644),
    }
    for ch in channels:
        files[f"share/av-content/{ch}-{sequence}.savc"] = (make_savc(channel=ch, sequence=sequence), 0o644)
    return files


def last_audit_id() -> int:
    """The newest audit event id. ``audit_event`` is append-only (no test can delete from it), so a test
    that looks at audit events looks only at those after the id it saw when it started."""
    with session_scope() as db:
        return db.execute(select(func.coalesce(func.max(AuditEvent.id), 0))).scalar_one()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_key() -> tuple[Ed25519PrivateKey, str]:
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return sk, pub


def make_payload(
    path: Path,
    sk: Ed25519PrivateKey,
    *,
    version: str | None = None,
    arch: str = "aarch64",
    extra: dict[str, tuple[bytes, int]] | None = None,
    drop: tuple[str, ...] = (),
    tamper: str | None = None,
    unlisted: dict[str, bytes] | None = None,
    manifest_patch: Any = None,
    symlink: str | None = None,
    first: str = "manifest.json",
    sig_hex: bool = False,
    base: dict[str, tuple[bytes, int]] | None = None,
) -> Path:
    """A payload in the exact format of the agent's release/sign.sh. ``base`` replaces the default Linux
    file set (tests/windows_helpers.py builds the windows-x86_64 one)."""
    files: dict[str, tuple[bytes, int]] = (
        dict(base)
        if base is not None
        else {
            "bin/sensor-installer": (FAKE_INSTALLER, 0o755),
            "bin/sensor-agentd": (b"\x7fELF fake agentd", 0o755),
            "systemd/sensor-agentd.service": (b"[Unit]\nDescription=agentd\n", 0o644),
            "share/flags-default.json": (b"{}\n", 0o644),
        }
    )
    files.update(extra or {})
    entries = []
    for rel, (data, mode) in sorted(files.items()):
        entry: dict[str, Any] = {"path": rel, "sha256": sha256_hex(data), "mode": mode, "size": len(data)}
        if rel.startswith("bin/"):
            entry["arch"] = arch
        entries.append(entry)
    doc = {"version": version or f"3.1.{next(_VERSIONS)}", "files": entries}
    if manifest_patch:
        manifest_patch(doc)
    manifest = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
    sig = sk.sign(manifest)
    if sig_hex:
        sig = sig.hex().encode()
    if tamper:
        data, mode = files[tamper]
        files[tamper] = (data[:-1] + bytes([data[-1] ^ 1]), mode)  # same size, other bytes
    for rel in drop:
        files.pop(rel)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:

        def add(name: str, data: bytes, mode: int = 0o644) -> None:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))

        head = [("manifest.json", manifest), ("manifest.sig", sig)]
        if first != "manifest.json":
            head.reverse()
        for name, data in head:
            add(name, data)
        for rel, (data, mode) in sorted(files.items()):
            add(rel, data, mode)
        for rel, data in (unlisted or {}).items():
            add(rel, data)
        if symlink:
            info = tarfile.TarInfo(symlink)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
            tar.addfile(info)
    path.write_bytes(buf.getvalue())
    return path
