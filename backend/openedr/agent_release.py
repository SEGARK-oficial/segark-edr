"""Agent release payloads: verification at upload time (mirror of the agent's ``12_installer_bootstrap/payload.rs``).

A payload is the ``tar.gz`` produced by the agent's ``release/sign.sh``: the first entry is
``manifest.json`` (``{"version", "files": [{"path", "sha256", "mode", "size", "arch"}]}``), the second
``manifest.sig`` (raw 64-byte or 128-hex Ed25519 over the exact manifest bytes), then the listed files.

The platform refuses anything ``sensor-installer`` would refuse (signature, schema, unsafe paths,
special entries, unlisted or duplicate entries, size and hash of every file, limits), and in addition
requires what the thin installer needs: exactly one architecture and a ``bin/sensor-installer`` for it
(the script runs the payload's own installer). ``sensor-installer`` verifies everything again on the
host, with the same key.

Antimalware (agent W1.7/W3.1): ``etc-av/<file>`` goes to ``/etc/sensor-spl-av`` and
``share/av-content/<channel>-<sequence>.savc`` is the initial content pack the installer hands to
``sensor-av-content install``. ``antimalware()`` reads that from the stored file list (``contents``).

Windows (contract C1): a payload whose binaries are all ``arch: "windows-x86_64"`` is the Windows agent, in
the SAME format (manifest.json, manifest.sig, files; same key, limits and path rules). Its files may only be
``bin/*.exe``, ``drivers/*`` and ``share/*`` (no ``systemd/``, ``etc/``, ``etc-av/``), it must carry
``bin/sscm.exe`` (the service supervisor, stored as ``installer_sha256``) and the cloud agent, and its
``mode`` is ``windows``. The cloud agent is ``bin/sensor-agentd.exe`` since the agent's Windows side took the
Linux naming (2026-11-19, agent ``docs/WINDOWS_MIGRACAO_NOMES.md``); payloads published before that carry
``bin/myproj_cloud.exe`` and stay accepted (``WINDOWS_CLOUD_AGENTS``, either one). Hosts install from the
release's MSI (contract C2, ``check_msi``); the payload is kept for the future Windows updates. The release
*target* is the ``arch`` column: ``x86_64`` and ``aarch64`` are the Linux sensor (``ARCHES``, unchanged
everywhere), ``windows-x86_64`` the Windows agent (``WINDOWS_TARGETS``).
"""

import hashlib
import json
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
INSTALLER = "bin/sensor-installer"
ARCHES = ("x86_64", "aarch64")  # the Linux sensor's architectures (every Linux route keeps using exactly these)
WINDOWS_TARGET = "windows-x86_64"
WINDOWS_TARGETS = (WINDOWS_TARGET,)
TARGETS = ARCHES + WINDOWS_TARGETS
OS_OF_TARGET = {"x86_64": "linux", "aarch64": "linux", WINDOWS_TARGET: "windows"}
WINDOWS_SUPERVISOR = "bin/sscm.exe"
WINDOWS_CLOUD_AGENT = "bin/sensor-agentd.exe"
# Payloads published before the agent's rename (2026-11-19) carry the previous name; either is accepted.
WINDOWS_CLOUD_AGENT_LEGACY = "bin/myproj_cloud.exe"
WINDOWS_CLOUD_AGENTS = (WINDOWS_CLOUD_AGENT, WINDOWS_CLOUD_AGENT_LEGACY)
WINDOWS_REQUIRED = (WINDOWS_SUPERVISOR,)
WINDOWS_DIRS = ("bin", "drivers", "share")
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_FILES = 10_000
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9.+_-]{1,64}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
UNIT_SUFFIXES = (".service", ".timer", ".socket", ".target", ".path")
SUPERVISOR_UNIT = "sensor-supervisor.service"
SYSTEMD_MODE_UNIT = "sensor-agentd.service"
MANIFEST_KEYS = {"version", "files"}
AV_ETC = "etc-av"
AV_FILES = ("av-engine.json", "av-content-keys.json")
AV_CHANNELS = ("signatures", "hashes", "reputation", "model")
AV_CONTENT_RE = re.compile(
    r"^av-content/(?P<channel>signatures|hashes|reputation|model)-(?P<seq>[1-9][0-9]{0,18})\.savc$"
)
ENTRY_KEYS = {"path", "sha256", "mode", "size", "arch"}
REQUIRED_ENTRY_KEYS = {"path", "sha256", "mode", "size"}


class ReleaseError(ValueError):
    """The payload is refused; the message says why (shown to the platform administrator)."""


@dataclass
class VerifiedRelease:
    version: str
    arch: str
    manifest_sha256: str
    installer_sha256: str
    release_key: str
    mode: str
    contents: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class Antimalware:
    """What a payload brings for antimalware at install: ``enabled`` when it ships both
    ``etc-av/av-engine.json`` and ``etc-av/av-content-keys.json`` (the agent's installer then puts them
    in /etc/sensor-spl-av); ``content`` = channel -> sequence of the initial packs."""

    enabled: bool
    content: dict[str, int]

    def label(self) -> str:
        """``7000`` when every channel has the same sequence, else ``signatures 7000, hashes 7001``;
        empty without content."""
        seqs = {self.content[c] for c in self.content}
        if len(seqs) == 1:
            return str(seqs.pop())
        return ", ".join(f"{c} {self.content[c]}" for c in AV_CHANNELS if c in self.content)


def antimalware(contents: dict[str, Any] | None) -> Antimalware:
    """Antimalware facts from a stored file list (``AgentRelease.contents``, computed at upload/import)."""
    contents = contents or {}
    av = set(contents.get(AV_ETC) or [])
    # A row stored by a platform that did not classify etc-av/ yet keeps the names under "other".
    enabled = set(AV_FILES) <= av or (not av and set(AV_FILES) <= set(contents.get("other") or []))
    content: dict[str, int] = {}
    for name in contents.get("share") or []:
        m = AV_CONTENT_RE.match(name) if isinstance(name, str) else None
        if m:
            content[m["channel"]] = max(content.get(m["channel"], 0), int(m["seq"]))
    return Antimalware(enabled=enabled, content=content)


def _normalize(path: str) -> str:
    if not path or len(path) > 1024 or "\\" in path or any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ReleaseError(f"unsafe path in the payload: {path[:80]!r}")
    if path.startswith("/"):
        raise ReleaseError(f"unsafe path in the payload: {path[:80]!r}")
    parts = [p for p in PurePosixPath(path).parts if p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ReleaseError(f"unsafe path in the payload: {path[:80]!r}")
    return "/".join(parts)


def _decode(raw: bytes, size: int, what: str) -> bytes:
    if len(raw) == size:
        return raw
    try:
        return bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReleaseError(f"{what} is malformed") from exc


def _verify_signature(manifest: bytes, signature: bytes, keys: list[str]) -> str:
    sig = _decode(signature, 64, SIGNATURE)
    if len(sig) != 64:
        raise ReleaseError("manifest.sig must be 64 bytes (or 128 hex characters)")
    for key in keys:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(sig, manifest)
            return key
        except (InvalidSignature, ValueError):
            continue
    raise ReleaseError("the manifest signature does not verify with any configured release key")


def _classify(rel: str) -> str:
    first, _, rest = rel.partition("/")
    if first == "systemd":
        if "/" in rest or not UNIT_RE.match(rest) or not rest.endswith(UNIT_SUFFIXES):
            raise ReleaseError(f"invalid unit in the manifest: {rel}")
        return "systemd"
    if first == "etc":
        if not rest:
            raise ReleaseError(f"invalid config in the manifest: {rel}")
        return "etc"
    if first == AV_ETC:
        if not rest:
            raise ReleaseError(f"invalid antimalware config in the manifest: {rel}")
        return AV_ETC
    return first if first in ("bin", "share") else "other"


def _validate_manifest(raw: bytes) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ReleaseError("manifest.json is not JSON") from exc
    if not isinstance(doc, dict) or set(doc) != MANIFEST_KEYS:
        raise ReleaseError("manifest.json must have exactly version and files")
    version, files = doc["version"], doc["files"]
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise ReleaseError("invalid manifest version")
    if not isinstance(files, list) or not files:
        raise ReleaseError("the manifest lists no files")
    if len(files) > MAX_FILES:
        raise ReleaseError("too many files in the manifest")
    by_path: dict[str, dict[str, Any]] = {}
    total = 0
    for entry in files:
        if not isinstance(entry, dict) or not REQUIRED_ENTRY_KEYS <= set(entry) <= ENTRY_KEYS:
            raise ReleaseError("invalid manifest entry")
        path = entry["path"]
        if not isinstance(path, str) or _normalize(path) != path:
            raise ReleaseError(f"unsafe path in the manifest: {str(path)[:80]!r}")
        if path in (MANIFEST, SIGNATURE):
            raise ReleaseError("the manifest cannot list manifest.json/manifest.sig")
        if path in by_path:
            raise ReleaseError(f"duplicate entry: {path}")
        _classify(path)
        sha, mode, size, arch = entry["sha256"], entry["mode"], entry["size"], entry.get("arch")
        if not isinstance(sha, str) or not HEX64.match(sha):
            raise ReleaseError(f"invalid sha256: {path}")
        if not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o7777 or mode & 0o7000:
            raise ReleaseError(f"forbidden mode (setuid/setgid/sticky): {path}")
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_FILE_BYTES:
            raise ReleaseError(f"file too large: {path}")
        if arch is not None and arch != "any" and arch not in TARGETS:
            raise ReleaseError(f"unknown arch {arch!r}: {path}")
        total += size
        if total > MAX_TOTAL_BYTES:
            raise ReleaseError("total payload size above 512 MiB")
        by_path[path] = {**entry, "sha256": sha.lower()}
    return doc, by_path


def _read_exact(fh: IO[bytes], limit: int, what: str) -> bytes:
    data = fh.read(limit + 1)
    if len(data) > limit:
        raise ReleaseError(f"{what} too large")
    return data


def verify_payload(path: Path, keys: list[str]) -> VerifiedRelease:
    """Verify a payload file exactly like ``sensor-installer`` does, plus the thin-installer needs."""
    if not keys:
        raise ReleaseError("no release public key configured (OPENEDR_AGENT_RELEASE_PUBLIC_KEYS)")
    try:
        with tarfile.open(path, mode="r|gz") as tar:
            members = iter(tar)
            first = next(members, None)
            if first is None or not first.isreg() or _normalize(first.name) != MANIFEST:
                raise ReleaseError("the first entry must be manifest.json")
            if first.size > MAX_MANIFEST_BYTES:
                raise ReleaseError("manifest.json too large")
            manifest_raw = _read_exact(tar.extractfile(first), MAX_MANIFEST_BYTES, MANIFEST)  # type: ignore[arg-type]
            second = next(members, None)
            if second is None or not second.isreg() or _normalize(second.name) != SIGNATURE:
                raise ReleaseError("the second entry must be manifest.sig (the signature is mandatory)")
            sig_raw = _read_exact(tar.extractfile(second), 1024, SIGNATURE)  # type: ignore[arg-type]
            # Authenticate before interpreting anything (like payload.rs).
            key = _verify_signature(manifest_raw, sig_raw, keys)
            doc, listed = _validate_manifest(manifest_raw)
            seen: set[str] = set()
            for member in members:
                if member.isdir():
                    name = member.name.rstrip("/")
                    if name and name != ".":
                        _normalize(name)
                    continue
                rel = _normalize(member.name)
                if not member.isreg():
                    raise ReleaseError(f"entry type not allowed (link or special file): {rel}")
                if rel not in listed:
                    raise ReleaseError(f"entry outside the manifest: {rel}")
                if rel in seen:
                    raise ReleaseError(f"duplicate entry: {rel}")
                seen.add(rel)
                expected = listed[rel]
                if member.size != expected["size"]:
                    raise ReleaseError(f"size mismatch: {rel}")
                digest = hashlib.sha256()
                fh = tar.extractfile(member)
                remaining = member.size
                while remaining > 0 and fh is not None:
                    chunk = fh.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    remaining -= len(chunk)
                if remaining != 0 or digest.hexdigest() != expected["sha256"]:
                    raise ReleaseError(f"sha256 mismatch: {rel}")
    except tarfile.TarError as exc:
        raise ReleaseError(f"not a valid tar.gz: {exc}") from exc
    except (OSError, EOFError) as exc:
        raise ReleaseError(f"not a valid tar.gz: {type(exc).__name__}") from exc
    missing = sorted(set(listed) - seen)
    if missing:
        raise ReleaseError(f"file listed in the manifest is missing: {missing[0]}")

    arches = {e.get("arch") for p, e in listed.items() if p.startswith("bin/")} - {None, "any"}
    if len(arches) != 1:
        raise ReleaseError(
            "the payload must carry the binaries of exactly one architecture (x86_64 or aarch64) or of windows-x86_64"
        )
    arch = arches.pop()
    if arch in WINDOWS_TARGETS:
        return _windows_release(doc, listed, arch, manifest_raw, key)
    installer = listed.get(INSTALLER)
    if installer is None or installer.get("arch") not in (arch, None, "any"):
        raise ReleaseError("the payload has no bin/sensor-installer (the install script runs it)")
    contents: dict[str, list[str]] = {}
    for rel in sorted(listed):
        contents.setdefault(_classify(rel), []).append(rel.split("/", 1)[1] if "/" in rel else rel)
    units = set(contents.get("systemd", []))
    mode = "supervisor" if SUPERVISOR_UNIT in units else "systemd" if SYSTEMD_MODE_UNIT in units else "none"
    return VerifiedRelease(
        version=doc["version"],
        arch=arch,
        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
        installer_sha256=installer["sha256"],
        release_key=key,
        mode=mode,
        contents=contents,
    )


def _windows_release(
    doc: dict[str, Any], listed: dict[str, dict[str, Any]], target: str, manifest_raw: bytes, key: str
) -> VerifiedRelease:
    """The Windows payload rules (contract C1), after everything the Linux payload passes too."""
    contents: dict[str, list[str]] = {}
    for rel, entry in sorted(listed.items()):
        first, _, rest = rel.partition("/")
        if first not in WINDOWS_DIRS or not rest:
            raise ReleaseError(f"not allowed in a Windows payload (bin/*.exe, drivers/*, share/* only): {rel}")
        if first == "bin" and ("/" in rest or not rest.lower().endswith(".exe")):
            raise ReleaseError(f"a Windows payload's bin/ holds .exe files only: {rel}")
        if first == "bin" and entry.get("arch") != target:
            raise ReleaseError(f"{rel} must be marked arch {target}")
        contents.setdefault(first, []).append(rest)
    missing = [p for p in WINDOWS_REQUIRED if p not in listed]
    if missing:
        raise ReleaseError(f"the Windows payload has no {missing[0]}")
    if not any(p in listed for p in WINDOWS_CLOUD_AGENTS):
        raise ReleaseError(f"the Windows payload has no {WINDOWS_CLOUD_AGENT}")
    return VerifiedRelease(
        version=doc["version"],
        arch=target,
        manifest_sha256=hashlib.sha256(manifest_raw).hexdigest(),
        installer_sha256=listed[WINDOWS_SUPERVISOR]["sha256"],
        release_key=key,
        mode="windows",
        contents=contents,
    )


def target_os(target: str | None) -> str:
    """``linux`` or ``windows`` for a release target (``arch`` column)."""
    return OS_OF_TARGET.get(target or "", "linux")


def device_target(os_name: str | None, arch: str | None) -> str | None:
    """The release target of a device: its architecture for Linux, ``windows-<arch>`` for Windows."""
    if not arch:
        return None
    if os_name == "windows":
        candidate = f"windows-{arch.lower()}"
        candidate = WINDOWS_TARGET if candidate in ("windows-amd64", "windows-x64") else candidate
        return candidate
    return arch


_NUMERIC = re.compile(r"^(0|[1-9][0-9]*)$")


def version_key(version: str) -> tuple[Any, ...]:
    """Sort key for signed manifest versions: Semantic Versioning 2.0 precedence.

    ``X.Y.Z`` (any number of numeric parts) > ``X.Y.Z-pre`` (the CI's ``X.Y.Z-dev.<run>.g<sha7>``);
    pre-release identifiers compare numerically when numeric, lexically otherwise, numeric below
    alphanumeric, and a longer set wins when the shorter one is its prefix. Build metadata (``+...``)
    is ignored. Versions that are not of that shape sort below every semantic version, by text.
    """
    core, _, _build = version.partition("+")
    main, dash, pre = core.partition("-")
    parts = main.split(".")
    if not parts or not all(_NUMERIC.match(p) for p in parts) or (dash and not pre):
        return (0, version)
    numbers = tuple(int(p) for p in parts)
    numbers = numbers + (0,) * max(0, 3 - len(numbers))
    if not dash:
        return (1, numbers, 1, ())
    ids = []
    for ident in pre.split("."):
        if not ident:
            return (0, version)
        ids.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
    return (1, numbers, 0, tuple(ids))


# The Windows MSI (contract C2, ``kind: windows_msi``): an OLE compound file (the MSI database format).
MSI_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
MAX_MSI_BYTES = 256 * 1024 * 1024


def check_msi(path: Path) -> int:
    """The size of an acceptable MSI file (ReleaseError otherwise): an OLE compound file of at most
    ``MAX_MSI_BYTES``. Its integrity comes from the vendor-signed ``release.json`` (sha256/size) or from a
    platform administrator's upload; its Authenticode signature is Windows' to check (msiexec)."""
    size = path.stat().st_size
    if not 512 <= size <= MAX_MSI_BYTES:
        raise ReleaseError(f"an MSI must be 512 bytes to {MAX_MSI_BYTES} bytes")
    with path.open("rb") as fh:
        if fh.read(8) != MSI_MAGIC:
            raise ReleaseError("not an MSI (OLE compound file) package")
    return size


def msi_stored_name(sha256: str) -> str:
    """The Windows MSI of a release (``kind: windows_msi``), next to the payloads."""
    return f"{sha256}.msi"


def msi_name(version: str) -> str:
    """The MSI's name in the release (contract C2) and for the console download."""
    return f"OpenEDRAgent-{version}-{WINDOWS_TARGET}.msi"


def gpl_stored_name(sha256: str) -> str:
    """The GPL source tarball of a release (``kind: gpl_source``), next to the payloads; served at /pkg/gpl/<name>."""
    return f"{sha256}.gpl"


def release_dir(package_dir: Path) -> Path:
    return package_dir / "agent-releases"


def stored_name(sha256: str) -> str:
    return f"{sha256}.tar.gz"
