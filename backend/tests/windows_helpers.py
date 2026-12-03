"""Windows test artefacts: a ``windows-x86_64`` payload (contract C1) and an MSI-shaped file (contract C2)."""

import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from openedr.agent_release import MSI_MAGIC
from tests.release_helpers import make_payload

WINDOWS_FILES: dict[str, tuple[bytes, int]] = {
    "bin/sscm.exe": (b"MZ fake sscm", 0o755),
    "bin/sensor-firewall.exe": (b"MZ fake efw", 0o755),
    "bin/sensor-journal.exe": (b"MZ fake journal", 0o755),
    "bin/sensor-agentd.exe": (b"MZ fake cloud", 0o755),
    "bin/openedr-setup.exe": (b"MZ fake setup", 0o755),
    "share/sbom.cdx.json": (b'{"bomFormat":"CycloneDX"}\n', 0o644),
    "share/flags-default.json": (b"{}\n", 0o644),
}


def make_windows_payload(
    path: Path,
    sk: Ed25519PrivateKey,
    *,
    version: str | None = None,
    extra: dict[str, tuple[bytes, int]] | None = None,
    drop: tuple[str, ...] = (),
    arch: str = "windows-x86_64",
    **kw: Any,
) -> Path:
    files = {k: v for k, v in WINDOWS_FILES.items() if k not in drop}
    files.update(extra or {})
    return make_payload(path, sk, version=version, arch=arch, base=files, **kw)


def make_msi(size: int = 4096) -> bytes:
    """An OLE compound file header and random bytes: what ``agent_release.check_msi`` looks at."""
    return MSI_MAGIC + os.urandom(size - len(MSI_MAGIC))
