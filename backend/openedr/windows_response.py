"""Windows response v1 path contract, mirrored by the native agent and signer."""

import re


def safe_path(path: str, *, delete: bool = False) -> bool:
    if not re.match(r"^[A-Za-z]:\\", path) or len(path.encode("utf-8")) > 4096:
        return False
    if any(ord(c) < 32 or ord(c) == 127 or 128 <= ord(c) <= 159 for c in path) or "/" in path or ":" in path[3:]:
        return False
    parts = path[3:].split("\\")
    for part in parts:
        stem = part.split(".", 1)[0].upper()
        if (
            not part
            or part in {".", ".."}
            or part.endswith((".", " "))
            or any(c in part for c in '*?"<>|~')
            or stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"}
            or re.fullmatch(r"(?:COM|LPT)[0-9]", stem)
            or part.upper().lower() in {".ssh", ".aws", ".azure", ".gnupg"}
        ):
            return False
    p = path[3:].upper().lower()

    def under(root: str) -> bool:
        return p == root or p.startswith(root + "\\")

    if any(
        under(r)
        for r in (
            "windows",
            # the agent's own directories: the current names and, until every host is upgraded, the
            # previous ones (agent docs/WINDOWS_MIGRACAO_NOMES.md)
            "programdata\\sensor-spl",
            "programdata\\sensor-spl-quarantine",
            "programdata\\sensor-spl-driver-lifecycle",
            "programdata\\myproj",
            "programdata\\openedr",
            "program files\\sensor-spl",
            "program files\\myproj",
            "program files\\openedr",
            "$recycle.bin",
            "system volume information",
        )
    ):
        return False
    if delete and (len(parts) < 2 or any(under(r) for r in ("program files", "program files (x86)", "programdata"))):
        return False
    return parts[-1].lower() not in {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr"}
