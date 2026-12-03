"""What a sample is, decided by its bytes (never by the extension or the agent's word).

Sendable: ELF, shell/Python/PHP scripts (shebang or ``<?php``) and JAR (a zip with ``META-INF/`` or
``.class``). Never: documents (PDF, OLE/old Office, OOXML, ODF), images or any other binary. An office zip
(``[Content_Types].xml``, ``word/``, ``xl/``, ``ppt/``, ``mimetype``) is a document even with ``META-INF/``.
The intel (centralops-commercial ``billing_plane/intel/filetype.py``) applies the same rule on receipt.
"""

import io
import re
import zipfile

SHEBANG_RE = re.compile(rb"^#![ \t]*(\S+)(?:[ \t]+(\S+))?")
SH = {"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox"}
DOC_MAGIC = (b"%PDF", b"\xd0\xcf\x11\xe0", b"{\\rtf", b"\x89PNG", b"\xff\xd8\xff", b"GIF8")
OFFICE_MARKERS = ("[Content_Types].xml", "word/", "xl/", "ppt/", "mimetype", "content.xml")


def _interp(name: bytes) -> str:
    base = name.rsplit(b"/", 1)[-1].decode("ascii", "replace")
    return re.sub(r"[0-9.]+$", "", base)  # python3.11 -> python


def classify(data: bytes) -> str | None:
    """``elf``/``sh``/``py``/``php``/``jar``, ou ``None`` (não enviável)."""
    if not data:
        return None
    if data[:4] == b"\x7fELF":
        return "elf"
    if any(data.startswith(m) for m in DOC_MAGIC):
        return None
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()[:10_000]
        except (zipfile.BadZipFile, ValueError, OSError):
            return None
        if any(n == m or n.startswith(m) for n in names for m in OFFICE_MARKERS):
            return None
        if any(n.startswith("META-INF/") for n in names) or any(n.endswith(".class") for n in names):
            return "jar"
        return None
    head = data[:4096]
    if b"\x00" in head:
        return None  # binário que não é ELF
    if head.lstrip().startswith(b"<?php"):
        return "php"
    m = SHEBANG_RE.match(head)
    if not m:
        return None
    interp = _interp(m.group(1))
    if interp == "env" and m.group(2):
        interp = _interp(m.group(2))
    if interp in SH:
        return "sh"
    if interp in ("python", "pypy"):
        return "py"
    if interp == "php":
        return "php"
    return None
