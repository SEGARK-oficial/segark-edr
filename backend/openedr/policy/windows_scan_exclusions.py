"""Windows on-demand/scheduled scan exclusions (chunk ``windows_scan_exclusions``).

A line-by-line mirror of the agent's ``sensor_wire::scan_exclusions`` grammar (vendored in
``signer/vendor/crates/linux/17_sensor_wire/scan_exclusions.rs``): the console refuses here what the signer
and the agent would refuse later, so an administrator sees the reason instead of a failed device policy.
The signer re-validates every chunk with the Rust parser; that one is authoritative.

- ``C:\\Backups\\`` (trailing ``\\``) excludes a directory; ``D:\\db\\data.mdf`` one file; ``*.vhdx`` (no ``\\``)
  a file name in any directory; ``%ProgramData%\\Vendor\\`` starts from an allowed machine-wide variable.
- ``*``/``?`` match inside one component; matching ignores case.
- Refused: UNC/device paths, ``/``, ``.``/``..``/``**``, invalid characters, 8.3 aliases, per-user
  variables, and blinding patterns: a protected tree or one of its ancestors (any profile, named or
  wildcard, counts), a wildcard directory inside a protected tree, a wildcard file name anywhere without a
  literal non-executable extension, an executable name valid everywhere (``pagefile.sys`` included: use
  ``C:\\pagefile.sys``).
"""

from __future__ import annotations

import itertools
import json
import unicodedata

VERSION = 1
MAX_PATTERNS = 256
MAX_PATTERN_LEN = 512
MAX_BYTES = 160 * 1024
VARIABLES = (
    "SystemDrive",
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
)
PROTECTED_TREES = (
    "windows",
    "windows\\system32",
    "windows\\system32\\drivers",
    "windows\\system32\\tasks",
    "windows\\syswow64",
    "windows\\tasks",
    "windows\\temp",
    "program files",
    "program files\\common files",
    "program files (x86)",
    "program files (x86)\\common files",
    "programdata",
    "programdata\\microsoft\\windows\\start menu\\programs\\startup",
    "users",
    "users\\public",
    "users\\default",
    "users\\*",
    "users\\*\\appdata",
    "users\\*\\appdata\\local",
    "users\\*\\appdata\\local\\temp",
    "users\\*\\appdata\\locallow",
    "users\\*\\appdata\\roaming",
    "users\\*\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup",
    "users\\*\\downloads",
    "users\\*\\desktop",
    "users\\*\\documents",
)
EXECUTABLE_EXTENSIONS = frozenset(
    {
        *("exe", "dll", "sys", "drv", "efi", "scr", "com", "pif", "cpl", "ocx", "msi", "msp", "lnk"),
        *("jar", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc"),
        *("ws", "hta", "sct", "scf", "url", "inf", "reg", "chm", "mht", "mhtml", "py", "pyc", "pyw"),
        *("pyz", "xll", "wll", "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "ppam", "appx", "msix", "iso"),
    }
)
_DEFAULT_LOCATION = {
    "SystemRoot": ("windows",),
    "windir": ("windows",),
    "ProgramFiles": ("program files",),
    "ProgramW6432": ("program files",),
    "ProgramFiles(x86)": ("program files (x86)",),
    "ProgramData": ("programdata",),
    "CommonProgramFiles": ("program files", "common files"),
    "CommonProgramFiles(x86)": ("program files (x86)", "common files"),
}


def _ascii_lower(text: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in text)


def _is_glob(component: str) -> bool:
    return "*" in component or "?" in component


def _glob(pattern: str, text: str) -> bool:
    """``*``/``?`` match of one (lowercased) component, the agent's iterative backtracking."""
    p = t = mark = 0
    star = None
    while t < len(text):
        if p < len(pattern) and pattern[p] in ("?", text[t]):
            p += 1
            t += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif star is not None:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])


def _component_matches(pattern: str, text: str) -> bool:
    return _glob(pattern, text) if _is_glob(pattern) else pattern == text


def _tree_component(pattern: str, tree: str) -> bool:
    # ``*`` in a protected tree is any profile, named or wildcard.
    return tree == "*" or _component_matches(pattern, tree)


def _covers(path: list[str], tree: str) -> bool:
    parts = tree.split("\\")
    return len(path) <= len(parts) and all(_tree_component(p, t) for p, t in zip(path, parts, strict=False))


def _inside_depth(dirs: list[str]) -> int | None:
    """Length of the deepest protected tree that contains ``dirs`` (or is it)."""
    depths = [
        len(parts)
        for parts in (tree.split("\\") for tree in PROTECTED_TREES)
        if len(dirs) >= len(parts) and all(_tree_component(p, t) for p, t in zip(dirs, parts, strict=False))
    ]
    return max(depths) if depths else None


def _glob_over_tree(dirs: list[str]) -> bool:
    """A wildcard standing for the name of a protected tree (``C:\\*\\explorer.exe``); only a profile slot
    (``Users\\*``, which also covers Public and Default) takes one."""
    trees = [tree.split("\\") for tree in PROTECTED_TREES]

    def profile_slot(i: int) -> bool:
        return any(
            len(t) > i and t[i] == "*" and all(_tree_component(p, c) for p, c in zip(dirs[:i], t[:i], strict=False))
            for t in trees
        )

    return any(
        all(_tree_component(p, t) for p, t in zip(dirs, tree, strict=False))
        and any(
            t != "*" and _is_glob(p) and not profile_slot(i) for i, (p, t) in enumerate(zip(dirs, tree, strict=False))
        )
        for tree in trees
    )


def _short_name(component: str) -> bool:
    """An 8.3 alias (``PROGRA~1``): the scan enumerates long names, so it would never match as written."""
    return any(a == "~" and b.isascii() and b.isdigit() for a, b in itertools.pairwise(component))


def _extension(name: str) -> str | None:
    return _ascii_lower(name.rsplit(".", 1)[1]) if "." in name else None


def _name_glob(p: str) -> None:
    ext = _extension(p)
    if not ext or _is_glob(ext) or ext in EXECUTABLE_EXTENSIONS:
        raise ValueError("a wildcard file name needs a literal extension that is not an executable or script")


def _name_pattern(p: str) -> None:
    if ":" in p or p in (".", "..") or p.endswith((".", " ")) or _short_name(p):
        raise ValueError("invalid file name")
    if _is_glob(p):
        _name_glob(p)
        return
    if _extension(p) in EXECUTABLE_EXTENSIONS:
        raise ValueError("an executable is excluded by its full path, never by name everywhere")


def _split_root(p: str) -> tuple[str | None, str] | None:
    """(variable or None for a drive, rest after the root separator)."""
    if len(p) >= 3 and p[0].isascii() and p[0].isalpha() and p[1] == ":" and p[2] == "\\":
        return None, p[3:]
    if not p.startswith("%"):
        return None
    name, sep, tail = p[1:].partition("%")
    if not sep:
        return None
    canonical = next((v for v in VARIABLES if _ascii_lower(v) == _ascii_lower(name)), None)
    if canonical is None or not tail.startswith("\\"):
        return None
    return canonical, tail[1:]


def validate_pattern(p: str) -> str:
    """The pattern, or ``ValueError`` with the agent's reason."""
    if not p or len(p.encode()) > MAX_PATTERN_LEN:
        raise ValueError("empty or too long")
    if any(unicodedata.category(c) == "Cc" or c in '/"<>|' for c in p):
        raise ValueError("invalid character")
    if p.startswith("\\\\"):
        raise ValueError("UNC and device paths are not supported")
    if "\\" not in p:
        _name_pattern(p)
        return p
    split = _split_root(p)
    if split is None:
        raise ValueError("must start with X:\\ or %Variable%\\ (machine-wide variables only)")
    variable, rest = split
    directory = rest.endswith("\\")
    body = rest[:-1] if directory else rest
    components = body.split("\\") if body else []
    for c in components:
        if not c or c in (".", "..") or ":" in c or "**" in c or c.endswith((".", " ")) or _short_name(c):
            raise ValueError(f"invalid component {c!r}")
    if not components:
        raise ValueError("excludes a whole drive or system tree")
    path = [*(_DEFAULT_LOCATION.get(variable, ()) if variable else ()), *(c.lower() for c in components)]
    dirs, name = (path, None) if directory else (path[:-1], path[-1])
    if directory and any(_covers(path, tree) for tree in PROTECTED_TREES):
        raise ValueError("excludes a protected system tree")
    if _glob_over_tree(dirs):
        raise ValueError("a wildcard standing for a protected system tree")
    # Below the deepest protected tree that contains the path, no directory level may be a wildcard.
    depth = _inside_depth(dirs)
    if depth is not None and any(_is_glob(c) for c in dirs[depth:]):
        raise ValueError("a wildcard directory inside a protected system tree")
    if name is not None and _is_glob(name):
        _name_glob(components[-1])
    return p


def chunk(patterns: list[str]) -> dict[str, object]:
    return {"v": VERSION, "on_demand": list(patterns)}


def validate(patterns: list[str]) -> list[str]:
    """The whole list as the chunk will carry it (count, every pattern, canonical size)."""
    if len(patterns) > MAX_PATTERNS:
        raise ValueError(f"at most {MAX_PATTERNS} patterns")
    for p in patterns:
        if not isinstance(p, str):
            raise ValueError("patterns are strings")
        try:
            validate_pattern(p)
        except ValueError as e:
            raise ValueError(f"{p!r}: {e}") from None
    size = len(json.dumps(chunk(patterns), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
    if size > MAX_BYTES:
        raise ValueError(f"the exclusions take {size} bytes once encoded (limit {MAX_BYTES})")
    return patterns
