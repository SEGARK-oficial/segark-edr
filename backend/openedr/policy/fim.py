"""Windows Server File Integrity Monitoring (chunk ``fim``).

A line-by-line mirror of the agent's ``sensor_wire::fim`` grammar (vendored in
``signer/vendor/crates/linux/17_sensor_wire/fim.rs``): the console refuses here what the signer and the agent
would refuse later, so an administrator sees the reason instead of a failed device policy. The signer
re-validates every chunk with the Rust parser; that one is authoritative. ``signer/tests/data/fim_cases.json``
holds the cases both sides must agree on (``backend/tests/test_fim.py`` and ``signer/tests/policy.rs``).

- File paths: ``X:\\…``, a machine-wide ``%Variable%`` (:data:`FILE_VARIABLES`) or ``%UserProfile%`` (every local
  profile); ``*``/``?`` inside one component; ``recursive`` = the path and everything below, otherwise the path
  and its direct children; ``extensions`` (no dot) narrow a file rule.
- Registry paths: ``HKLM\\…``, ``HKU\\<SID or .DEFAULT>\\…``, ``HKCU\\…`` (every loaded user hive) and ``HKCR\\…``
  (``HKLM\\SOFTWARE\\Classes``); key names are literal; ``value`` names one value (not recursive); ``values: false``
  reports key structure only.
- The most specific rule wins on the agent; on a tie an exclusion wins. ``alert`` is for inclusions only.
"""

from __future__ import annotations

import json
from typing import Any

VERSION = 1
MAX_BYTES = 256 * 1024
MAX_INCLUDE = 1024
MAX_EXCLUDE = 256
MAX_PATTERN_LEN = 512
MAX_COMPONENTS = 64
MAX_EXTENSIONS = 32
MAX_EXTENSION_LEN = 16
MAX_VALUE_NAME_LEN = 255
MAX_KEY_NAME_LEN = 255
EVENTS_PER_SEC_RANGE = (1, 1000)
HASH_MAX_BYTES_CAP = 256 * 1024 * 1024
STORE_RECORDS_RANGE = (1000, 1_000_000)
DEFAULT_LIMITS = {"max_events_per_sec": 100, "hash_max_bytes": 32 * 1024 * 1024, "store_max_records": 100_000}
FILE_VARIABLES = (
    "SystemDrive",
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "ALLUSERSPROFILE",
    "PUBLIC",
)
PER_USER_VARIABLE = "UserProfile"
KINDS = ("file", "registry")
RULE_KEYS = ("kind", "path", "recursive", "extensions", "value", "values", "alert")
POLICY_KEYS = ("v", "enabled", "default_rules", "include", "exclude", "limits")
_INVALID = set('/"<>|')
_EXT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


class FimError(ValueError):
    pass


def _control(c: str) -> bool:
    # Rust char::is_control: general category Cc (C0, DEL and C1).
    o = ord(c)
    return o < 0x20 or 0x7F <= o <= 0x9F


def _rust_len(s: str) -> int:
    """``str::len`` in Rust counts UTF-8 bytes."""
    return len(s.encode("utf-8"))


def _short_name(component: str) -> bool:
    b = component.encode("utf-8")
    return any(b[i] == ord("~") and chr(b[i + 1]).isdigit() and b[i + 1] < 128 for i in range(len(b) - 1))


def _split_file_root(p: str) -> tuple[str, str] | None:
    b = p.encode("utf-8")
    if len(b) >= 2 and b[1:2] == b":" and chr(b[0]).isascii() and chr(b[0]).isalpha():
        rest = p[2:]
        if rest == "":
            return ("drive", "")
        if rest.startswith("\\"):
            return ("drive", rest[1:])
        return None
    if not p.startswith("%"):
        return None
    inner = p[1:]
    if "%" not in inner:
        return None
    name, tail = inner.split("%", 1)
    if tail != "":
        if not tail.startswith("\\"):
            return None
        tail = tail[1:]
    if name.lower() == PER_USER_VARIABLE.lower() and name.isascii():
        return ("user", tail)
    if any(v.lower() == name.lower() for v in FILE_VARIABLES) and name.isascii():
        return ("variable", tail)
    return None


def validate_file_pattern(p: str) -> None:
    if not p or _rust_len(p) > MAX_PATTERN_LEN:
        raise FimError("empty or too long")
    if any(_control(c) or c in _INVALID for c in p):
        raise FimError("invalid character")
    if p.startswith("\\\\"):
        raise FimError("UNC and device paths are not supported")
    split = _split_file_root(p)
    if split is None:
        raise FimError("must start with X:\\, %Variable% or %UserProfile%")
    rest = split[1]
    body = rest[:-1] if rest.endswith("\\") else rest
    count = 0
    if body:
        for c in body.split("\\"):
            if not c or c in (".", "..") or ":" in c or "**" in c or c.endswith((".", " ")) or _short_name(c):
                raise FimError(f"invalid component {c!r}")
            count += 1
    if count > MAX_COMPONENTS:
        raise FimError(f"more than {MAX_COMPONENTS} components")


def validate_registry_path(p: str) -> None:
    if not p or _rust_len(p) > MAX_PATTERN_LEN:
        raise FimError("empty or too long")
    if any(_control(c) for c in p):
        raise FimError("invalid character")
    if p.endswith("\\"):
        p = p[:-1]
    parts = p.split("\\")
    head = parts[0].upper() if parts[0].isascii() else parts[0]
    components: list[str]
    if head in ("HKLM", "HKEY_LOCAL_MACHINE"):
        root, components = "machine", []
    elif head in ("HKU", "HKEY_USERS"):
        root, components = "users", []
    elif head in ("HKCU", "HKEY_CURRENT_USER"):
        root, components = "user", []
    elif head in ("HKCR", "HKEY_CLASSES_ROOT"):
        root, components = "machine", ["SOFTWARE", "Classes"]
    else:
        raise FimError("must start with HKLM\\, HKU\\, HKCU\\ or HKCR\\")
    for c in parts[1:]:
        if not c or len(c) > MAX_KEY_NAME_LEN:
            raise FimError(f"invalid key name {c!r}")
        components.append(c)
    if len(components) > MAX_COMPONENTS:
        raise FimError(f"more than {MAX_COMPONENTS} components")
    if root == "users":
        if not components:
            raise FimError("HKU needs a hive (SID or .DEFAULT)")
        hive = components[0]
        sid_like = hive.startswith("S-1-") and all(ch.isascii() and (ch.isalnum() or ch in "-_") for ch in hive)
        if not (sid_like or hive.lower() == ".default"):
            raise FimError("HKU hive must be a SID or .DEFAULT")
    if root == "machine" and not components:
        raise FimError("a whole hive cannot be monitored")


def _bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise FimError(f"{name} must be true or false")
    return value


def _int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise FimError(f"{name} must be an integer")
    return value


def normalise_rule(rule: Any, exclusion: bool) -> dict[str, Any]:
    """A rule with every field explicit (the shape stored and shipped)."""
    if not isinstance(rule, dict):
        raise FimError("a rule must be an object")
    unknown = set(rule) - set(RULE_KEYS)
    if unknown:
        raise FimError(f"unknown field(s) {', '.join(sorted(unknown))}")
    if "kind" not in rule or rule["kind"] not in KINDS:
        raise FimError("kind must be file or registry")
    if "path" not in rule or not isinstance(rule["path"], str):
        raise FimError("path must be a string")
    kind, path = rule["kind"], rule["path"]
    recursive = _bool(rule.get("recursive", True), "recursive")
    values = _bool(rule.get("values", True), "values")
    alert = _bool(rule.get("alert", False), "alert")
    extensions = rule.get("extensions", [])
    if not isinstance(extensions, list) or not all(isinstance(e, str) for e in extensions):
        raise FimError("extensions must be a list of strings")
    value = rule.get("value")
    if value is not None and not isinstance(value, str):
        raise FimError("value must be a string")
    if exclusion and alert:
        raise FimError("an exclusion cannot alert")
    if kind == "file":
        if value is not None:
            raise FimError("value is a registry field")
        if not values:
            raise FimError("values is a registry field")
        if len(extensions) > MAX_EXTENSIONS:
            raise FimError(f"more than {MAX_EXTENSIONS} extensions")
        for e in extensions:
            if not e or len(e) > MAX_EXTENSION_LEN or not set(e) <= _EXT_CHARS:
                raise FimError(f"invalid extension {e!r} (letters/digits, no dot)")
        validate_file_pattern(path)
    else:
        if extensions:
            raise FimError("extensions is a file field")
        if value is not None:
            if recursive:
                raise FimError("a single value cannot be recursive")
            if not values:
                raise FimError("a single value needs values=true")
            if len(value) > MAX_VALUE_NAME_LEN or any(_control(c) for c in value):
                raise FimError("invalid value name")
        validate_registry_path(path)
    return {
        "kind": kind,
        "path": path,
        "recursive": recursive,
        "extensions": list(extensions),
        "value": value,
        "values": values,
        "alert": alert,
    }


def normalise_limits(limits: Any) -> dict[str, int]:
    if not isinstance(limits, dict):
        raise FimError("limits must be an object")
    unknown = set(limits) - set(DEFAULT_LIMITS)
    if unknown:
        raise FimError(f"limits: unknown field(s) {', '.join(sorted(unknown))}")
    out = {k: _int(limits.get(k, d), f"limits.{k}") for k, d in DEFAULT_LIMITS.items()}
    lo, hi = EVENTS_PER_SEC_RANGE
    if not lo <= out["max_events_per_sec"] <= hi:
        raise FimError(f"limits.max_events_per_sec: outside {lo}..{hi}")
    if not 0 <= out["hash_max_bytes"] <= HASH_MAX_BYTES_CAP:
        raise FimError(f"limits.hash_max_bytes: outside 0..{HASH_MAX_BYTES_CAP}")
    lo, hi = STORE_RECORDS_RANGE
    if not lo <= out["store_max_records"] <= hi:
        raise FimError(f"limits.store_max_records: outside {lo}..{hi}")
    return out


def normalise(content: Any) -> dict[str, Any]:
    """Validate a ``fim`` chunk and return it with every field explicit (a fixed point)."""
    if not isinstance(content, dict):
        raise FimError("fim must be a JSON object")
    unknown = set(content) - set(POLICY_KEYS)
    if unknown:
        raise FimError(f"unknown field(s) {', '.join(sorted(unknown))}")
    if type(content.get("v")) is not int or content["v"] != VERSION:
        raise FimError(f"version {content.get('v')!r} (supported {VERSION})")
    if "enabled" not in content:
        raise FimError("enabled is required")
    enabled = _bool(content["enabled"], "enabled")
    default_rules = _bool(content.get("default_rules", True), "default_rules")
    include, exclude = content.get("include", []), content.get("exclude", [])
    if not isinstance(include, list) or not isinstance(exclude, list):
        raise FimError("include and exclude must be lists")
    if len(include) > MAX_INCLUDE:
        raise FimError(f"include: more than {MAX_INCLUDE} rules")
    if len(exclude) > MAX_EXCLUDE:
        raise FimError(f"exclude: more than {MAX_EXCLUDE} rules")
    rules_in, rules_out = [], []
    for i, r in enumerate(include):
        try:
            rules_in.append(normalise_rule(r, False))
        except FimError as exc:
            raise FimError(f"include[{i}] {_path(r)}: {exc}") from exc
    for i, r in enumerate(exclude):
        try:
            rules_out.append(normalise_rule(r, True))
        except FimError as exc:
            raise FimError(f"exclude[{i}] {_path(r)}: {exc}") from exc
    out = {
        "v": VERSION,
        "enabled": enabled,
        "default_rules": default_rules,
        "include": rules_in,
        "exclude": rules_out,
        "limits": normalise_limits(content.get("limits", {})),
    }
    size = len(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
    if size > MAX_BYTES:
        raise FimError(f"chunk is {size} bytes; the agent accepts at most {MAX_BYTES}")
    return out


def _path(rule: Any) -> str:
    return repr(rule.get("path")) if isinstance(rule, dict) else ""
