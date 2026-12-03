"""Minimization before anything leaves for the intel (contract K7, LGPD): the record builder only copies
fields from an explicit allow list, and this module

* pseudonymizes the tenant: ``HMAC-SHA256(OPENEDR_INTEL_TENANT_HMAC_KEY, tenant uuid)`` (the intel never
  sees the uuid, and without the key it cannot link the pseudonym back);
* generalizes paths: the user's part of a home directory becomes ``<user>``, file names in user-writable
  places become ``<file>`` (keeping the extension), and ids (numbers, uuids, long hex, container layers)
  become ``<id>``;
* refuses a record whose text still carries personal data: an IP address, an e-mail, a home path, or any
  value from the tenant's own forbidden list (host names, user names, command lines). A refused record
  is dropped and counted, never sent "cleaned up" by guesswork.
"""

import hashlib
import hmac
import posixpath
import re
import uuid
from collections.abc import Iterable
from typing import Any

IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_H = "[0-9A-Fa-f]{1,4}"
IPV6_RE = re.compile(rf"(?<![0-9A-Fa-f:])(?:(?:{_H}:){{7}}{_H}|(?:{_H}:){{1,6}}:{_H}(?::{_H}){{0,5}})(?![0-9A-Fa-f:])")
EMAIL_RE = re.compile(r"[^\s@]+@[^\s@]+\.[A-Za-z]{2,}")
HOME_RE = re.compile(r"(?:^|/)home/(?!<user>(?:/|$))[^/]+")
ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$"
)
# Places where file names are the system's, not a person's: the name is kept.
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/opt/", "/etc/", "/boot/", "/snap/")
# Directory names kept as they are under a user-writable tree (everything else becomes <dir>).
COMMON_DIRS = {
    "docker",
    "overlay2",
    "containers",
    "containerd",
    "merged",
    "rootfs",
    "snapshots",
    "Downloads",
    "Desktop",
    "Documents",
    "tmp",
    ".cache",
    ".local",
    "bin",
    "share",
    "lib",
    ".config",
    "www",
    "html",
    "public_html",
    "uploads",
    "wp-content",
    "plugins",
    "themes",
    "node_modules",
    "site-packages",
    ".ssh",
    "cron",
    "systemd",
    "user",
    "shm",
    "run",
    "var",
    "log",
    "spool",
    "mail",
    "src",
    "app",
    "data",
    "vendor",
}
MAX_PATH = 512
MAX_DEPTH = 12


def tenant_pseudonym(key: str, tenant_id: uuid.UUID | str) -> str:
    return hmac.new(key.encode(), str(tenant_id).encode(), hashlib.sha256).hexdigest()


def _ext(name: str) -> str:
    base, dot, ext = name.rpartition(".")
    if dot and base and re.fullmatch(r"[A-Za-z0-9]{1,8}", ext):
        return "." + ext.lower()
    return ""


def generalize_path(path: str | None) -> str | None:
    """A path with nothing that names a person or a host (``None`` when there is no usable path)."""
    if not path:
        return None
    p = path.strip().replace("\\", "/")
    if not p.startswith("/"):
        return "<relative>" if p else None
    p = posixpath.normpath(p)
    parts = [s for s in p.split("/") if s][:MAX_DEPTH]
    if not parts:
        return "/"
    system = any(p.startswith(prefix) for prefix in SYSTEM_PREFIXES)
    out: list[str] = []
    for i, seg in enumerate(parts):
        last = i == len(parts) - 1
        prev = parts[i - 1] if i else ""
        if i == 1 and parts[0] == "home":
            out.append("<user>")
        elif (i == 2 and parts[0] == "run" and prev == "user") or ID_SEGMENT.match(seg):
            out.append("<id>")
        elif last and not system:
            out.append("<file>" + _ext(seg))
        elif system or seg in COMMON_DIRS or (i == 0):
            out.append(seg if re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", seg) else "<dir>")
        else:
            out.append("<dir>")
    result = "/" + "/".join(out)
    return result[:MAX_PATH]


def personal_data_in(value: str) -> str | None:
    if any(all(int(o) <= 255 for o in m.group(0).split(".")) for m in IPV4_RE.finditer(value)):
        return "ipv4"
    if IPV6_RE.search(value):
        return "ipv6"
    if EMAIL_RE.search(value):
        return "email"
    if HOME_RE.search(value):
        return "home_path"
    return None


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if k == "features_b64":
                continue  # opaque numbers (base64): no free text
            yield from _strings(v)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _strings(v)


# System accounts are not people: their names appear in rule ids and threat names legitimately.
SYSTEM_ACCOUNTS = {
    "root",
    "daemon",
    "nobody",
    "www-data",
    "apache",
    "nginx",
    "postgres",
    "mysql",
    "redis",
    "systemd",
    "unknown",
    "none",
    "null",
    "admin",
    "user",
    "ubuntu",
    "debian",
    "centos",
    "ec2-user",
}


def forbidden_values(values: Iterable[str | None]) -> set[str]:
    """Normalized values that must not appear in any record: the tenant's host names, the users and the
    command lines seen with the file. Values under 4 characters and system accounts are left out (they
    would match ordinary words)."""
    out = set()
    for v in values:
        if not v:
            continue
        s = v.strip().lower()
        if len(s) >= 4 and s not in SYSTEM_ACCOUNTS:
            out.add(s[:256])
    return out


def check_record(record: dict[str, Any], forbidden: set[str]) -> str | None:
    """Why the record cannot leave (``None`` = it can)."""
    for text in _strings(record):
        kind = personal_data_in(text)
        if kind:
            return kind
        low = text.lower()
        for f in forbidden:
            if f in low and re.search(rf"(?<![a-z0-9]){re.escape(f)}(?![a-z0-9])", low):
                return "tenant_value"
    return None


# Contract C3 (segark-labs docs/contratos/fase1.md): the fleet's signals on a sample, from allow lists only.
HINT_SOURCES = ("vdl", "rules", "hash", "ml", "behavioral", "reputation", "blocklist")
MAX_FIRST_SEEN_DAYS = 36_500


def prevalence_band(devices: int) -> str | None:
    if devices <= 0:
        return None
    if devices == 1:
        return "1"
    if devices <= 5:
        return "2-5"
    return "6-50" if devices <= 50 else ">50"


def sample_hints(sources: Iterable[str], first_seen: Any, devices: int, now: Any) -> dict[str, Any] | None:
    """``{"local_sources", "first_seen_days", "prevalence_band"}`` of a sample, or ``None`` when the tenant has no
    observation of it. Only the contract's values leave: a source outside ``HINT_SOURCES`` is dropped, the age is a
    whole number of days (never a date) and the device count becomes a band. No id, name or path can get in."""
    band = prevalence_band(devices)
    if band is None or first_seen is None:
        return None
    days = max(0, min(MAX_FIRST_SEEN_DAYS, int((now - first_seen).total_seconds() // 86400)))
    picked = {s for s in sources if isinstance(s, str)} & set(HINT_SOURCES)
    return {
        "local_sources": [s for s in HINT_SOURCES if s in picked],
        "first_seen_days": days,
        "prevalence_band": band,
    }
