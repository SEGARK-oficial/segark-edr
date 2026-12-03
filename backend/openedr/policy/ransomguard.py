"""Mirror of the agent's ``ransomguard`` policy chunk, v1 (agent contract ``docs/contratos/ransomguard.md`` §1).

The 16th chunk kind of the signed manifest, last in the signing order (after ``fim``). Strict JSON: an unknown field
refuses the chunk (the agent refuses the whole policy), at most 64 KiB. Without the chunk, or with ``mode=off``, the
agent's RansomGuard stays off; the platform sends it only to agents that announce ``ransomguard`` in
``<policy chunkKinds>`` (``compiler.SUPPORTED_KINDS``).

Every field the contract lists is written explicitly here (the defaults of the table), so a stored version is the
exact chunk the agent receives. The ranges are the contract's; the mirror is never looser than the agent and in a
few places stricter (integers must be JSON integers, not ``true`` or ``5.0``; an exclusion or canary list never
repeats an entry; IP/CIDR prefixes are plain digits).
"""

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_BYTES = 64 * 1024
MAX_PATH_PREFIXES = 256
MAX_THUMBPRINTS = 1024
MAX_CANARY_DIRS = 64
MAX_NEVER_BLOCK = 256
MAX_PATH_CHARS = 1024
THUMBPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
MODES = ("off", "audit", "block")


def _is_control(c: str) -> bool:
    return ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F


def path_error(value: Any) -> str | None:
    """The Linux agent's ``absolute_clean``: absolute ``/x`` (``\\`` read as ``/``), not the root, no ``.`` or ``..``
    component; plus at most 1024 characters and no control characters. ``None`` = valid.

    Only Linux agents apply this chunk today (the Windows agent does not announce it and keeps its local
    policy), and the Linux agent refuses the WHOLE signed policy (every chunk, exclusions and isolation
    included) on a path it cannot normalize. So a drive-letter path (``C:\\Backup``) is refused here, at save
    time, instead of on the hosts."""
    if not isinstance(value, str) or not value.strip():
        return "must be a non-empty path"
    if len(value) > MAX_PATH_CHARS:
        return f"longer than {MAX_PATH_CHARS} characters"
    if any(_is_control(c) for c in value):
        return "must not contain control characters"
    p = value.strip().replace("\\", "/")
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        return "must be a Linux path starting with '/' (drive letters: only Linux agents apply this policy)"
    if not p.startswith("/"):
        return "must be absolute"
    p = p.rstrip("/")
    components = [c for c in p.split("/") if c]
    if not components:
        return "must not be the root"
    if any(c in (".", "..") for c in components):
        return "must not contain '.' or '..'"
    return None


def ip_or_cidr_error(value: Any) -> str | None:
    """The agent's ``valid_cidr`` (crate 36): an IPv4/IPv6 address, optionally ``/bits`` up to 32 or 128.
    No zone index and the prefix in plain digits (stricter). ``None`` = valid."""
    if not isinstance(value, str) or not value or len(value) > 64 or value != value.strip():
        return "not an IP address or CIDR"
    addr, slash, bits = value.partition("/")
    if "%" in addr:
        return "zone index not allowed"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "not an IP address or CIDR"
    if slash and (not bits.isdigit() or len(bits) > 3 or int(bits) > (32 if ip.version == 4 else 128)):
        return "invalid prefix length"
    return None


def _strict_int(value: Any) -> Any:
    if type(value) is not int:  # the agent's integers: no true, 5.0 or "5"
        raise ValueError("must be an integer")
    return value


def _strict_bool(value: Any) -> Any:
    if type(value) is not bool:
        raise ValueError("must be true or false")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Windows(_Strict):
    short_files: int = Field(default=5, ge=1, le=1000)
    short_secs: int = Field(default=90, ge=1, le=3600)
    long_files: int = Field(default=50, ge=1, le=100_000)
    long_hours: int = Field(default=24, ge=1, le=168)

    @field_validator("short_files", "short_secs", "long_files", "long_hours", mode="before")
    @classmethod
    def ints_check(cls, value: Any) -> Any:
        return _strict_int(value)

    @model_validator(mode="after")
    def _coherent(self) -> "Windows":
        if self.long_files < self.short_files:
            raise ValueError("long_files must be at least short_files")
        if self.long_hours * 3600 < self.short_secs:
            raise ValueError("the long window (long_hours) must not be shorter than short_secs")
        return self


class Backup(_Strict):
    max_file_mb: int = Field(default=512, ge=1, le=16384)
    ttl_min: int = Field(default=30, ge=1, le=1440)
    quota_permille: int = Field(default=50, ge=1, le=500)
    quota_max_gb: int = Field(default=20, ge=1, le=4096)
    memory_mb: int = Field(default=256, ge=16, le=4096)
    preventive_snapshot: bool = False

    @field_validator("max_file_mb", "ttl_min", "quota_permille", "quota_max_gb", "memory_mb", mode="before")
    @classmethod
    def ints_check(cls, value: Any) -> Any:
        return _strict_int(value)

    @field_validator("preventive_snapshot", mode="before")
    @classmethod
    def bools_check(cls, value: Any) -> Any:
        return _strict_bool(value)


def _unique(value: list[str], what: str) -> list[str]:
    if len(set(value)) != len(value):
        raise ValueError(f"{what} must not repeat")
    return value


class Exclusions(_Strict):
    path_prefixes: list[str] = Field(default_factory=list, max_length=MAX_PATH_PREFIXES)
    allow_thumbprints: list[str] = Field(default_factory=list, max_length=MAX_THUMBPRINTS)

    @field_validator("path_prefixes")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        for p in value:
            if (why := path_error(p)) is not None:
                raise ValueError(f"path prefix {p[:64]!r}: {why}")
        return _unique(value, "path_prefixes")

    @field_validator("allow_thumbprints")
    @classmethod
    def _thumbprints(cls, value: list[str]) -> list[str]:
        for t in value:
            if not isinstance(t, str) or not THUMBPRINT_RE.match(t):
                raise ValueError(f"{str(t)[:70]!r} is not a SHA-256 in lowercase hex (64 digits)")
        return _unique(value, "allow_thumbprints")


class Remote(_Strict):
    enabled: bool = True
    block_ip: bool = True
    drop_session: bool = True
    block_ttl_min: int = Field(default=1440, ge=1, le=43200)
    never_block: list[str] = Field(default_factory=list, max_length=MAX_NEVER_BLOCK)

    @field_validator("enabled", "block_ip", "drop_session", mode="before")
    @classmethod
    def bools_check(cls, value: Any) -> Any:
        return _strict_bool(value)

    @field_validator("block_ttl_min", mode="before")
    @classmethod
    def ints_check(cls, value: Any) -> Any:
        return _strict_int(value)

    @field_validator("never_block")
    @classmethod
    def _ips(cls, value: list[str]) -> list[str]:
        for ip in value:
            if (why := ip_or_cidr_error(ip)) is not None:
                raise ValueError(f"never_block {str(ip)[:64]!r}: {why}")
        return _unique(value, "never_block")


class RansomGuard(_Strict):
    """``{"v":1,"mode":...}``; every other field optional with the contract's default."""

    v: Literal[1]
    mode: Literal["off", "audit", "block"]
    rollback: bool = True
    windows: Windows = Field(default_factory=Windows)
    backup: Backup = Field(default_factory=Backup)
    exclusions: Exclusions = Field(default_factory=Exclusions)
    canary_dirs: list[str] = Field(default_factory=list, max_length=MAX_CANARY_DIRS)
    remote: Remote = Field(default_factory=Remote)

    @field_validator("v", mode="before")
    @classmethod
    def v_check(cls, value: Any) -> Any:
        return _strict_int(value)

    @field_validator("rollback", mode="before")
    @classmethod
    def bools_check(cls, value: Any) -> Any:
        return _strict_bool(value)

    @field_validator("canary_dirs")
    @classmethod
    def _canaries(cls, value: list[str]) -> list[str]:
        for p in value:
            if (why := path_error(p)) is not None:
                raise ValueError(f"canary dir {p[:64]!r}: {why}")
        return _unique(value, "canary_dirs")


def default() -> dict[str, Any]:
    """The off chunk, every field explicit (what a policy holds until the administrator turns it on)."""
    return RansomGuard.model_validate({"v": 1, "mode": "off"}).model_dump(mode="json")
