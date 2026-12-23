"""Mirrors of the agent's policy chunk schemas (``17_sensor_wire``), used to refuse bad content
before it reaches the signer. The signer re-validates every chunk with the agent's own parsers, so
these mirrors can only be stricter than the agent, never looser.

Extra rules on top of the agent's parsers, each one closing a silent failure:

* ``feature_flags``: unknown keys are refused here (the agent would accept and ignore them).
* ``isolation_exceptions``: the isolation service's CIDR rules (prefix >= /16 or /48, host bits
  zero, no reserved ranges) are enforced; the agent refuses the whole policy otherwise.
* ``allowlists``: exclusions that would blind the on-access scanner (``/`` and top-level system
  directories) are refused, and the same hash can never be allowed and blocked.
* ``telemetry_pack``: the agent's pack loader rules (``pack.validate_pack_file``); the SQL itself is
  checked with a conservative mirror when the policy is saved (``pack.check_read_only_sql``).

Which settings need a second administrator is decided per policy type (``types.risky_changes``).
"""

import ipaddress
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from openedr.policy import (
    behavior,
    device_control,
    disk_encryption,
    fim,
    firewall,
    network_block,
    pack,
    ransomguard,
    windows_scan_exclusions,
)

KNOWN_FLAGS: dict[str, str] = {
    "windows.quarantine.auto": "Windows: quarantine verified malware asynchronously after a bound rescan",
    "amsi.enabled": "Windows: scan scripts through AMSI (PowerShell, VBScript/JScript, Office VBA, .NET)",
    "amsi.block": "Windows: block scripts AMSI detects (off = report only)",
    "response.kill_enabled": "Sensor runs the kill / kill-parent-tree actions of its rules",
    "response.kill_enforce": "Kill for real; off (with kill_enabled) = audit mode",
    "onaccess.process_termination": "Terminate the process on an on-access detection",
    "isolation.auto_enabled": "Network isolation triggered by detections",
    "response.container_isolation_enabled": "Sensor runs the isolate-container action of its rules (alone = audit: "
    "records the container it would isolate)",
    "response.container_isolation_enforce": "Isolate the container's network for real (prevention: needs "
    "prevention.opt_in)",
    "response.network_block_enabled": "Sensor runs the block-remote-ip action of its rules (alone = audit: records the "
    "remote IP it would block)",
    "response.network_block_enforce": "Block the remote IP for real through the network_block policy (prevention: "
    "needs prevention.opt_in; the policy's dynamic mode still applies)",
    "response.process_isolation_enabled": "Sensor runs the isolate-process-network action of its rules (alone = audit: "
    "records the cgroup it would isolate)",
    "response.process_isolation_enforce": "Cut the network of the process's cgroup for real (prevention: needs "
    "prevention.opt_in)",
    "onaccess.enabled": "On-access scanning service enabled (the package forces it on)",
    "onaccess.block": "On-access blocks (permission events, fail-open on timeout); off = notify only",
    "prevention.opt_in": "Customer accepts prevention: block, kill, on-access termination and auto isolation act "
    "only with it (agent contract docs/contratos/prevencao-opt-in.md)",
    "telemetry.tables.process_events": "Telemetry: process executions",
    "telemetry.tables.file_events": "Telemetry: file activity in watched directories (aggregated)",
    "telemetry.tables.network_connections": "Telemetry: TCP connections with SNI (aggregated)",
    "telemetry.tables.dns_events": "Telemetry: DNS queries (aggregated)",
    "telemetry.tables.account_events": "Telemetry: account changes",
    "telemetry.tables.security_policy_events": "Telemetry: security policy changes",
    "telemetry.tables.container_events": "Telemetry: container lifecycle",
}

TABLES = {  # name -> aggregated (accepts window_secs)
    "process_events": False,
    "file_events": True,
    "network_connections": True,
    "dns_events": True,
    "account_events": False,
    "security_policy_events": False,
    "container_events": False,
}
BLINDING_PATHS = {
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",  # noqa: S108 - a path users may not exclude, not a temp file
    "/usr",
    "/var",
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _abs_path(p: str, max_len: int) -> str:
    if not p.startswith("/") or len(p.encode()) > max_len or any(ord(c) < 32 or ord(c) == 127 for c in p):
        raise ValueError(f"invalid path {p!r}: absolute, printable, at most {max_len} bytes")
    segments = p.split("/")[1:]
    last = len(segments) - 1
    if any(s in (".", "..") or (s == "" and i != last) for i, s in enumerate(segments)):
        raise ValueError(f"path {p!r} is not normalised (//, . or ..)")
    return p


def _not_blinding(p: str) -> str:
    if p.rstrip("/") in BLINDING_PATHS or p == "/":
        raise ValueError(f"excluding {p!r} would blind the sensor on that system directory")
    return p


# ------------------------------------------------------------------------------ feature_flags


def validate_feature_flags(content: Any) -> dict[str, bool]:
    if not isinstance(content, dict) or not content:
        raise ValueError("feature_flags must be a non-empty object of booleans")
    if len(content) > 256:
        raise ValueError("at most 256 flags")
    for key, value in content.items():
        if key not in KNOWN_FLAGS:
            raise ValueError(f"unknown flag {key!r} (the agent would ignore it)")
        if not isinstance(value, bool):
            raise ValueError(f"flag {key!r} must be true or false")
    return content


# ------------------------------------------------------------------------------ data_collection


class TableCfg(_Strict):
    enabled: bool | None = None
    max_rate_per_sec: int | None = Field(default=None, ge=1, le=10_000)
    window_secs: int | None = Field(default=None, ge=1, le=300)
    paths: list[str] | None = Field(default=None, max_length=128)
    datafeed: bool | None = None

    @field_validator("paths")
    @classmethod
    def _paths(cls, value: list[str] | None) -> list[str] | None:
        if value is not None:
            for p in value:
                _abs_path(p, 512)
        return value


class DataCollection(_Strict):
    v: Literal[1]
    tables: dict[str, TableCfg] = Field(default_factory=dict)
    journal_size_limit_mb: int | None = Field(default=None, ge=64, le=65_536)
    daily_upload_limit_mb: int | None = Field(default=None, ge=100, le=4_000_000)

    @model_validator(mode="after")
    def _tables(self) -> "DataCollection":
        for name, cfg in self.tables.items():
            if name not in TABLES:
                raise ValueError(f"unknown table {name!r}")
            if cfg.window_secs is not None and not TABLES[name]:
                raise ValueError(f"{name} is not aggregated: window_secs not allowed")
            if cfg.paths is not None and name != "file_events":
                raise ValueError("paths only applies to file_events")
        return self


# ------------------------------------------------------------------------------ antimalware

WEEKDAYS = ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday")


class ScheduledScan(_Strict):
    enabled: bool = True
    name: str = Field(default="scheduled", pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    days: list[Literal["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"]] = Field(
        min_length=1
    )
    time: str = Field(pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
    paths: list[str] = Field(default_factory=lambda: ["/"], min_length=1, max_length=256)
    exclusions: list[str] = Field(default_factory=list, max_length=256)
    scan_archives: bool = False
    detect_puas: bool = False
    # Windows (agent PR #137, ``sensor_wire::ScheduledScan``): também a memória dos processos e os setores de boot.
    # ``serde(default, skip_serializing_if = "is_false")`` no agente: falso sai do chunk (a forma antiga, que os
    # agentes anteriores aceitam). O chunk compartilhado nunca os leva; o compilador acrescenta ``true`` só no
    # chunk de um Windows que anuncia ``scanMemory``/``scanBoot`` (``compiler.antimalware_ref``).
    scan_memory: bool | None = Field(default=None, strict=True)
    scan_boot: bool | None = Field(default=None, strict=True)

    @model_validator(mode="after")
    def _omit_false(self) -> "ScheduledScan":
        if self.scan_memory is False:
            self.scan_memory = None
        if self.scan_boot is False:
            self.scan_boot = None
        return self

    @field_validator("days")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("days must not repeat")
        return value

    @field_validator("paths", "exclusions")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        for p in value:
            if not p.startswith("/") or len(p) > 1024 or ".." in p.split("/") or any(ord(c) < 32 for c in p):
                raise ValueError(f"invalid path {p!r}")
        return value


class Pua(_Strict):
    enabled: bool = False
    approved: list[str] = Field(default_factory=list, max_length=256)

    @field_validator("approved")
    @classmethod
    def _names(cls, value: list[str]) -> list[str]:
        for n in value:
            if not n or len(n) > 128 or any(ord(c) < 32 for c in n):
                raise ValueError(f"invalid PUA name {n!r}")
        return value


class MlElf(_Strict):
    """``antimalware.ml.elf`` (agent ``sensor_wire::ml::MlElfPolicy``, contrato ``ml-elf.md`` §2). ``block`` vale com o
    aceite de prevenção (sem ele o compilador manda ``alert``) e só na faixa de bloqueio medida do modelo."""

    mode: Literal["off", "report", "alert", "block"] = "off"
    features: bool = Field(default=False, strict=True)


class MlPe(_Strict):
    """``antimalware.ml.pe`` (agent PR #112, ``sensor_wire::ml::MlPePolicy``, contrato ``ml-pe.md`` §2.2): o cloud
    agent do Windows o traduz no DWORD ``PeMl\\Mode``. Não existe ``block``: o ML de PE nunca age no host."""

    mode: Literal["off", "report", "alert"] = "off"


class Ml(_Strict):
    elf: MlElf | None = None
    pe: MlPe | None = None


class ExecGate(_Strict):
    """``antimalware.exec_gate`` (PR D do agente, docs/contratos/exec-elf-novo.md §2): o exec de um ELF novo e
    desconhecido espera um veredito. Só vai no chunk de um agente que anuncia ``<policy execGate="1">``
    (``compiler.exec_gate_announced``): o esquema do agente é estrito."""

    mode: Literal["auto", "off", "alert", "block_on_malicious", "block_unknown_new"] = "auto"
    new_window_s: int = Field(default=3600, ge=60, le=604_800, strict=True)
    cloud_timeout_ms: int = Field(default=1500, ge=100, le=3000, strict=True)
    on_timeout: Literal["allow", "block"] = "allow"
    ml: bool = Field(default=True, strict=True)

    @model_validator(mode="after")
    def _fail_closed_only_strict(self) -> "ExecGate":
        if self.on_timeout == "block" and self.mode != "block_unknown_new":
            raise ValueError("on_timeout=block needs mode block_unknown_new")
        return self


class Antimalware(_Strict):
    v: Literal[1]
    scheduled: ScheduledScan | None = None
    on_demand_exclusions: list[str] = Field(default_factory=list, max_length=256)
    pua: Pua | None = None
    # O chunk compartilhado nunca leva ``ml`` (um agente anterior recusaria o chunk inteiro pela chave): o
    # compilador o acrescenta só no chunk de quem anuncia ``<policy antimalwareMl>`` (``compiler.antimalware_ref``).
    ml: Ml | None = None
    # PR D do agente: idem, só no chunk de quem anuncia (``compiler.exec_gate_announced``).
    exec_gate: ExecGate | None = None

    @field_validator("on_demand_exclusions")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        for p in value:
            _not_blinding(p)
            if not p.startswith("/") or len(p) > 1024 or ".." in p.split("/"):
                raise ValueError(f"invalid path {p!r}")
        return value


class WindowsScanExclusions(_Strict):
    """Chunk ``windows_scan_exclusions`` (Windows agents only): the agent's ``sensor_wire::scan_exclusions``."""

    v: Literal[1]
    on_demand: list[str] = Field(default_factory=list, max_length=windows_scan_exclusions.MAX_PATTERNS)

    @field_validator("on_demand")
    @classmethod
    def _patterns(cls, value: list[str]) -> list[str]:
        return windows_scan_exclusions.validate(value)


# ------------------------------------------------------------------------------ allowlists


class CollectionExclusions(_Strict):
    processes: list[str] = Field(default_factory=list, max_length=4096)
    paths: list[str] = Field(default_factory=list, max_length=4096)

    @field_validator("paths")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        return [_not_blinding(_abs_path(p, 4096)) for p in value]

    @field_validator("processes")
    @classmethod
    def _processes(cls, value: list[str]) -> list[str]:
        for p in value:
            if not p or len(p) > 4096 or any(ord(c) < 32 for c in p):
                raise ValueError(f"invalid process entry {p!r}")
        return value


# The agent's cap on each ``allowlists`` list (the compiler also appends the "Restaurar e permitir" hashes up to it).
ALLOWLIST_MAX = 4096


class Allowlists(_Strict):
    v: Literal[1] = 1
    onaccess_path_exclusions: list[str] = Field(default_factory=list, max_length=4096)
    sha256_allow: list[str] = Field(default_factory=list, max_length=ALLOWLIST_MAX)
    path_allow: list[str] = Field(default_factory=list, max_length=4096)
    collection_exclusions: CollectionExclusions = Field(default_factory=CollectionExclusions)

    @field_validator("onaccess_path_exclusions", "path_allow")
    @classmethod
    def _paths(cls, value: list[str]) -> list[str]:
        return [_not_blinding(_abs_path(p, 4096)) for p in value]

    @field_validator("sha256_allow")
    @classmethod
    def _hashes(cls, value: list[str]) -> list[str]:
        out = []
        for h in value:
            if not SHA256_RE.match(h):
                raise ValueError(f"{h!r} is not a lowercase SHA-256")
            out.append(h)
        if len(set(out)) != len(out):
            raise ValueError("sha256_allow has duplicates")
        return out


# ------------------------------------------------------------------------------ isolation_exceptions

_RESERVED = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/96",
        "::1/128",
        "::ffff:0:0/96",
        "ff00::/8",
    )
]


class IsolationException(_Strict):
    cidr: str
    direction: Literal["inbound", "outbound", "both"] = "both"
    tcp_ports: list[int] = Field(default_factory=list, max_length=64)
    udp_ports: list[int] = Field(default_factory=list, max_length=64)

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, value: str) -> str:
        if "/" not in value:
            raise ValueError("cidr must be address/prefix")
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ValueError(f"{value!r}: invalid network or host bits set") from exc
        minimum = 16 if net.version == 4 else 48
        if net.prefixlen < minimum:
            raise ValueError(f"{value!r}: prefix too broad for isolation (minimum /{minimum})")
        for reserved in _RESERVED:
            if reserved.version == net.version and net.overlaps(reserved):
                raise ValueError(f"{value!r}: reserved range not allowed in isolation")
        return value

    @field_validator("tcp_ports", "udp_ports")
    @classmethod
    def _ports(cls, value: list[int]) -> list[int]:
        if any(not 1 <= p <= 65535 for p in value):
            raise ValueError("ports must be 1..65535")
        return value


class IsolationExceptions(_Strict):
    v: Literal[1] = 1
    exclusions: list[IsolationException] = Field(default_factory=list, max_length=512)


# ------------------------------------------------------------------------------ av_reputation / av_blocklist (W3.7)

# agentd and on-access refuse an av_reputation or av_blocklist chunk above 1 MiB (17_sensor_wire
# MAX_EXCEPTIONS_BYTES); the blocklist also holds at most 10 000 entries (contract §7.4).
AV_CHUNK_MAX_BYTES = 1024 * 1024
MAX_BLOCKLIST_ENTRIES = 10_000
BLOCKED_BY_ADMINISTRATOR = "Blocked by Administrator"


def no_control(value: str) -> bool:
    """No C0/C1 control character (the agent refuses them in names and comments)."""
    return not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value)


class ReputationLookup(_Strict):
    enabled: bool
    timeout_ms: int | None = Field(default=None, ge=1000, le=10_000)
    max_lookups_per_sec: int | None = Field(default=None, ge=1, le=1000)
    cache_entries: int | None = Field(default=None, ge=0, le=100_000)


class AvReputation(_Strict):
    """Contract §7.5: ``{"v":1,"lookup":{"enabled",...}}``; absent fields take the agent's defaults."""

    v: Literal[1]
    lookup: ReputationLookup


class BlockedHash(_Strict):
    sha256: str
    name: str | None = Field(default=None, min_length=1, max_length=128)
    comment: str | None = Field(default=None, max_length=256)

    @field_validator("sha256")
    @classmethod
    def _sha(cls, value: str) -> str:
        if not SHA256_RE.match(value):
            raise ValueError(f"{value!r} is not a lowercase SHA-256")
        return value

    @field_validator("name", "comment")
    @classmethod
    def _text(cls, value: str | None) -> str | None:
        if value is not None and not no_control(value):
            raise ValueError("name and comment must not contain control characters")
        return value


class AvBlocklist(_Strict):
    """Contract §7.4: hashes the agent treats as malware (``threat_source=blocklist``)."""

    v: Literal[1]
    sha256_block: list[BlockedHash] = Field(default_factory=list, max_length=MAX_BLOCKLIST_ENTRIES)

    @field_validator("sha256_block")
    @classmethod
    def _unique(cls, value: list[BlockedHash]) -> list[BlockedHash]:
        if len({e.sha256 for e in value}) != len(value):
            raise ValueError("sha256_block has duplicates")
        return value


# ------------------------------------------------------------------------------ av_suppress (K3 §7)

# The agent's ``av_suppress`` chunk (sensor_wire): rule ids with an optional ``namespace:``, lowercase SHA-256.
MAX_SUPPRESS_RULES = 4096
MAX_SUPPRESS_HASHES = 10_000
SUPPRESS_RULE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")


def valid_suppress_rule(value: Any) -> bool:
    return isinstance(value, str) and SUPPRESS_RULE_RE.fullmatch(value) is not None


class AvSuppress(_Strict):
    """K3 §7: ``{"v":1,"suppress_rules":[...],"suppress_hashes":[...]}``: detections the engine drops. A rule with
    ``:`` matches the detection's whole ``namespace:identifier``; without it, the identifier in any namespace."""

    v: Literal[1]
    suppress_rules: list[str] = Field(default_factory=list, max_length=MAX_SUPPRESS_RULES)
    suppress_hashes: list[str] = Field(default_factory=list, max_length=MAX_SUPPRESS_HASHES)

    @field_validator("v", mode="before")
    @classmethod
    def _integer(cls, value: Any) -> Any:
        if type(value) is not int:
            raise ValueError("v must be the integer 1")
        return value

    @field_validator("suppress_rules")
    @classmethod
    def _rules(cls, value: list[str]) -> list[str]:
        if not all(valid_suppress_rule(r) for r in value):
            raise ValueError("each rule id is [A-Za-z0-9_.:-]{1,160}")
        if len(set(value)) != len(value):
            raise ValueError("suppress_rules has duplicates")
        return value

    @field_validator("suppress_hashes")
    @classmethod
    def _hashes(cls, value: list[str]) -> list[str]:
        if not all(SHA256_RE.match(h) for h in value):
            raise ValueError("each hash is a lowercase SHA-256")
        if len(set(value)) != len(value):
            raise ValueError("suppress_hashes has duplicates")
        return value


# ------------------------------------------------------------------------------ updating (contract §11)

UPDATING_DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
UPDATING_MAX_BYTES = 4096


class ProductSchedule(_Strict):
    """When the agent checks its own payload (``agent_payload``); AV content is checked on every run in
    every mode. ``scheduled``: only on ``days``, from ``time`` (the host's local time), a missed slot
    running on the next check after it; ``paused``: never; ``auto``: every run (hourly)."""

    mode: Literal["auto", "scheduled", "paused"]
    days: list[Literal["sun", "mon", "tue", "wed", "thu", "fri", "sat"]] = Field(
        default_factory=lambda: list(UPDATING_DAYS), min_length=1, max_length=7
    )
    time: str = Field(default="03:00", pattern=r"^([01][0-9]|2[0-3]):[0-5][0-9]$")

    @field_validator("days")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("days must not repeat")
        return value


class Updating(_Strict):
    """Contract §11: ``{"schema":1,"product":{"mode":...,"days":[...],"time":"HH:MM"}}``.

    Schema 2 (contract §16, §8.8, Onda 4 round 2) adds ``ring`` and the downgrade authorisation
    (``allow_downgrade_to`` + ``allow_downgrade_until``, together). The compiler writes them per device, only
    for agents that announce schema 2; a policy's own content stays schema 1 (``types.normalise_content``)."""

    schema_: Literal[1, 2] = Field(alias="schema")
    product: ProductSchedule
    ring: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    allow_downgrade_to: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._+-]{1,64}$")
    allow_downgrade_until: int | None = Field(default=None, gt=0, le=2**63 - 1)

    @field_validator("schema_", mode="before")
    @classmethod
    def _integer(cls, value: Any) -> Any:
        if type(value) is not int:  # the agent's u32: no true, 1.0 or "1"
            raise ValueError("schema must be the integer 1 or 2")
        return value

    @field_validator("allow_downgrade_until", mode="before")
    @classmethod
    def _until_integer(cls, value: Any) -> Any:
        if value is not None and type(value) is not int:
            raise ValueError("allow_downgrade_until must be an integer (Unix seconds)")
        return value

    @model_validator(mode="after")
    def _schema2(self) -> "Updating":
        v2 = self.ring is not None or self.allow_downgrade_to is not None or self.allow_downgrade_until is not None
        if v2 and self.schema_ != 2:
            raise ValueError("ring and allow_downgrade_* need schema 2")
        if (self.allow_downgrade_to is None) != (self.allow_downgrade_until is None):
            raise ValueError("allow_downgrade_to and allow_downgrade_until go together")
        return self


# ------------------------------------------------------------- tls_pins and self_protection (contract §17, §15)

TLS_PINS_MAX = 8
SMALL_CHUNK_MAX_BYTES = 4096
SPKI_PIN_RE = r"^[0-9a-f]{64}$"


def valid_spki_pin(pin: Any) -> bool:
    """The agent's rule (``sensor_wire::tls_pins::valid_pin``): 64 lowercase hex, not all zeros."""
    return isinstance(pin, str) and re.fullmatch(SPKI_PIN_RE, pin) is not None and pin != "0" * 64


class TlsPins(_Strict):
    """Contract §17.1: ``{"v":1,"pins":[...],"not_before":<unix>}`` (``sensor_wire::tls_pins``)."""

    v: Literal[1]
    pins: list[str] = Field(min_length=1, max_length=TLS_PINS_MAX)
    not_before: int = Field(default=0, ge=0)

    @field_validator("v", "not_before", mode="before")
    @classmethod
    def _integer(cls, value: Any) -> Any:
        if type(value) is not int:  # the agent's u16/u64: no true, 1.0 or "1"
            raise ValueError("must be an integer")
        return value

    @field_validator("pins")
    @classmethod
    def _pins(cls, value: list[str]) -> list[str]:
        if not all(valid_spki_pin(p) for p in value):
            raise ValueError("each pin is a SHA-256 of the SPKI in lowercase hex (64 digits), not all zeros")
        if len(set(value)) != len(value):
            raise ValueError("pins must not repeat")
        return value


SELF_HEAL_MAX_PER_24H = 4  # sensor_wire::maintenance::MAX_SELF_HEAL_PER_24H


class SelfProtection(_Strict):
    """Contract §15.1: ``{"v":1,"uninstall_requires_token":false}`` (``sensor_wire::maintenance``), plus the
    optional K5 keys (agent docs/contratos/autorreparo-autoprotecao.md §3): ``integrity_self_heal`` (bool),
    ``integrity_self_heal_max_per_24h`` (0..4) and ``mode`` (``off``/``audit``/``enforce``). Absent = the agent's
    default (true, 1, audit); ``exclude_none`` keeps a §15.1-only section as it was. Agent contract §25.5 (schema
    3): ``preload_guard`` (``off``/``audit``/``enforce``, absent = enforce), the kernel guard of /etc/ld.so.preload,
    which denies only when it and ``mode`` are both ``enforce``."""

    v: Literal[1]
    uninstall_requires_token: bool = False
    integrity_self_heal: bool | None = None
    integrity_self_heal_max_per_24h: int | None = Field(default=None, ge=0, le=SELF_HEAL_MAX_PER_24H)
    mode: Literal["off", "audit", "enforce"] | None = None
    preload_guard: Literal["off", "audit", "enforce"] | None = None

    @field_validator("v", mode="before")
    @classmethod
    def _integer(cls, value: Any) -> Any:
        if type(value) is not int:
            raise ValueError("v must be the integer 1")
        return value

    @field_validator("uninstall_requires_token", "integrity_self_heal", mode="before")
    @classmethod
    def _boolean(cls, value: Any) -> Any:
        if type(value) is not bool:  # the agent refuses "true" and 1
            raise ValueError("must be true or false")
        return value

    @field_validator("integrity_self_heal_max_per_24h", mode="before")
    @classmethod
    def _count(cls, value: Any) -> Any:
        if type(value) is not int:  # the agent's u8: no true, 1.0 or "1"
            raise ValueError("must be an integer")
        return value


VALIDATORS: dict[str, type[BaseModel]] = {
    "data_collection": DataCollection,
    "antimalware": Antimalware,
    "allowlists": Allowlists,
    "isolation_exceptions": IsolationExceptions,
    "av_reputation": AvReputation,
    "av_blocklist": AvBlocklist,
    "av_suppress": AvSuppress,
    "updating": Updating,
    "tls_pins": TlsPins,
    "self_protection": SelfProtection,
    "windows_scan_exclusions": WindowsScanExclusions,
    # agent contract docs/contratos/ransomguard.md §1 (16th kind, last in the signing order)
    "ransomguard": ransomguard.RansomGuard,
    # agent contract docs/contratos/comportamental.md §1 (17th kind, last in the signing order, after ransomguard)
    "behavior": behavior.Behavior,
    # Políticas de controle (docs/features/politicas-de-controle.md): os três últimos tipos da ordem de assinatura do
    # agente, depois de behavior (contratos do agente controle-dispositivos.md, firewall-politica.md e
    # criptografia-disco.md §1).
    "device_control": device_control.DeviceControl,
    "firewall_rules": firewall.FirewallRules,
    "disk_encryption": disk_encryption.DiskEncryption,
    # Bloqueio de rede por IOC (contrato do agente bloqueio-rede.md §1): o penúltimo tipo da ordem de assinatura
    # (depois dele, só app_control).
    "network_block": network_block.NetworkBlock,
}
# Per-kind caps tighter than agentd's general chunk limit.
KIND_MAX_BYTES = {
    "av_reputation": AV_CHUNK_MAX_BYTES,
    "av_blocklist": AV_CHUNK_MAX_BYTES,
    "av_suppress": AV_CHUNK_MAX_BYTES,
    "updating": UPDATING_MAX_BYTES,
    "tls_pins": SMALL_CHUNK_MAX_BYTES,
    "self_protection": SMALL_CHUNK_MAX_BYTES,
    "windows_scan_exclusions": windows_scan_exclusions.MAX_BYTES,
    "fim": fim.MAX_BYTES,
    "ransomguard": ransomguard.MAX_BYTES,
    "behavior": behavior.MAX_BYTES,
    "device_control": device_control.MAX_BYTES,
    "firewall_rules": firewall.MAX_BYTES,
    "disk_encryption": disk_encryption.MAX_BYTES,
    "network_block": network_block.MAX_BYTES,
}


class PolicyContentError(ValueError):
    pass


# agentd's default ``policy.max_chunk_bytes``: a bigger chunk would be signed and then refused.
MAX_CHUNK_BYTES = 8 * 1024 * 1024


def normalise(kind: str, content: Any) -> dict[str, Any]:
    """Validate and return the exact JSON object that becomes the chunk."""
    try:
        if kind == "feature_flags":
            result = dict(validate_feature_flags(content))
        elif kind == "telemetry_pack":
            result = pack.validate_pack_file(content)
        elif kind == "fim":
            # Windows Server FIM: the Python mirror of sensor_wire::fim, every field explicit (rule `value` null).
            result = fim.normalise(content)
        else:
            result = VALIDATORS[kind].model_validate(content).model_dump(mode="json", exclude_none=True, by_alias=True)
        size = len(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
        limit = KIND_MAX_BYTES.get(kind, MAX_CHUNK_BYTES)
        if size > limit:
            raise PolicyContentError(f"chunk is {size} bytes; the agent accepts at most {limit}")
        return result
    except KeyError as exc:
        raise PolicyContentError(f"unsupported policy kind {kind!r}") from exc
    except ValidationError as exc:
        reasons = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:5])
        raise PolicyContentError(reasons) from exc
    except ValueError as exc:
        raise PolicyContentError(str(exc)) from exc
