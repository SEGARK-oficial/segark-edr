"""Response actions: catalog, state machine and the device isolation state they drive.

The previous platform marked a host as isolated the moment an operator clicked the button and
reported "sent" when a Redis PUBLISH had zero subscribers. Here the console only ever shows what
the agent confirmed:

* an action moves ``queued → delivered → accepted → succeeded|failed|rejected`` only on
  evidence from the agent (poll, first ack, result ack / ``action_result`` row);
* the host's isolation state becomes ``isolated``/``not_isolated`` only when an ``Isolation``
  action *succeeds*; while one is in flight it is ``isolation_pending``/``release_pending``, and
  it returns to the last confirmed state when the action fails, is rejected, expires or is
  cancelled.

Payload models mirror the agent's ``deny_unknown_fields`` structs
(``10_remote_actions_and_telemetry_pipeline/action_runtime.rs``) so the platform cannot queue
an action the agent would reject as malformed.
"""

import ipaddress
import json
import re
import unicodedata
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from pydantic.alias_generators import to_camel
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from openedr import container_isolation
from openedr.gateway.status_xml import parse_isolation
from openedr.http import ApiError
from openedr.metrics import ACTION_TRANSITIONS
from openedr.models import (
    TERMINAL_ACTION_STATES,
    Action,
    ActionEvent,
    ActionState,
    Device,
    IsolationState,
)
from openedr.policy.network_block import never_blockable, parse_net
from openedr.policy.schemas import valid_spki_pin
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", alias_generator=to_camel, populate_by_name=False)


# Ranges an isolation exclusion may never open (04_device_isolation_netfilter `reserved_overlap`).
_RESERVED_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "::/96",
        "ff00::/8",
    )
)


def exclusion_cidr_error(value: str) -> str | None:
    """The agent's own rule for an isolation exclusion (``validate_policy_cidr``, crate 04): an IP or
    CIDR with prefix >= /16 (IPv4) or >= /48 (IPv6), host bits zero, outside wildcard, loopback,
    multicast, broadcast and IPv4-mapped/compatible ranges. ``None`` when acceptable."""
    if not value or len(value) > 64 or not re.fullmatch(r"[0-9A-Fa-f:./]+", value):
        return "not an IP address or CIDR"
    _, slash, prefix = value.partition("/")
    if slash and not prefix.isdigit():
        return "invalid prefix"
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return "not a CIDR with host bits zero"
    if net.prefixlen < (16 if net.version == 4 else 48):
        return "prefix too wide for isolation (minimum /16 IPv4, /48 IPv6)"
    if any(net.version == r.version and net.overlaps(r) for r in _RESERVED_NETS):
        return "reserved range (wildcard, loopback, multicast, broadcast or IPv4-mapped)"
    return None


# Signed end of an isolation (``expiresAt``, Unix seconds): at least 5 minutes ahead and at most 30 days (the
# Windows agent's ``isolation::MAX_EXPIRY_SECS``). The agent rejoins by itself when it passes and reports it.
ISOLATION_EXPIRY_MIN = timedelta(minutes=5)
ISOLATION_EXPIRY_MAX = timedelta(days=30)
# Longest life of a signed action envelope (the signer's MAX_ENVELOPE_TTL_S, ActionCreate.ttl_seconds at most).
ACTION_ENVELOPE_TTL = timedelta(seconds=900)
# A container isolation's ``expiresAt``: the agent checks the 5 minutes against the envelope's ``issuedAt``, which
# can be as late as the action's TTL after it was queued, so the platform asks for 5 min + that TTL + clock slack.
CONTAINER_EXPIRY_MIN = ISOLATION_EXPIRY_MIN + ACTION_ENVELOPE_TTL + timedelta(seconds=120)


class IsolationPayload(_Strict):
    enabled: bool
    exclusions: list[str] = Field(default_factory=list, max_length=64)
    # Optional: absent (the default) keeps the payload byte-for-byte what older agents accept
    # (``deny_unknown_fields``); only agents announcing ``isolationExpiry`` receive it (platform_payload_error).
    expires_at: int | None = Field(default=None, strict=True)

    @field_validator("exclusions")
    @classmethod
    def _cidrs(cls, value: list[str]) -> list[str]:
        for cidr in value:
            if (why := exclusion_cidr_error(cidr)) is not None:
                raise ValueError(f"exclusion {cidr[:64]!r}: {why}")
        return value

    @model_validator(mode="after")
    def _expiry(self) -> "IsolationPayload":
        if self.expires_at is None:
            return self
        if not self.enabled:
            raise ValueError("expiresAt only applies to enabling isolation")
        now = int(utc_now().timestamp())
        if self.expires_at < now + int(ISOLATION_EXPIRY_MIN.total_seconds()):
            raise ValueError("expiresAt must be at least 5 minutes ahead")
        if self.expires_at > now + int(ISOLATION_EXPIRY_MAX.total_seconds()):
            raise ValueError("expiresAt must be at most 30 days ahead")
        return self


class ContainerIsolationPayload(_Strict):
    """``sensor_wire::container_isolation::ContainerIsolationPayload`` (camelCase, ``deny_unknown_fields``) and its
    ``validate(now)``: network isolation of ONE container. A release (``enabled=false``) takes only the id."""

    container_id: str = Field(min_length=1, max_length=128)
    enabled: bool = Field(strict=True)
    exclusions: list[str] | None = Field(default=None, max_length=64)
    expires_at: int | None = Field(default=None, strict=True)

    @field_validator("container_id")
    @classmethod
    def _selector(cls, value: str) -> str:
        from openedr.container_isolation import selector_error

        if (why := selector_error(value)) is not None:
            raise ValueError(why)
        return value

    @field_validator("exclusions")
    @classmethod
    def _cidrs(cls, value: list[str] | None) -> list[str] | None:
        for cidr in value or []:
            if (why := exclusion_cidr_error(cidr)) is not None:
                raise ValueError(f"exclusion {cidr[:64]!r}: {why}")
        # The agent drops repeats and sorts; an empty list is the same as none (left out of the signed payload).
        return list(dict.fromkeys(value)) if value else None

    @model_validator(mode="after")
    def _release_and_expiry(self) -> "ContainerIsolationPayload":
        if not self.enabled:
            if self.exclusions or self.expires_at is not None:
                raise ValueError("a release takes no exclusions nor expiresAt")
            return self
        if self.expires_at is None:
            return self
        now = int(utc_now().timestamp())
        lo = int(CONTAINER_EXPIRY_MIN.total_seconds())
        if self.expires_at < now + lo:
            raise ValueError(f"expiresAt must be at least {lo} s ahead (5 minutes after the envelope can be issued)")
        if self.expires_at > now + int(ISOLATION_EXPIRY_MAX.total_seconds()):
            raise ValueError("expiresAt must be at most 30 days ahead")
        return self


# Bloqueio de IP pela console (contrato do agente ``docs/contratos/bloqueio-rede.md`` §2.2; assinador
# signer/src/actions.rs ``validate_network_block``): ``{op, ips, ttlSecs?, reason?}``, estrito. Vai só a um agente que
# anuncia a operação em ``<networkBlock consoleActions>`` com a política ligada (:func:`network_block_ready`).
NETWORK_BLOCK_MAX_IPS = 32
NETWORK_BLOCK_TTL_SECS = (60, 2_592_000)
NETWORK_BLOCK_DEFAULT_TTL_SECS = 86_400  # o agente sem ``ttlSecs``
NETWORK_BLOCK_MAX_REASON = 128


def _host_ip_error(value: Any, block: bool) -> str | None:
    """Um endereço de host IPv4/IPv6 (sem CIDR, sem zona). Para bloquear, nunca um que o agente recusaria sempre
    (0.0.0.0/8, 240.0.0.0/4, loopback, multicast, link-local: ``never_blockable``)."""
    if not isinstance(value, str) or not value or len(value) > 45 or "%" in value or "/" in value:
        return "not a host IP address"
    net = parse_net(value)
    if net is None:
        return "not a host IP address"
    if block and never_blockable(net):
        return "never blockable (0.0.0.0/8, 240.0.0.0/4, loopback, multicast or link-local)"
    return None


class NetworkBlockPayload(_Strict):
    """O payload da ação ``NetworkBlock``: ``op`` ``block``|``unblock``, 1 a 32 IPs de host sem repetição, ``ttlSecs``
    só no ``block`` (60 s a 30 dias; ausente = 24 h no agente) e ``reason`` (até 128 caracteres sem controle, a
    plataforma o preenche com o motivo da ação)."""

    op: Literal["block", "unblock"]
    ips: list[str] = Field(min_length=1, max_length=NETWORK_BLOCK_MAX_IPS)
    ttl_secs: int | None = Field(default=None, strict=True, ge=NETWORK_BLOCK_TTL_SECS[0], le=NETWORK_BLOCK_TTL_SECS[1])
    reason: str | None = Field(default=None, min_length=1, max_length=NETWORK_BLOCK_MAX_REASON)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str | None) -> str | None:
        if value is not None and any(unicodedata.category(c) == "Cc" for c in value):
            raise ValueError("reason must not contain control characters")
        return value

    @model_validator(mode="after")
    def _ips(self) -> "NetworkBlockPayload":
        for ip in self.ips:
            if (why := _host_ip_error(ip, self.op == "block")) is not None:
                raise ValueError(f"ips {str(ip)[:64]!r}: {why}")
        if len({parse_net(ip) for ip in self.ips}) != len(self.ips):  # IPv4 mapeado = o mesmo host
            raise ValueError("ips: repeated address")
        if self.op == "unblock" and self.ttl_secs is not None:
            raise ValueError("ttlSecs only applies to op=block")
        return self


def network_block_reason(text: str) -> str | None:
    """O motivo da ação como ``reason`` do payload: controles viram espaço, espaços colapsados, até 128 caracteres."""
    cleaned = " ".join("".join(" " if unicodedata.category(c) == "Cc" else c for c in text).split())
    return cleaned[:NETWORK_BLOCK_MAX_REASON] or None


def network_block_ready(snapshot: dict[str, Any] | None, op: str) -> str | None:
    """Por que o host não executa ``op`` agora (None quando executa): o agente precisa anunciar a operação em
    ``<networkBlock consoleActions>`` e a política ``network_block`` precisa estar ligada (``audit`` ou ``enforce``)
    e aplicada (estado diferente de ``off``/``unavailable``). Não depende do modo dinâmico (contrato §2.2)."""
    raw = (snapshot or {}).get("networkBlock")
    if not isinstance(raw, dict):
        return "the agent does not report network blocking"
    ops = raw.get("consoleActions")
    if not isinstance(ops, list) or op not in ops:
        return f"the agent does not run {op} from the console"
    if raw.get("mode") not in ("audit", "enforce") or raw.get("state") in ("off", "unavailable"):
        return "the network_block policy is off on this device"
    return None


class LiveQueryPayload(_Strict):
    query_id: str | None = Field(default=None, max_length=128)
    sql: str = Field(min_length=1, max_length=16384)


def _ascii_token(value: str, limit: int = 128) -> bool:
    """``token`` of 17_sensor_wire/av_actions.rs: 1..limit printable ASCII characters, no space."""
    return 0 < len(value) <= limit and all(0x21 <= ord(c) <= 0x7E for c in value)


SCAN_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def scan_path_error(path: str) -> str | None:
    """``AvAction::parse`` (17_sensor_wire/av_actions.rs) for one ScanNow path."""
    if not path.startswith("/"):
        return "must be absolute"
    if len(path.encode()) > 1024:
        return "longer than 1024 bytes"
    if ".." in path.split("/"):
        return "must not contain '..'"
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in path):
        return "must not contain control characters"
    return None


class ScanNowPayload(_Strict):
    name: str | None = None
    paths: list[str] | None = Field(default=None, min_length=1, max_length=64)
    # Windows (agent PR #137, crate 13 ``ScanPayload``): também a memória dos processos e os setores de boot dos
    # discos físicos. Opcionais; ``false`` vira ausente (a forma canônica omite falso): um agente anterior recusa
    # qualquer campo desconhecido, e só quem anuncia ``scanMemory``/``scanBoot`` os recebe (``scan_option_error``).
    memory: bool | None = Field(default=None, strict=True)
    boot: bool | None = Field(default=None, strict=True)

    @model_validator(mode="after")
    def _omit_false(self) -> "ScanNowPayload":
        if self.memory is False:
            self.memory = None
        if self.boot is False:
            self.boot = None
        return self

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        if value is not None and not SCAN_NAME_RE.match(value):
            raise ValueError("name: 1 to 64 of A-Z a-z 0-9 _ . -")
        return value

    @field_validator("paths")
    @classmethod
    def _absolute(cls, value: list[str] | None) -> list[str] | None:
        for p in value or []:
            if (why := scan_path_error(p)) is not None:
                raise ValueError(f"path {why}")
        return value


class ThreatClearPayload(_Strict):
    correlation_id: str | None = None
    all: bool | None = None

    @model_validator(mode="after")
    def _one_target(self) -> "ThreatClearPayload":
        if (self.correlation_id is None) == (self.all is not True):
            raise ValueError("give exactly one of correlationId or all=true")
        if self.correlation_id is not None and not _ascii_token(self.correlation_id):
            raise ValueError("correlationId: 1 to 128 printable ASCII characters")
        return self


class QuarantinePayload(_Strict):
    quarantine_id: str

    @field_validator("quarantine_id")
    @classmethod
    def _token(cls, value: str) -> str:
        if not _ascii_token(value):
            raise ValueError("quarantineId: 1 to 128 printable ASCII characters")
        return value


class RansomwareDetectionPayload(_Strict):
    """``RansomwareRollback``/``RansomwareRelease`` (agent contract ransomguard.md §3, ``DetectionPayload`` of
    17_sensor_wire/av_actions.rs): exactly ``{"detectionId": <u64 > 0>}``, the ``rg_detection_id`` of the alert. A
    JSON integer only (``"7"``, ``7.0`` and ``true`` are refused, like the agent)."""

    detection_id: int = Field(ge=1, le=2**64 - 1, strict=True)


RANSOMWARE_KINDS = ("RansomwareRollback", "RansomwareRelease")


class RunCommandsPayload(_Strict):
    # The agent runs at most 4 names per action (run_commands.rs), each from the administrator's local
    # allowlist (``run_commands`` in agentd.json, off by default); the console does not offer it, see UNAVAILABLE.
    commands: list[str] = Field(min_length=1, max_length=4)

    @field_validator("commands")
    @classmethod
    def _names_only(cls, value: list[str]) -> list[str]:
        for name in value:
            if not name or len(name) > 64 or not all(c.isalnum() or c in "_.-" for c in name):
                raise ValueError("commands are names from the agent's local allowlist, not command lines")
        return value


class CancelPayload(_Strict):
    action_id: str = Field(min_length=1, max_length=64)


class UpdateNowPayload(_Strict):
    """Agent contract §11 (Onda 4): ``{}`` exactly. agentd writes the updater's trigger (at most one every
    5 min) and reports success when it is written; the check itself shows in ``<update lastCheck>``.
    In ``scheduled`` mode it also checks the agent's own version; ``paused`` and a host-local window still
    hold the version back (content is checked anyway)."""


# Ações do BitLocker (contrato do agente §26.3 item 7; assinador signer/src/actions.rs ``validate_disk_encryption``):
# ``{volumeId?, reason?}``, cada um um token de letras, dígitos e ``{}-:_`` (``volumeId`` 1 a 64 bytes, ``reason`` 1 a
# 32). ``ResetStartupPin`` exige o volume. Só Windows (WINDOWS_ONLY_KINDS).
DISK_ACTION_CHARS = r"^[A-Za-z0-9{}:_-]+$"


class DiskEncryptionActionPayload(_Strict):
    volume_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=DISK_ACTION_CHARS)
    reason: str | None = Field(default=None, min_length=1, max_length=32, pattern=DISK_ACTION_CHARS)


class ResetStartupPinPayload(DiskEncryptionActionPayload):
    volume_id: str = Field(min_length=1, max_length=64, pattern=DISK_ACTION_CHARS)


class LiveTerminalPayload(_Strict):
    """``TerminalPayload`` of action_runtime.rs. Built only by the terminal-sessions API (a relay URL
    and a session JWT the platform minted), never typed by an operator: see INTERNAL_ONLY."""

    relay_url: str = Field(pattern=r"^wss://[^\s@/]+/\S{1,2000}$", max_length=2048)
    token: str = Field(pattern=r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$", max_length=16384)
    operator: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._@-]{1,64}$")
    max_session_secs: int | None = Field(default=None, ge=30, le=86400)
    # Agent contract §17.3: the site's SPKI pins (current and reserve) for the relay, only for agents that
    # announce ``tls_pins`` (an older agent refuses the unknown field: ``invalid_payload``).
    relay_spki_pins: list[str] | None = Field(default=None, min_length=1, max_length=8)

    @field_validator("relay_spki_pins")
    @classmethod
    def _pins(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and (not all(valid_spki_pin(p) for p in value) or len(set(value)) != len(value)):
            raise ValueError("relaySpkiPins: 64 lowercase hex SPKI pins, not all zeros, no repeats")
        return value


# --------------------------------------------------------------------------- remote response (agent pacote C)
# Agent contract ``docs/contratos/resposta-remota.md`` (§1.3, §1.3.1, §2): the payloads below mirror the agent's
# ``deny_unknown_fields`` structs (action_runtime.rs, host_response.rs) and its path rules (file_ops.rs
# ``canonical_remote_path``/``forbidden``, host_response.rs ``check_delete_path``), so the console refuses
# what the agent would refuse and the signer (signer/src/actions.rs) checks the same again.

MAX_REMOTE_PATH_BYTES = 4096
MAX_REMOTE_TEXT_CHARS = 256  # justification, reason, guid (MAX_JUSTIFICATION_CHARS / MAX_GUID_CHARS)
_OPERATOR_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_BOOT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# ``instance`` of KillProcess: ``<kboot8>:<pid>:<start_ticks>`` on Linux (host_response.rs ``parse_instance``),
# ``win:<pid>:<FILETIME>`` on Windows (the anchor its behavioural engine writes in ``behavior_ai_instance``).
AI_INSTANCE_PAYLOAD_RE = re.compile(r"^[0-9a-f]{8}:[0-9]{1,10}:[1-9][0-9]{0,19}$")
WINDOWS_AI_INSTANCE_RE = re.compile(r"^win:[0-9]{1,10}:[1-9][0-9]{0,18}$")
_ANY_AI_INSTANCE = r"^(?:[0-9a-f]{8}:[0-9]{1,10}:[1-9][0-9]{0,19}|win:[0-9]{1,10}:[1-9][0-9]{0,18})$"
# The image of a Windows process, only compared by the agent (never opened): drive, absolute, no stream.
_WINDOWS_IMAGE_RE = re.compile(r"^[A-Za-z]:\\[^:/\x00-\x1f\x7f-\x9f]{1,4000}$")
# ``orderId`` (host_response.rs ``valid_order_id``).
ORDER_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
AI_SCOPE_VIA_ORDER = "use_ai_containment"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_ANY_CASE_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
# Agent state, configuration and credentials (file_ops.rs AGENT_STATE_DIRS) plus /run/sensor-spl*.
AGENT_STATE_DIRS = (
    "/etc/sensor-spl",
    "/etc/sensor-spl-av",
    "/var/lib/sensor-spl",
    "/var/lib/sensor-spl-root",
    "/var/lib/sensor-spl-av",
    "/var/lib/sensor-spl-downloads",
)
AGENT_WRITE_DIRS = ("/opt/sensor-spl", "/var/log/sensor-spl")
_PSEUDO_FS = ("/proc", "/sys", "/dev")
_NO_DELETE = ("/proc", "/sys", "/dev", "/boot", "/run")
_SYSTEM_ROOTS = frozenset(
    {
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib32",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/usr",
        "/var",
    }
)
# Host paths compared with the agent's rule, never opened here.
SHA256_OPTIONAL_DIRS = ("/tmp", "/var/tmp", "/home")  # noqa: S108


def _is_control(c: str) -> bool:
    """Rust ``char::is_control`` (Unicode Cc)."""
    return ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F


def canonical_remote_path(path: str) -> str | None:
    """file_ops.rs ``canonical_remote_path``: absolute, no control characters, no ``..``, with ``//`` and
    ``/./`` collapsed. ``None`` when the agent refuses it."""
    if not path or len(path.encode()) > MAX_REMOTE_PATH_BYTES or any(_is_control(c) for c in path):
        return None
    if not path.startswith("/"):
        return None
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    return "/" + "/".join(parts)


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def forbidden_reason(path: str, write: bool) -> str | None:
    """file_ops.rs ``forbidden`` on a canonical path (the configuration's extra paths are the agent's own)."""
    first = path.split("/")[1:3]
    if path.startswith("/run/") and len(first) > 1 and first[1].startswith("sensor-spl"):
        return "/run/sensor-spl*"
    for d in AGENT_STATE_DIRS + (AGENT_WRITE_DIRS if write else ()):
        if _under(path, d):
            return d
    for d in _PSEUDO_FS:
        if _under(path, d):
            return d
    rest = path.split("/")
    if len(rest) > 2 and rest[1] == "etc" and (rest[2].startswith("shadow") or rest[2].startswith("gshadow")):
        return "/etc/shadow*"
    if write and _under(path, "/boot"):
        return "/boot"
    name = rest[-1]
    if path.rsplit("/", 1)[0] == "/etc/ssh" and name.startswith("ssh_host_") and not name.endswith(".pub"):
        return "SSH host private key"
    return None


def remote_path_error(path: str, *, write: bool = False) -> str | None:
    """A file path for UploadFile/UploadFolder/DownloadFile: what the agent's ``check_path`` refuses
    before the allowlist (absolute, canonical form allowed, fixed deny-list)."""
    if len(path) >= 2 and path[1] == ":":
        from openedr.windows_response import safe_path

        return None if safe_path(path, delete=write) else "unsafe or protected Windows path"
    canon = canonical_remote_path(path)
    if canon is None:
        return "must be absolute, at most 4096 bytes, without control characters or '..'"
    if canon == "/":
        return "must name a file or folder"
    if (why := forbidden_reason(canon, write)) is not None:
        return f"forbidden for remote actions ({why})"
    return None


def delete_path_error(path: str, sha256: str | None) -> str | None:
    """host_response.rs ``check_delete_path`` (without the host's configured paths, which the agent adds)."""
    canon = canonical_remote_path(path)
    if canon is None or canon == "/":
        return "must be an absolute file path without control characters or '..'"
    if (why := forbidden_reason(canon, True)) is not None:
        return f"agent or protected path ({why})"
    if any(_under(canon, d) for d in _NO_DELETE):
        return "not deletable by a remote action (/proc, /sys, /dev, /boot, /run)"
    if canon in _SYSTEM_ROOTS:
        return "a system root directory"
    if sha256 is None and ("/.ssh/" in canon + "/" or not any(_under(canon, d) for d in SHA256_OPTIONAL_DIRS)):
        return "sha256 is required outside /tmp, /var/tmp and /home (and always inside .ssh)"
    return None


def presigned_url_error(url: str) -> str | None:
    """file_ops.rs ``check_transfer_url`` shape (the lifetime is checked again on the agent at run time)."""
    if not url.startswith("https://") or len(url) > 4096 or any(c.isspace() or _is_control(c) for c in url):
        return "must be an https:// URL"
    authority = url[len("https://") :].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority or "@" in authority:
        return "must have a host and no user info"
    query = url.split("?", 1)[1].split("#", 1)[0] if "?" in url else ""
    keys = {kv.split("=", 1)[0].lower() for kv in query.split("&") if kv}
    signed = {"x-amz-date", "x-amz-expires"} <= keys or {"x-goog-date", "x-goog-expires"} <= keys
    if not signed and "expires" not in keys:
        return "must carry its expiry (X-Amz-Expires, X-Goog-Expires or Expires)"
    return None


def _remote_text_error(value: str, name: str) -> str | None:
    if not value.strip() or len(value.strip()) > MAX_REMOTE_TEXT_CHARS or any(_is_control(c) for c in value):
        return f"{name}: 1 to {MAX_REMOTE_TEXT_CHARS} characters, no control characters"
    return None


class _UrlPayload(_Strict):
    url: str
    max_size_bytes: int | None = Field(default=None, ge=1, strict=True)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if (why := presigned_url_error(value)) is not None:
            raise ValueError(f"url {why}")
        return value


# Contract C1 of the SEGARK Labs phase 1 (segark-labs docs/contratos/fase1.md): ``purpose: "sample"`` on
# ``UploadFile``/``UploadSafestoreFile`` makes the agent apply its compiled sample limits (type by the bytes, size,
# forbidden paths, 20 per rolling hour, the SHA-256 checked before sending). ``UploadFile`` with a purpose also
# carries ``expectedSha256``. Sent only to an agent that announces ``<capabilities sample_collect="true">``: an older
# agent refuses the unknown fields (``deny_unknown_fields``).
SAMPLE_PURPOSE = "sample"
SAMPLE_CAPABILITY = "sample_collect"
SAMPLE_PURPOSE_KINDS = frozenset({"UploadFile", "UploadSafestoreFile"})


def sample_collect_announced(capabilities: dict[str, Any] | None) -> bool:
    """``<capabilities schema="1" sample_collect="true">`` (C1). The camelCase spelling the other capabilities use
    (``sampleCollect``) is read too, so an agent that follows the element's convention is not left out."""
    caps = capabilities if isinstance(capabilities, dict) else {}
    return caps.get("schema") == "1" and "true" in (caps.get(SAMPLE_CAPABILITY), caps.get("sampleCollect"))


class UploadFileRequest(_Strict):
    """What the console sends for ``UploadFile``: the platform mints the upload URL (file_transfers.py)."""

    source_path: str
    max_size_bytes: int | None = Field(default=None, ge=1, strict=True)
    purpose: Literal["sample"] | None = None
    expected_sha256: str | None = Field(default=None, pattern=_SHA256_RE.pattern)

    @field_validator("source_path")
    @classmethod
    def _path(cls, value: str) -> str:
        if (why := remote_path_error(value)) is not None:
            raise ValueError(f"sourcePath {why}")
        return value

    @model_validator(mode="after")
    def _sample(self) -> "UploadFileRequest":
        # C1: a sample upload names the hash the agent must find; the hash alone (no purpose) is not in the contract.
        if (self.purpose is None) != (self.expected_sha256 is None):
            raise ValueError("purpose and expectedSha256 go together (contract C1)")
        return self


class UploadFilePayload(UploadFileRequest, _UrlPayload):
    """``UploadPayload`` of action_runtime.rs."""


class UploadFolderRequest(_Strict):
    folder_path: str
    max_size_bytes: int | None = Field(default=None, ge=1, strict=True)

    @field_validator("folder_path")
    @classmethod
    def _path(cls, value: str) -> str:
        if (why := remote_path_error(value)) is not None:
            raise ValueError(f"folderPath {why}")
        return value


class UploadFolderPayload(UploadFolderRequest, _UrlPayload):
    """``FolderPayload`` of action_runtime.rs."""


class UploadSafestoreRequest(_Strict):
    guid: str
    authorize_export: bool = Field(strict=True)
    justification: str
    max_size_bytes: int | None = Field(default=None, ge=1, strict=True)
    purpose: Literal["sample"] | None = None  # C1: the quarantine's immutable copy, under the sample limits

    @model_validator(mode="after")
    def _rules(self) -> "UploadSafestoreRequest":
        if self.authorize_export is not True:
            raise ValueError("authorizeExport must be true: exporting a quarantined object is explicit")
        for value, name in ((self.guid, "guid"), (self.justification, "justification")):
            if (why := _remote_text_error(value, name)) is not None:
                raise ValueError(why)
        return self


class UploadSafestorePayload(UploadSafestoreRequest, _UrlPayload):
    """``SafestorePayload`` of action_runtime.rs."""


class CollectDiagnosticsRequest(_Strict):
    reason: str | None = None
    max_size_bytes: int | None = Field(default=None, ge=1, strict=True)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str | None) -> str | None:
        if value is not None and (len(value) > MAX_REMOTE_TEXT_CHARS or any(_is_control(c) for c in value)):
            raise ValueError(f"reason: at most {MAX_REMOTE_TEXT_CHARS} characters, no control characters")
        return value


class CollectDiagnosticsPayload(CollectDiagnosticsRequest, _UrlPayload):
    """``DiagnosePayload`` of action_runtime.rs."""


class DownloadFileRequest(_Strict):
    staged_file_id: uuid.UUID
    destination_path: str

    @field_validator("destination_path")
    @classmethod
    def _path(cls, value: str) -> str:
        if (why := remote_path_error(value, write=True)) is not None:
            raise ValueError(f"destinationPath {why}")
        return value


class DownloadFilePayload(_Strict):
    """Resolved wire payload, whose URL/hash/size are supplied by the staging store."""

    url: str
    destination_path: str
    sha256: str
    size_bytes: int | None = Field(default=None, ge=0, strict=True)
    executable: bool | None = Field(default=None, strict=True)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if (why := presigned_url_error(value)) is not None:
            raise ValueError(f"url {why}")
        return value

    @field_validator("destination_path")
    @classmethod
    def _path(cls, value: str) -> str:
        if (why := remote_path_error(value, write=True)) is not None:
            raise ValueError(f"destinationPath {why}")
        return value

    @field_validator("sha256")
    @classmethod
    def _sha(cls, value: str) -> str:
        if not _SHA256_ANY_CASE_RE.match(value):
            raise ValueError("sha256: 64 hex digits")
        return value


class KillProcessPayload(_Strict):
    """``KillPayload`` of host_response.rs. ``startTime`` is field 22 of /proc/<pid>/stat (``start_ticks`` of the
    Live Query ``processes`` table, ``pid_start_ticks`` of a ``process_anomaly`` row); ``operator`` is set by the
    platform (who asked), never by the console."""

    pid: int = Field(ge=2, le=4294967295, strict=True)
    start_time: (
        Annotated[int, Field(ge=1, le=2**63 - 1, strict=True)]
        | Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$", strict=True)]
    )
    boot_id: str | None = Field(default=None, pattern=_BOOT_ID_RE.pattern)
    tree: bool | None = Field(default=None, strict=True)
    dry_run: bool | None = Field(default=None, strict=True)
    operator: str | None = Field(default=None, pattern=_OPERATOR_RE.pattern)
    # Fase 2B (resposta-remota.md §2.1.1, aditivos): contenção da instância de um agente de IA. Só a plataforma os
    # escreve (openedr/ai_containment.py, quatro olhos); o endpoint genérico de ações os recusa (AI_SCOPE_VIA_ORDER).
    scope: Literal["ai_instance"] | None = None
    instance: str | None = Field(default=None, pattern=_ANY_AI_INSTANCE)
    expect_exe: str | None = Field(default=None, min_length=2, max_length=MAX_REMOTE_PATH_BYTES)
    order_id: str | None = Field(default=None, pattern=ORDER_ID_RE.pattern)

    @model_validator(mode="after")
    def _instance(self) -> "KillProcessPayload":
        """The agent's own checks (``kill_process_with``): the instance names this very pid/startTime, the scope needs
        the instance and the tree, and ``expectExe`` is an absolute path without control characters."""
        windows = (self.instance or "").startswith("win:")
        if self.expect_exe is not None and not (
            _WINDOWS_IMAGE_RE.fullmatch(self.expect_exe)
            if windows
            else self.expect_exe.startswith("/") and not any(_is_control(ch) for ch in self.expect_exe)
        ):
            raise ValueError("expectExe must be an absolute path")
        if self.instance is not None:
            _, pid, ticks = self.instance.split(":")
            if int(pid) != self.pid or int(ticks) != int(self.start_time):
                raise ValueError("instance must name the same pid and startTime")
        if self.scope is not None and (self.instance is None or self.tree is not True):
            raise ValueError("scope ai_instance needs the instance and tree")
        return self


class DeleteFilePayload(_Strict):
    """``DeletePayload`` of host_response.rs, with its path rules (``delete_path_error``)."""

    path: str
    sha256: str | None = Field(default=None, pattern=_SHA256_RE.pattern)
    dry_run: bool | None = Field(default=None, strict=True)
    operator: str | None = Field(default=None, pattern=_OPERATOR_RE.pattern)

    @model_validator(mode="after")
    def _path(self) -> "DeleteFilePayload":
        if len(self.path) >= 2 and self.path[1] == ":":
            from openedr.windows_response import safe_path

            if not safe_path(self.path, delete=True) or self.sha256 is None:
                raise ValueError("Windows deletion requires a safe local path and sha256")
            return self
        if (why := delete_path_error(self.path, self.sha256)) is not None:
            raise ValueError(f"path {why}")
        return self


_GOV_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SESSION_RE = re.compile(r"^[0-9a-f]{32}$")
AI_GOVERNANCE_VIA_PLATFORM = "use_ai_governance"
AI_GOVERNANCE_KINDS = frozenset({("CORE", "AiToolApproval"), ("CORE", "AiGatewayLock")})


class AiToolApprovalPayload(_Strict):
    """``ApprovalPayload`` do agente (governanca-ativa.md §6.2, ``governance.rs``). Só a plataforma o escreve
    (``openedr/ai_governance.py``: o vínculo vem da pendência, os aprovadores dos operadores que clicaram); o endpoint
    genérico de ações o recusa (``AI_GOVERNANCE_VIA_PLATFORM``)."""

    approval_id: str = Field(pattern=_GOV_ID_RE.pattern)
    pending_id: str = Field(pattern=_GOV_ID_RE.pattern)
    verdict: Literal["approve", "deny"]
    binding: dict[str, Any]
    binding_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    expires_at: int = Field(ge=1, le=2**53, strict=True)
    four_eyes: bool = Field(strict=True)
    approvers: list[Annotated[str, Field(pattern=_OPERATOR_RE.pattern)]] = Field(min_length=1, max_length=4)
    operator: str | None = Field(default=None, pattern=_OPERATOR_RE.pattern)

    @model_validator(mode="after")
    def _binding(self) -> "AiToolApprovalPayload":
        from openedr import ai_governance_policy as gp

        if not gp.binding_valid(self.binding) or gp.binding_hash(self.binding) != self.binding_hash:
            raise ValueError("binding must have the 14 keys of the contract and match bindingHash")
        if len(set(self.approvers)) != len(self.approvers) or (self.four_eyes and len(self.approvers) < 2):
            raise ValueError("approvers must be distinct, two or more with fourEyes")
        return self


class AiGatewayLockPayload(_Strict):
    """Trava da camada gateway (governanca-ativa.md §12). ``ai_instance`` exige ``instance``; ``ai_session``,
    ``session`` (32 hex); ``host``, nenhum dos dois."""

    lock_id: str = Field(pattern=_GOV_ID_RE.pattern)
    op: Literal["lock", "unlock"]
    scope: Literal["ai_instance", "ai_session", "host"]
    instance: str | None = Field(default=None, pattern=AI_INSTANCE_PAYLOAD_RE.pattern)
    session: str | None = Field(default=None, pattern=_SESSION_RE.pattern)
    order_id: str | None = Field(default=None, pattern=ORDER_ID_RE.pattern)
    reason: str | None = Field(default=None, max_length=MAX_REMOTE_TEXT_CHARS)
    operator: str | None = Field(default=None, pattern=_OPERATOR_RE.pattern)

    @model_validator(mode="after")
    def _target(self) -> "AiGatewayLockPayload":
        want = {"ai_instance": (True, False), "ai_session": (False, True), "host": (False, False)}[self.scope]
        if (self.instance is not None, self.session is not None) != want:
            raise ValueError("the scope names its target: ai_instance needs instance, ai_session needs session")
        if self.reason is not None and any(_is_control(ch) for ch in self.reason):
            raise ValueError("reason without control characters")
        return self


# The console asks for these without a URL; the platform mints a single-use upload URL into the agent payload
# (file_transfers.mint_upload). Request model -> agent payload model.
UPLOAD_KINDS: dict[str, type[BaseModel]] = {
    "UploadFile": UploadFilePayload,
    "UploadFolder": UploadFolderPayload,
    "UploadSafestoreFile": UploadSafestorePayload,
    "CollectDiagnostics": CollectDiagnosticsPayload,
}
# The platform writes ``operator`` (who asked) into these.
OPERATOR_KINDS = {("CORE", "KillProcess"), ("CORE", "DeleteFile")}


# (app_id, kind) -> (payload model, minimum role, needs second-operator approval)
CATALOG: dict[tuple[str, str], tuple[type[BaseModel], str, bool]] = {
    ("ISOLATION", "Isolation"): (IsolationPayload, "responder", False),
    # Network isolation of ONE container (agent contract sensor_wire::container_isolation): Linux agents that
    # announce containerIsolation only (openedr/container_isolation.py). Responder, a reason, no second operator,
    # like the host isolation; the policy flags of the automatic containment do not gate the operator's action.
    ("ISOLATION", "ContainerIsolation"): (ContainerIsolationPayload, "responder", False),
    # Bloquear/desbloquear IPs pela console (contrato do agente bloqueio-rede.md §2.2): quem isola o host decide
    # (responder), com motivo e auditoria, sem segundo operador; só a um host que anuncia a operação com a política
    # ligada (``network_block_ready``). O bloqueio expira pelo TTL e sai com ``unblock``.
    ("ISOLATION", "NetworkBlock"): (NetworkBlockPayload, "responder", False),
    ("LiveQuery", "LiveQuery"): (LiveQueryPayload, "analyst", False),
    ("AV", "ScanNow"): (ScanNowPayload, "responder", False),
    ("AV", "ThreatClear"): (ThreatClearPayload, "responder", False),
    ("AV", "QuarantineRestore"): (QuarantinePayload, "responder", True),
    ("AV", "QuarantineDelete"): (QuarantinePayload, "responder", True),
    # RansomGuard (agent contract ransomguard.md §3): redo the rollback of a detection, or release it (false
    # positive: out of containment, pinned copies freed, the client's IP unblocked). Responder, like the other AV
    # responses; the platform only accepts the id of a ransomware alert of that device (routes_devices). Releasing
    # cannot be undone (the copies that could restore the files are gone): a second operator approves it, as the
    # quarantine actions (security review A2, 05/11/2026). Redoing the rollback only restores: no second operator.
    ("AV", "RansomwareRollback"): (RansomwareDetectionPayload, "responder", False),
    ("AV", "RansomwareRelease"): (RansomwareDetectionPayload, "responder", True),
    ("CORE", "RunCommands"): (RunCommandsPayload, "responder", True),
    ("CORE", "Cancel"): (CancelPayload, "responder", False),
    # "Atualizar agora": the agent checks its updates now instead of at its next hourly run.
    ("CORE", "UpdateNow"): (UpdateNowPayload, "responder", False),
    # Live Response: responder, a stated purpose (the action reason), audited, with MFA on the account
    # (routes_terminal). No second approver: an interactive session cannot wait (JWT <= 300 s).
    ("LiveTerminal", "LiveTerminal"): (LiveTerminalPayload, "responder", False),
    # Remote response (agent contract resposta-remota.md). No second approver (owner's decision, 01/11/2026:
    # market practice): responder role, a stated reason, dryRun preview, the agent's fixed protections and the
    # audit on both sides. Collecting a file is an exfiltration-grade read: responder too.
    ("CORE", "KillProcess"): (KillProcessPayload, "responder", False),
    ("CORE", "DeleteFile"): (DeleteFilePayload, "responder", False),
    ("CORE", "UploadFile"): (UploadFileRequest, "responder", False),
    ("CORE", "UploadFolder"): (UploadFolderRequest, "responder", False),
    ("CORE", "UploadSafestoreFile"): (UploadSafestoreRequest, "responder", False),
    ("CORE", "CollectDiagnostics"): (CollectDiagnosticsRequest, "responder", False),
    ("CORE", "DownloadFile"): (DownloadFilePayload, "responder", False),
    # BitLocker (docs/features/politicas-de-controle.md §5): girar a senha de recuperação (a revelação também a
    # enfileira, routes_recovery_keys), religar a proteção suspensa, pedir ao usuário outro PIN de inicialização (o PIN
    # nunca passa pela plataforma). Nenhuma abre segredo nem tira proteção: responder, sem segundo operador.
    ("CORE", "RotateRecoveryKey"): (DiskEncryptionActionPayload, "responder", False),
    ("CORE", "ResumeProtection"): (DiskEncryptionActionPayload, "responder", False),
    ("CORE", "ResetStartupPin"): (ResetStartupPinPayload, "responder", False),
    # Governança ativa de IA, fase 3A (contrato do agente governanca-ativa.md §6.2 e §12): só pela plataforma
    # (openedr/ai_governance.py), que coleta os dois operadores quando a regra pede quatro olhos e no unlock.
    ("CORE", "AiToolApproval"): (AiToolApprovalPayload, "responder", False),
    ("CORE", "AiGatewayLock"): (AiGatewayLockPayload, "responder", False),
}
# Created only by the platform itself (POST /api/devices/{id}/terminal-sessions), never through the
# generic action endpoint: the payload carries a relay URL and a session token minted by the API.
INTERNAL_ONLY = {("LiveTerminal", "LiveTerminal")}
# Accepted by the catalog (the agent knows the kind) but not offered by the console. The agent runs
# RunCommands only by NAME, from the administrator's local allowlist (``run_commands`` in agentd.json, off by
# default; with sensor-responder, as root; agentd 6d152ee had no such setting and always refused it), and
# the platform has no catalog of the names a host allows. The API still takes it (four eyes).
RUN_COMMANDS_NOTE = (
    "Não oferecido: o agente só executa comandos pelo nome, da lista de permissão local do administrador "
    "(run_commands no agentd.json, desligada por padrão; com o sensor-responder, como root), e a plataforma "
    "ainda não tem o catálogo desses nomes."
)
UNAVAILABLE = {
    ("CORE", "RunCommands"): ("no_command_catalog", RUN_COMMANDS_NOTE),
}
# Contract C4: what the Windows agent runs in this release (Isolation through Windows Defender Firewall,
# RunCommands, Cancel, and capability-gated LiveQuery); anything else is refused before queueing, and the agent
# would ack it ``rejected`` with the same reason anyway. The Linux sensor runs the whole catalog.
WINDOWS_KINDS = frozenset(
    {
        ("ISOLATION", "Isolation"),
        # Windows e Linux: quem executa diz em <networkBlock consoleActions> (network_block_ready).
        ("ISOLATION", "NetworkBlock"),
        ("CORE", "RunCommands"),
        ("CORE", "Cancel"),
        ("CORE", "KillProcess"),
        ("CORE", "DeleteFile"),
        ("CORE", "UploadFile"),
        ("CORE", "DownloadFile"),
        ("LiveTerminal", "LiveTerminal"),
        ("LiveQuery", "LiveQuery"),
        ("AV", "QuarantineRestore"),
        ("AV", "QuarantineDelete"),
        ("AV", "ScanNow"),
        *(("CORE", k) for k in ("RotateRecoveryKey", "ResumeProtection", "ResetStartupPin")),
    }
)
# Só o agente Windows as conhece (BitLocker); o sensor Linux recusaria o kind.
WINDOWS_ONLY_KINDS = frozenset(("CORE", k) for k in ("RotateRecoveryKey", "ResumeProtection", "ResetStartupPin"))
PLATFORMS = ("linux", "windows")


def supported_on(os_name: str | None, app_id: str, kind: str, capabilities: dict[str, Any] | None = None) -> bool:
    """Whether a device of platform ``os_name`` (``Device.os``) runs ``app_id``/``kind``."""
    if (os_name or "linux") == "windows":
        if (app_id, kind) == ("LiveTerminal", "LiveTerminal"):
            return capabilities is None or (
                isinstance(capabilities, dict)
                and capabilities.get("schema") == "1"
                and capabilities.get("liveTerminal") == "true"
            )
        if app_id == "CORE" and kind in {"KillProcess", "DeleteFile", "UploadFile", "DownloadFile"}:
            return capabilities is None or (
                isinstance(capabilities, dict)
                and capabilities.get("schema") == "1"
                and capabilities.get("responseV1") == "true"
            )
        if (app_id, kind) == ("LiveQuery", "LiveQuery") and capabilities is not None:
            return (
                isinstance(capabilities, dict)
                and capabilities.get("schema") == "1"
                and capabilities.get("liveQuery") == "true"
            )
        if app_id == "AV" and kind in {"QuarantineRestore", "QuarantineDelete"} and capabilities is not None:
            return (
                isinstance(capabilities, dict)
                and capabilities.get("schema") == "1"
                and capabilities.get("quarantine") == "true"
            )
        if (app_id, kind) == ("AV", "ScanNow") and capabilities is not None:
            return (
                isinstance(capabilities, dict)
                and capabilities.get("schema") == "1"
                and capabilities.get("scan") == "true"
            )
        return (app_id, kind) in WINDOWS_KINDS
    if (app_id, kind) == ("ISOLATION", "ContainerIsolation"):
        return container_isolation.capability_in(os_name, capabilities)
    return (app_id, kind) in CATALOG and (app_id, kind) not in WINDOWS_ONLY_KINDS


def require_supported(os_name: str | None, app_id: str, kind: str, capabilities: dict[str, Any] | None = None) -> None:
    if (app_id, kind) == ("ISOLATION", "ContainerIsolation") and not supported_on(os_name, app_id, kind, capabilities):
        raise ApiError(
            400,
            "container_isolation_unsupported",
            "container isolation requires a Linux agent that announces containerIsolation",
        )
    if (app_id, kind) in WINDOWS_ONLY_KINDS and (os_name or "linux") != "windows":
        raise ApiError(400, "windows_only", f"{app_id}/{kind} is supported on Windows devices only")
    if not supported_on(os_name, app_id, kind, capabilities):
        raise ApiError(400, "unsupported_on_windows", f"{app_id}/{kind} is not supported on Windows devices")


# Membros opcionais do ScanNow do Windows e o atributo de ``<capabilities schema="1">`` que cada um exige. O
# agente da PR #137 aceita ``memory``/``boot``; os anteriores recusam o payload inteiro (``deny_unknown_fields``),
# então a plataforma só os manda a quem anuncia o atributo (ausente = não suporta, como ``isolationExpiry``).
SCAN_OPTION_CAPABILITIES = {"memory": "scanMemory", "boot": "scanBoot"}
SCAN_OPTION_UNSUPPORTED = "scan_option_unsupported"


def scan_options_supported(os_name: str | None, capabilities: dict[str, Any] | None) -> dict[str, bool]:
    """Quais membros opcionais do ScanNow (``memory``, ``boot``) o agente do dispositivo anuncia."""
    caps = capabilities if isinstance(capabilities, dict) else {}
    windows = (os_name or "linux") == "windows" and caps.get("schema") == "1"
    return {option: windows and caps.get(cap) == "true" for option, cap in SCAN_OPTION_CAPABILITIES.items()}


def scan_option_error(
    os_name: str | None,
    app_id: str,
    kind: str,
    payload: dict[str, Any],
    capabilities: dict[str, Any] | None = None,
) -> str | None:
    """Um ScanNow com ``memory``/``boot`` para um agente que não os anuncia (o Linux nunca os aceita)."""
    if (app_id, kind) != ("AV", "ScanNow"):
        return None
    asked = [o for o in SCAN_OPTION_CAPABILITIES if payload.get(o) is True]
    if not asked:
        return None
    if (os_name or "linux") != "windows":
        return f"ScanNow {'/'.join(asked)} is supported on Windows devices only"
    supported = scan_options_supported(os_name, capabilities)
    missing = [o for o in asked if not supported[o]]
    if missing:
        caps = ", ".join(SCAN_OPTION_CAPABILITIES[o] for o in missing)
        return f"ScanNow {'/'.join(missing)} requires an agent that announces {caps}"
    return None


def platform_payload_error(
    os_name: str | None,
    app_id: str,
    kind: str,
    payload: dict[str, Any],
    capabilities: dict[str, Any] | None = None,
) -> str | None:
    """A payload valid for the shared contract that the device's platform cannot run. ScanNow paths are
    POSIX paths (``scan_path_error``); the Windows agent scans the whole system or the quick set by name.
    An isolation ``expiresAt`` needs an agent that announces ``isolationExpiry`` (Windows, this release): the
    Linux agent and older Windows agents refuse unknown payload fields."""
    windows = (os_name or "linux") == "windows"
    if (scan_error := scan_option_error(os_name, app_id, kind, payload, capabilities)) is not None:
        return scan_error
    if (sample_error := sample_purpose_error(app_id, kind, payload, capabilities)) is not None:
        return sample_error
    if app_id == "CORE" and kind in {"DeleteFile", "UploadFile", "DownloadFile"}:
        key = {"DeleteFile": "path", "UploadFile": "sourcePath", "DownloadFile": "destinationPath"}[kind]
        path = payload.get(key, "")
        if windows != (isinstance(path, str) and len(path) >= 2 and path[1] == ":"):
            return "response path does not match device platform"
        if (
            windows
            and kind == "DownloadFile"
            and (payload.get("executable") or (payload.get("sizeBytes") or 0) > 64 * 1024 * 1024)
        ):
            return "Windows download requires at most 64 MiB and never executes the file"
        if windows and (payload.get("maxSizeBytes") or 1) > 64 * 1024 * 1024:
            return "Windows file transfer limit is 64 MiB"
    if not windows and app_id == "CORE" and kind == "KillProcess" and isinstance(payload.get("startTime"), str):
        return "Linux process startTime must be an integer"
    if app_id == "CORE" and kind == "KillProcess" and payload.get("instance") is not None:
        if windows != str(payload["instance"]).startswith("win:"):
            return "the AI instance does not match the device platform"
        if windows:
            # A FILETIME does not fit a JSON number (2^53): it travels as text.
            if payload.get("pid", 0) <= 4 or payload.get("bootId") is not None:
                return "Windows response requires a non-system PID and no bootId"
            return None if isinstance(payload.get("startTime"), str) else "Windows process startTime must be text"
    if (
        windows
        and app_id == "CORE"
        and kind == "KillProcess"
        and (payload.get("pid", 0) <= 4 or payload.get("tree") or payload.get("bootId") is not None)
    ):
        return "Windows response requires a non-system PID, FILETIME startTime and a single process"
    if windows and (app_id, kind) == ("AV", "ScanNow") and payload.get("paths"):
        return "ScanNow paths are not supported on Windows devices"
    if (app_id, kind) == ("ISOLATION", "Isolation") and payload.get("expiresAt") is not None:
        if not windows:
            return "Isolation expiresAt is not supported on Linux devices"
        caps = capabilities if isinstance(capabilities, dict) else {}
        if caps.get("schema") != "1" or caps.get("isolationExpiry") != "true":
            return "Isolation expiresAt requires an agent that announces isolationExpiry"
    return None


SAMPLE_COLLECT_UNSUPPORTED = "sample_collect_unsupported"


def sample_purpose_error(
    app_id: str, kind: str, payload: dict[str, Any], capabilities: dict[str, Any] | None
) -> str | None:
    """C1: ``purpose`` goes only to an agent that announces ``sample_collect`` (``None`` = the catalog's view, no
    device: not refused here; every queued action is checked against its device)."""
    if app_id != "CORE" or kind not in SAMPLE_PURPOSE_KINDS or payload.get("purpose") is None:
        return None
    if capabilities is not None and not sample_collect_announced(capabilities):
        return "purpose requires an agent that announces sample_collect"
    return None


def platform_payload_code(
    os_name: str | None,
    app_id: str | None = None,
    kind: str | None = None,
    payload: dict[str, Any] | None = None,
    capabilities: dict[str, Any] | None = None,
) -> str:
    """O código do erro de ``platform_payload_error``: ``scan_option_unsupported`` quando o motivo é um membro
    opcional do ScanNow que o agente não anuncia, senão o da plataforma."""
    if (
        app_id is not None
        and kind is not None
        and scan_option_error(os_name, app_id, kind, payload or {}, capabilities)
    ):
        return SCAN_OPTION_UNSUPPORTED
    if app_id is not None and kind is not None and sample_purpose_error(app_id, kind, payload or {}, capabilities):
        return SAMPLE_COLLECT_UNSUPPORTED
    return "unsupported_on_windows" if (os_name or "linux") == "windows" else "unsupported_on_linux"


def require_platform_payload(
    os_name: str | None, app_id: str, kind: str, payload: dict[str, Any], capabilities: dict[str, Any] | None = None
) -> None:
    error = platform_payload_error(os_name, app_id, kind, payload, capabilities)
    if error:
        raise ApiError(400, platform_payload_code(os_name, app_id, kind, payload, capabilities), error)


# Payload fields never shown back through the API (a live session credential; a pre-signed URL is one too).
SECRET_FIELDS = {
    ("LiveTerminal", "LiveTerminal"): ("token",),
    **{("CORE", kind): ("url",) for kind in (*UPLOAD_KINDS, "DownloadFile")},
}

# `status` of an ``action_result`` feed row (14_agent_daemon/sink.rs ``status_name``).
RESULT_STATUS = {
    "success": ActionState.SUCCEEDED,
    "failed": ActionState.FAILED,
    "timed_out": ActionState.FAILED,
    "cancelled": ActionState.CANCELLED,
    "rejected": ActionState.REJECTED,
}

ALLOWED: dict[str, set[str]] = {
    ActionState.REQUESTED: {ActionState.QUEUED, ActionState.CANCELLED, ActionState.EXPIRED},
    ActionState.QUEUED: {ActionState.DELIVERED, ActionState.CANCELLED, ActionState.EXPIRED},
    ActionState.DELIVERED: {
        ActionState.DELIVERED,
        ActionState.ACCEPTED,
        ActionState.SUCCEEDED,
        ActionState.FAILED,
        ActionState.REJECTED,
        ActionState.EXPIRED,
        ActionState.CANCELLED,
    },
    ActionState.ACCEPTED: {
        ActionState.SUCCEEDED,
        ActionState.FAILED,
        ActionState.REJECTED,
        ActionState.EXPIRED,
        ActionState.CANCELLED,
    },
}

# How long after ``expires_at`` an accepted action may still report its result.
RESULT_WINDOW = timedelta(hours=1)

# Agent ack ``status`` (09 action_result.rs) -> platform state.
ACK_STATUS = {
    "succeeded": ActionState.SUCCEEDED,
    "failed": ActionState.FAILED,
    "timed_out": ActionState.FAILED,
    "rejected": ActionState.REJECTED,
    "skipped": ActionState.REJECTED,
}
# The exit code of a ``skipped`` ack that means "cancelled before it finished" (agentd ``ack_summary``: a signed
# Cancel or the agent shutting down; the Windows cloud agent the same): CANCELLED instead of REJECTED.
ACK_CANCELLED_CODE = 125


def _isolation_duration(payload: dict[str, Any], kind: str = "Isolation") -> dict[str, Any]:
    """The console sends a duration; the platform stamps ``expiresAt`` with its own clock when the action is
    queued (never the browser's). Same bounds as ``expiresAt``; both at once is refused."""
    rest = {k: v for k, v in payload.items() if k != "durationSeconds"}
    duration = payload["durationSeconds"]
    floor = CONTAINER_EXPIRY_MIN if kind == "ContainerIsolation" else ISOLATION_EXPIRY_MIN
    lo, hi = int(floor.total_seconds()), int(ISOLATION_EXPIRY_MAX.total_seconds())
    if "expiresAt" in rest or not isinstance(duration, int) or isinstance(duration, bool) or not lo <= duration <= hi:
        raise ApiError(
            400, "invalid_payload", f"invalid payload fields: durationSeconds ({lo}..{hi}, not with expiresAt)"
        )
    return {**rest, "expiresAt": int(utc_now().timestamp()) + duration}


def validate_payload(
    app_id: str, kind: str, payload: dict[str, Any], *, internal: bool = False
) -> tuple[dict[str, Any], str, bool]:
    entry = CATALOG.get((app_id, kind))
    if entry is None:
        raise ApiError(400, "unsupported_action", f"{app_id}/{kind} is not supported for the Linux sensor")
    if (app_id, kind) in INTERNAL_ONLY and not internal:
        raise ApiError(
            400, "use_terminal_sessions", "open a Live Response session: POST /api/devices/{id}/terminal-sessions"
        )
    if (app_id, kind) in AI_GOVERNANCE_KINDS and not internal:
        raise ApiError(
            400,
            AI_GOVERNANCE_VIA_PLATFORM,
            "AI tool approvals and gateway locks go through /api/ai/governance/approvals and /api/ai/governance/locks",
        )
    model, min_role, approval = entry
    if (app_id, kind) == ("CORE", "DownloadFile") and "stagedFileId" in payload:
        model = DownloadFileRequest
    if app_id == "ISOLATION" and isinstance(payload, dict) and "durationSeconds" in payload:
        payload = _isolation_duration(payload, kind)
    try:
        parsed = model.model_validate(payload)
    except ValidationError as exc:
        fields = [".".join(str(p) for p in e.get("loc", [])) for e in exc.errors()]
        raise ApiError(400, "invalid_payload", "invalid payload fields: " + ", ".join(fields)) from exc
    if (
        isinstance(parsed, KillProcessPayload)
        and not internal
        and any(v is not None for v in (parsed.scope, parsed.instance, parsed.expect_exe, parsed.order_id))
    ):
        # The AI instance containment is an order with four eyes (POST /api/ai/containments), never a bare action.
        raise ApiError(
            400, AI_SCOPE_VIA_ORDER, "AI instance containment goes through an order: POST /api/ai/containments"
        )
    return parsed.model_dump(mode="json", by_alias=True, exclude_none=True), min_role, approval


def agent_payload(app_id: str, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    """The final payload of an upload kind (after the platform minted ``url``), checked against the agent's
    own schema before it is stored for the signer."""
    model = UPLOAD_KINDS[kind] if app_id == "CORE" and kind in UPLOAD_KINDS else CATALOG[(app_id, kind)][0]
    try:
        return model.model_validate(payload).model_dump(by_alias=True, exclude_none=True)
    except ValidationError as exc:
        fields = [".".join(str(p) for p in e.get("loc", [])) for e in exc.errors()]
        raise ApiError(400, "invalid_payload", "invalid payload fields: " + ", ".join(fields)) from exc


def public_payload(action: Action) -> dict[str, Any]:
    """The payload as the API shows it: session credentials redacted."""
    secret = SECRET_FIELDS.get((action.app_id, action.kind))
    if not secret:
        return action.payload
    return {k: ("[redacted]" if k in secret else v) for k, v in action.payload.items()}


def catalog_view(
    os_name: str | None = None, capabilities: dict[str, Any] | None = None, *, second_approval: bool = False
) -> list[dict[str, Any]]:
    """What the console may offer, per the agent's real capabilities (GET /api/response-actions). With
    ``os_name`` only what that platform runs (contract C4), narrowed by ``capabilities`` (one device's
    announcement) when given; every entry says on which platforms it runs. ``needs_approval`` is true only for the
    kinds the catalog marks AND a tenant that asks for a second administrator (``second_approval``)."""
    out = []
    for (app_id, kind), (_model, min_role, approval) in CATALOG.items():
        if os_name is not None and not supported_on(os_name, app_id, kind, capabilities):
            continue
        reason, note = UNAVAILABLE.get((app_id, kind), (None, None))
        out.append(
            {
                "app_id": app_id,
                "kind": kind,
                "min_role": min_role,
                "needs_approval": approval and second_approval,
                "available": reason is None,
                "unavailable_reason": reason,
                "note": note,
                "via": "terminal-sessions"
                if (app_id, kind) in INTERNAL_ONLY
                else "ai-governance"
                if (app_id, kind) in AI_GOVERNANCE_KINDS
                else "actions",
                "platforms": [p for p in PLATFORMS if supported_on(p, app_id, kind)],
            }
        )
    return out


def _isolation_target(action: Action) -> bool | None:
    if action.app_id == "ISOLATION" and action.kind == "Isolation":
        return bool(action.payload.get("enabled"))
    return None


def on_created(db: Session, action: Action, device: Device) -> None:
    if container_isolation.is_container_action(action):
        container_isolation.on_created(db, action, device)
        return
    target = _isolation_target(action)
    if target is None:
        return
    action.result = {**action.result, "prior_isolation_state": device.isolation_state}
    device.isolation_state = IsolationState.ISOLATION_PENDING.value if target else IsolationState.RELEASE_PENDING.value
    device.isolation_changed_at = utc_now()


def transition(
    db: Session,
    action: Action,
    to_state: ActionState,
    *,
    actor: str,
    detail: dict[str, Any] | None = None,
) -> None:
    current = ActionState(action.state)
    if current in TERMINAL_ACTION_STATES:
        raise ApiError(409, "action_closed", f"action is already {current.value}")
    if to_state not in ALLOWED.get(current, set()):
        raise ApiError(409, "invalid_transition", f"{current.value} -> {to_state.value} is not allowed")
    now = utc_now()
    action.state = to_state.value
    if to_state == ActionState.DELIVERED:
        action.delivered_at = action.delivered_at or now
        action.delivery_count += 1
    elif to_state == ActionState.ACCEPTED:
        action.accepted_at = now
    elif to_state in TERMINAL_ACTION_STATES:
        action.completed_at = now
    if detail:
        action.result = {**action.result, **detail}
    db.add(
        ActionEvent(
            action_id=action.id,
            tenant_id=action.tenant_id,
            from_state=current.value,
            to_state=to_state.value,
            actor=actor,
            detail=detail or {},
        )
    )
    ACTION_TRANSITIONS.labels(to_state.value).inc()
    _apply_isolation(db, action, to_state)
    container_isolation.apply_transition(db, action, to_state)


def _apply_isolation(db: Session, action: Action, to_state: ActionState) -> None:
    target = _isolation_target(action)
    if target is None or to_state not in TERMINAL_ACTION_STATES:
        return
    device = db.get(Device, action.device_id)
    if device is None:
        return
    if to_state == ActionState.SUCCEEDED:
        device.isolation_state = IsolationState.ISOLATED.value if target else IsolationState.NOT_ISOLATED.value
    else:
        # Only roll back if no newer isolation action has taken over the pending state.
        newer = db.execute(
            select(Action.id).where(
                Action.device_id == action.device_id,
                Action.app_id == "ISOLATION",
                Action.kind == "Isolation",
                Action.created_at > action.created_at,
                Action.state.notin_([s.value for s in TERMINAL_ACTION_STATES]),
            )
        ).first()
        if newer is None:
            device.isolation_state = action.result.get("prior_isolation_state", IsolationState.UNKNOWN.value)
    device.isolation_changed_at = utc_now()


# Tolerance for the agent's clock when it says a signed expiry passed (the agent refuses signed actions beyond 120 s).
ISOLATION_EXPIRY_SKEW = timedelta(seconds=120)


def _last_confirmed_isolation(db: Session, device: Device) -> Action | None:
    return (
        db.execute(
            select(Action)
            .where(
                Action.device_id == device.id,
                Action.app_id == "ISOLATION",
                Action.kind == "Isolation",
                Action.state == ActionState.SUCCEEDED.value,
            )
            .order_by(Action.completed_at.desc().nulls_last(), Action.created_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def _seq(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def sync_isolation_from_status(db: Session, device: Device, reported: Any) -> str | None:
    """Follow an isolation change the Windows agent made by itself, on agent-side facts only.

    The order comes from the agent's monotonic intent sequence (``<isolation seq>``) against the sequence its
    result reported for the last confirmed Isolation action (``isolation_seq``, from the ``action_result`` row),
    never from comparing the agent's clock with this server's. Only these transitions are followed, with no
    Isolation action in flight:

    * ``isolated`` -> ``not_isolated``: the agent reports ``state="not_isolated"``, ``requested="false"`` and
      ``lastChange="expired"``, and the last confirmed isolate carried an ``expiresAt`` that has passed
      (``ISOLATION_EXPIRY_SKEW``);
    * ``not_isolated`` -> ``isolated``: the agent reports ``state="isolated"`` (requested AND enforced).

    ``not_enforced``/``release_pending`` never move the console; any other disagreement is left to the
    ``isolation`` device-health check (mismatch = bad), including an agent that lost its state."""
    if (device.os or "linux") != "windows":
        return None
    rep = parse_isolation(reported)
    if rep.requested is None or rep.seq is None or rep.state is None:
        return None
    if device.isolation_state in (IsolationState.ISOLATION_PENDING.value, IsolationState.RELEASE_PENDING.value):
        return None
    in_flight = db.execute(
        select(Action.id).where(
            Action.device_id == device.id,
            Action.app_id == "ISOLATION",
            Action.kind == "Isolation",
            Action.state.notin_([s.value for s in TERMINAL_ACTION_STATES]),
        )
    ).first()
    if in_flight is not None:
        return None
    last = _last_confirmed_isolation(db, device)
    last_seq = _seq((last.result or {}).get("isolation_seq")) if last is not None else None
    if last is None or last_seq is None or rep.seq <= last_seq:
        return None
    target: str | None = None
    if device.isolation_state == IsolationState.ISOLATED.value:
        expires = last.payload.get("expiresAt") if last.payload.get("enabled") else None
        if (
            rep.state == "not_isolated"
            and rep.requested is False
            and rep.last_change == "expired"
            and isinstance(expires, int)
            and datetime.fromtimestamp(expires, UTC) <= utc_now() + ISOLATION_EXPIRY_SKEW
        ):
            target = IsolationState.NOT_ISOLATED.value
    elif device.isolation_state == IsolationState.NOT_ISOLATED.value:
        if rep.state == "isolated" and rep.requested is True:
            target = IsolationState.ISOLATED.value
    if target is None:
        return None
    device.isolation_state = target
    device.isolation_changed_at = utc_now()
    return target


# Snapshot key the platform derives on each status (gateway/app.py): consecutive reports where the console's
# isolation state and the agent's request disagree. device_health flags it only from the second one, so the
# window between an ack and the agent's next status never reads as a mismatch.
ISOLATION_MISMATCH = "isolationMismatch"


def isolation_disagrees(platform_state: str | None, requested: bool | None) -> bool:
    return (platform_state == IsolationState.ISOLATED.value and requested is False) or (
        platform_state == IsolationState.NOT_ISOLATED.value and requested is True
    )


def isolation_mismatch_count(device: Device, reported: Any, before: Any) -> int:
    """How many consecutive status reports (this one included) disagree with the console (Windows only)."""
    if (device.os or "linux") != "windows":
        return 0
    if not isolation_disagrees(device.isolation_state, parse_isolation(reported).requested):
        return 0
    prev = before.get("count") if isinstance(before, dict) else None
    prev_n = int(prev) if isinstance(prev, str) and prev.isascii() and prev.isdigit() and len(prev) <= 6 else 0
    return min(prev_n + 1, 999999)


def expire_due(db: Session, now_tenant: uuid.UUID | None = None) -> int:
    """Expire actions past their deadline (plus the result window once accepted)."""
    now = utc_now()
    query = select(Action).where(Action.state.notin_([s.value for s in TERMINAL_ACTION_STATES]))
    if now_tenant is not None:
        query = query.where(Action.tenant_id == now_tenant)
    expired = 0
    for action in db.execute(query.with_for_update(skip_locked=True)).scalars():
        deadline = to_utc(action.expires_at)
        if action.state == ActionState.ACCEPTED.value:
            deadline += RESULT_WINDOW
        if deadline <= now:
            transition(db, action, ActionState.EXPIRED, actor="system:expiry")
            expired += 1
    return expired


def notify_signer(db: Session) -> None:
    """Wake the signer (it also polls); delivered when the transaction commits."""
    db.execute(text("SELECT pg_notify('openedr_sign', 'action')"))


def purge_feed_ledger(db: Session) -> int:
    """Drop idempotency records older than the agent can resend (its queue TTL is 14 days) (N-15), the attempts of
    batches the agent stopped sending as long ago, and quarantined batches past their retention."""
    from openedr.models import FeedBatch, FeedBatchAttempt, FeedQuarantine  # keeps the module import graph flat

    s = get_settings()
    now = utc_now()
    cutoff = now - timedelta(seconds=s.feed_ledger_retention_s)
    purged = db.execute(delete(FeedBatch).where(FeedBatch.received_at < cutoff)).rowcount or 0
    purged += db.execute(delete(FeedBatchAttempt).where(FeedBatchAttempt.last_attempt_at < cutoff)).rowcount or 0
    quarantine_cutoff = now - timedelta(seconds=s.feed_quarantine_retention_s)
    purged += db.execute(delete(FeedQuarantine).where(FeedQuarantine.quarantined_at < quarantine_cutoff)).rowcount or 0
    return purged


# At most this many processes of a KillProcess result are kept on the action (the agent's tree cap is 1024).
KILL_RESULT_MAX_PROCESSES = 256
_KILL_TEXT = {"comm": 64, "exe": 1024, "protected": 256, "error": 256, "via": 16}


def _kill_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**63 else None


def _kill_time(value: Any) -> int | str | None:
    """A process start or parent id, sent as a number or as decimal text. What a browser would round (a FILETIME is
    past 2^53) is kept as text, always in the same form: the plan digest covers it."""
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,18}", value):
        value = int(value)
    n = _kill_int(value)
    return str(n) if n is not None and n >= 2**53 else n


def kill_result_summary(text: str) -> dict[str, Any] | None:
    """The ``data`` of a KillProcess result (host_response.rs: ``{dryRun, tree, executed, processes[]}`` and, for the
    AI instance scope, ``scope``, ``instance``, ``app``, ``orderId`` and ``confirmed``), typed and bounded; None when
    the row has no such object. Every value is re-checked: nothing of the agent's text reaches the console unbounded."""
    try:
        data = json.loads(text) if text else None
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("processes"), list):
        return None
    processes = []
    for item in data["processes"][:KILL_RESULT_MAX_PROCESSES]:
        if not isinstance(item, dict) or _kill_int(item.get("pid")) is None:
            continue
        proc: dict[str, Any] = {"pid": item["pid"]}
        for key in ("ppid", "startTime"):
            if (t := _kill_time(item.get(key))) is not None:
                proc[key] = t
        for key, limit in _KILL_TEXT.items():
            value = item.get(key)
            if isinstance(value, str) and value and not any(_is_control(ch) for ch in value):
                proc[key] = value[:limit]
        for key in ("killed", "resumed", "confirmed", "late"):  # late: born after the plan, stopped in the same order
            if isinstance(item.get(key), bool):
                proc[key] = item[key]
        processes.append(proc)
    out: dict[str, Any] = {
        "dry_run": data.get("dryRun") is True,
        "tree": data.get("tree") is True,
        "executed": data.get("executed") is True,
        "processes": processes,
        # the list is cut at 256: the Linux agent says how many processes there were (``total``), the Windows one how
        # many it left out (``processesOmitted``)
        "processes_total": max(
            len(data["processes"]) + (_kill_int(data.get("processesOmitted")) or 0), _kill_int(data.get("total")) or 0
        ),
    }
    if (n := _kill_int(data.get("spared"))) is not None:
        out["spared"] = n  # a protected service inside the tree, left alive and told
    if isinstance(data.get("complete"), bool):
        out["complete"] = data["complete"]  # false: the tree was over the agent's limit or never stopped growing
    if data.get("scope") == "ai_instance":
        out["scope"] = "ai_instance"
    if isinstance(data.get("instance"), str) and re.fullmatch(_ANY_AI_INSTANCE, data["instance"]):
        out["instance"] = data["instance"]
    if isinstance(data.get("orderId"), str) and ORDER_ID_RE.fullmatch(data["orderId"]):
        out["order_id"] = data["orderId"]
    if (n := _kill_int(data.get("confirmed"))) is not None:
        out["confirmed"] = n
    app = data.get("app")
    if isinstance(app, dict):
        out["app"] = {
            k: app[k][:128]
            for k in ("name", "category", "appId")
            if isinstance(app.get(k), str) and app[k] and not any(_is_control(ch) for ch in app[k])
        }
    return out


def apply_action_results(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, rows: list[dict[str, str]]) -> int:
    """Close actions from ``action_result`` feed rows of this very device (never another one's).

    The detailed ``data`` stays in the data lake; the action keeps a summary. Returns rows applied.
    """
    applied = 0
    for columns in rows:
        try:
            action_id = uuid.UUID(columns.get("action_id") or columns.get("command_id") or "")
        except ValueError:
            continue
        action = db.execute(
            select(Action)
            .where(Action.id == action_id, Action.device_id == device_id, Action.tenant_id == tenant_id)
            .with_for_update()
        ).scalar_one_or_none()
        if action is None:
            continue
        status = columns.get("status", "")
        summary = {
            "result_status": status,
            "result_reason": columns.get("reason", "")[:128],
            "result_message": columns.get("message", "")[:512],
            "result_started_at": columns.get("started_at", "")[:32],
            "result_finished_at": columns.get("finished_at", "")[:32],
            "result_data_bytes": len(columns.get("data", "")),
            "result_data_truncated": columns.get("data_truncated") == "true",
        }
        if (action.app_id, action.kind) == ("ISOLATION", "Isolation"):
            # The agent's intent sequence after this action (Windows): sync_isolation_from_status orders by it.
            try:
                data = json.loads(columns.get("data") or "{}")
            except ValueError:
                data = {}
            seq = _seq(data.get("isolationSeq")) if isinstance(data, dict) else None
            if seq is not None:
                summary["isolation_seq"] = seq
        if container_isolation.is_container_action(action):
            # The full id, the state and how the containment survives the agent (container_isolation::ActionData).
            container = container_isolation.result_summary(columns.get("data", ""))
            if container is not None:
                summary["container"] = container
        if (action.app_id, action.kind) == ("CORE", "KillProcess"):
            # The plan (dryRun) or the receipt, per process: the AI instance containment reads it from the action.
            kill = kill_result_summary(columns.get("data", ""))
            if kill is not None:
                summary["kill"] = kill
        if (action.app_id, action.kind) in AI_GOVERNANCE_KINDS:
            # Governança ativa de IA (3A): o recibo da aprovação ou da trava (governanca-ativa.md §6.2 e §12).
            from openedr.ai_governance_policy import receipt_summary  # local: keeps the import graph flat

            receipt = receipt_summary(action.kind, columns.get("data", ""))
            if receipt is not None:
                summary["ai_governance"] = receipt
        if action.app_id == "CORE" and action.kind in UPLOAD_KINDS:
            from openedr.file_transfers import record_agent_result  # local import: keeps the import graph flat

            record_agent_result(db, action, columns.get("data", ""))
        if action.kind == "LiveQuery":
            # Live Discover pages a run's merged rows from these counts without reading every
            # device's data back from the data lake.
            from openedr.livediscover import live_rows_total, parse_live_result  # local: keeps the import graph flat

            parsed = parse_live_result(columns.get("data", ""))
            if parsed is not None:
                summary["result_row_count"] = len(parsed[1])
                summary["result_columns"] = [c[:128] for c in parsed[0][:200]]
                # Cut at whole rows by the agent (contract §6.7): what it sent is a prefix of this many rows.
                total = live_rows_total(columns.get("data", ""))
                if total is not None:
                    summary["result_rows_total"] = total
        target = RESULT_STATUS.get(status)
        if action.state in {s.value for s in TERMINAL_ACTION_STATES} or target is None:
            action.result = {**action.result, **summary}
        elif target in ALLOWED.get(ActionState(action.state), set()):
            transition(db, action, target, actor=f"device:{device_id}", detail=summary)
        else:
            continue
        container_isolation.on_result(db, action)
        if action.app_id == "CORE" and action.kind in ("AiGatewayLock", "KillProcess"):
            # Resposta coordenada (3C): a hora do efeito confirmado na camada da ordem central (métrica §14).
            from openedr.ai_response import on_action_result  # local: keeps the import graph flat

            on_action_result(db, action)
        applied += 1
    return applied
