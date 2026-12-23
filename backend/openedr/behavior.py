"""Motor comportamental do agente em modo sombra (agent contract ``docs/contratos/comportamental.md`` §3 and §5).

The agent reports each detection of its behavioural engine as an ``av_events`` row of kind ``behavior_observation``
(``threat_source=behavioral``, ``mode=shadow``, ``action=observed``, ``blocked=false``): an OBSERVATION used to
measure each rule's false positives. The platform:

* stores every column, like any ``av_events`` row (ClickHouse ``events`` and ``ev_av``, migration 0012);
* deduplicates by ``(device, detection_id)`` on top of the agent's ``event_id``: the gateway derives the row id from
  the ``detection_id`` (:func:`natural_key`), so the same detection sent again with another ``event_id`` collapses
  onto the same row, and the queries here count ``uniqExact(detection_id)``;
* validates the ``behavior_chain`` JSON (:func:`chain_error`, the agent's ``BehaviorChain::validate``): at most
  8 KiB and 16 steps, evidence keys only from the contract's allow-list (§3.3), basic types and formats. An
  invalid chain is dropped from the row, never the row nor the batch: the row keeps its other columns and
  ``behavior_chain_rejected`` says why (logged and counted);
* **never** opens an alert, a case or an incident for it, whatever its ``severity`` (``alerts.candidates``).

The read side (``openedr/api/routes_behavior.py``): the device's observations with the chain step by step, and the
count per rule (and per device) in a time window, the base of the false-positive measurement.
"""

import ipaddress
import json
import logging
import re
import unicodedata
from typing import Any

from openedr.logs import log_event
from openedr.metrics import BEHAVIOR_CHAINS_REJECTED

logger = logging.getLogger("openedr.behavior")

OBSERVATION_KIND = "behavior_observation"
CHAIN_COLUMN = "behavior_chain"
# Set by the gateway (never by the agent: an incoming value is overwritten) when the chain was dropped.
CHAIN_REJECTED_COLUMN = "behavior_chain_rejected"

MAX_CHAIN_BYTES = 8 * 1024
MAX_CHAIN_STEPS = 16
MAX_EVIDENCE_CHARS = 256
MAX_AUTH_USER_CHARS = 64

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")
# ``mark_origin`` (aditivo, 20/12/2026): a instância do agente de IA, origem da marca herdada (pacote ABI 3).
SCOPES = ("process", "parent", "tree", "session", "user", "host", "mark_origin")
# The agent's ``sensor_wire::behavior::STEP_KINDS`` (the engine's event vocabulary).
STEP_KINDS = frozenset(
    {
        "process_start",
        "process_exit",
        "image_load",
        "driver_load",
        "file_create",
        "file_write",
        "file_read",
        "file_rename",
        "file_delete",
        "file_chmod",
        "net_connect",
        "net_listen",
        "net_accept",
        "dns_query",
        "registry_create",
        "registry_set",
        "registry_delete",
        "process_access",
        "memory_write",
        "remote_thread",
        "fd_redirect",
        "auth",
        "script",
        "signal",
        # L3 (additive): process birth by fork; only in a chain when a rule uses the kind
        "process_fork",
        # 14/12/2026 (additive, sensor sources): the system's own event (Windows event logs), a mount and a file's
        # owner change or backdated timestamp (Linux). Their evidence is ``path`` and ``auth_user``/``module``.
        "os_event",
        "mount",
        "file_setattr",
    }
)
# §3.3, the evidence allow-list: text (<= 256 characters, no control character), with their own limits/formats.
EVIDENCE_TEXT = (
    "image",
    "cmdline",
    "path",
    "target_path",
    "dns_query",
    "target_image",
    "module",
    "registry_key",
    "registry_value",
    "signal_rule",
)
EVIDENCE_INTS = {
    "remote_port": 2**16 - 1,
    "bytes_sent": 2**64 - 1,
    "target_pid": 2**32 - 1,
    "access_mask": 2**64 - 1,
    "fd": 2**32 - 1,
}
EVIDENCE_KEYS = frozenset(
    (*EVIDENCE_TEXT, *EVIDENCE_INTS, "mode", "sha256", "remote_ip", "auth_user", "auth_source_ip", "fd_target")
) | {"auth_result"}
CHAIN_KEYS = frozenset({"v", "truncated", "steps_total", "steps"})
STEP_KEYS = frozenset(
    {"n", "step", "kind", "seq", "ts", "process_guid", "parent_guid", "pid", "count", "evidence", "truncated"}
)
STEP_REQUIRED = ("n", "step", "kind", "seq", "ts", "count")

DETECTION_ID_RE = re.compile(r"^bhv-[0-9a-f]{16}$")
RULE_ID_RE = re.compile(r"^OEDR-BHV-[0-9]{4}$")
TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
TACTIC_RE = re.compile(r"^TA[0-9]{4}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
OCTAL_RE = re.compile(r"^[0-7]{1,7}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[1-9][0-9]{0,8}$")
# The agent's ``rfc3339_ns``: UTC, ``Z``, exactly 9 fractional digits.
# ``process_guid`` of the AI instance root (contract §3.2 ``behavior_ai_instance``): ``<kboot8>:<pid>:<start_ticks>``
# on Linux, ``win:<pid>:<CreateTime>`` on Windows.
AI_INSTANCE_RE = re.compile(r"^(?:[0-9a-f]{8}|win):[0-9]{1,10}:[0-9]{1,20}$")
AI_INSTANCE_COLUMN = "behavior_ai_instance"
RFC3339_NS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.\d{9}Z$")
_DAYS = (31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def is_observation(feed: str, columns: dict[str, str]) -> bool:
    return feed == "av_events" and columns.get("kind") == OBSERVATION_KIND


def valid_detection_id(value: Any) -> bool:
    return isinstance(value, str) and DETECTION_ID_RE.fullmatch(value) is not None


def natural_key(columns: dict[str, str]) -> str | None:
    """The row's identity across re-deliveries: its ``detection_id`` (contract §3.2), or None when it is not
    ``bhv-<16 hex>`` (the agent's ``event_id`` then identifies it, like any ``av_events`` row)."""
    detection = columns.get("detection_id")
    return f"behavior:{detection}" if valid_detection_id(detection) else None


def _control(text: str) -> bool:
    return any(unicodedata.category(c) == "Cc" for c in text)


def _token(value: Any, max_len: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= max_len and TOKEN_RE.fullmatch(value) is not None


def _uint(value: Any, top: int) -> bool:
    return type(value) is int and 0 <= value <= top


def _text(value: Any, max_chars: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= max_chars and not _control(value)


def _ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def valid_rfc3339_ns(value: Any) -> bool:
    """The agent's ``parse_rfc3339_ns``: ``YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ``, 1970..9999, a real calendar day."""
    m = RFC3339_NS_RE.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return False
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    if not (1970 <= y <= 9999 and 1 <= mo <= 12 and h <= 23 and mi <= 59 and s <= 59):
        return False
    leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    return 1 <= d <= (_DAYS[mo - 1] if mo != 2 or leap else 28)


def _evidence_error(evidence: Any) -> str | None:
    if not isinstance(evidence, dict):
        return "evidence is not an object"
    # The agent's ``Option`` fields read ``null`` as absent.
    evidence = {k: v for k, v in evidence.items() if v is not None}
    unknown = set(evidence) - EVIDENCE_KEYS
    if unknown:
        return f"evidence key outside the allow-list: {sorted(unknown)[0][:32]}"
    for key in EVIDENCE_TEXT:
        if key in evidence and not _text(evidence[key], MAX_EVIDENCE_CHARS):
            return f"evidence.{key} invalid"
    if "auth_user" in evidence and not _text(evidence["auth_user"], MAX_AUTH_USER_CHARS):
        return "evidence.auth_user invalid"
    for key, top in EVIDENCE_INTS.items():
        if key in evidence and not _uint(evidence[key], top):
            return f"evidence.{key} invalid"
    for key in ("remote_ip", "auth_source_ip"):
        if key in evidence and not _ip(evidence[key]):
            return f"evidence.{key} is not an IP address"
    if "mode" in evidence and not (isinstance(evidence["mode"], str) and OCTAL_RE.fullmatch(evidence["mode"])):
        return "evidence.mode is not octal"
    if "sha256" in evidence and not (isinstance(evidence["sha256"], str) and SHA256_RE.fullmatch(evidence["sha256"])):
        return "evidence.sha256 invalid"
    if "fd_target" in evidence and not _token(evidence["fd_target"], 16):
        return "evidence.fd_target invalid"
    if "auth_result" in evidence and not _token(evidence["auth_result"], 32):
        return "evidence.auth_result invalid"
    return None


def _step_error(step: Any, last_n: int) -> str | None:
    if not isinstance(step, dict):
        return "step is not an object"
    unknown = set(step) - STEP_KEYS
    if unknown:
        return f"unknown step key: {sorted(unknown)[0][:32]}"
    missing = [k for k in STEP_REQUIRED if k not in step]
    if missing:
        return f"step without {missing[0]}"
    if not _uint(step["n"], 2**32 - 1) or step["n"] <= last_n:
        return "n is not increasing"
    if not _token(step["step"], 32):
        return "step id invalid"
    if not isinstance(step["kind"], str) or step["kind"] not in STEP_KINDS:
        return "kind outside the vocabulary"
    if not _uint(step["seq"], 2**64 - 1):
        return "seq invalid"
    if not valid_rfc3339_ns(step["ts"]):
        return "ts is not RFC 3339 UTC with nanoseconds"
    for key in ("process_guid", "parent_guid"):
        if key in step and not (step[key] == "" or _token(step[key], 64)):
            return f"{key} invalid"
    if step.get("pid") is not None and not (_uint(step["pid"], 2**32 - 1) and step["pid"] > 0):
        return "pid invalid"
    if not (_uint(step["count"], 2**32 - 1) and step["count"] > 0):
        return "count invalid"
    if "truncated" in step and type(step["truncated"]) is not bool:
        return "step truncated is not a boolean"
    if "evidence" in step:
        return _evidence_error(step["evidence"])
    return None


def chain_error(text: str) -> str | None:
    """Why ``behavior_chain`` is invalid (the agent's ``BehaviorChain::validate``), or None when it is valid."""
    if len(text.encode()) > MAX_CHAIN_BYTES:
        return f"chain above {MAX_CHAIN_BYTES} bytes"
    try:
        chain = json.loads(text)
    except ValueError:
        return "chain is not JSON"
    if not isinstance(chain, dict):
        return "chain is not an object"
    unknown = set(chain) - CHAIN_KEYS
    if unknown:
        return f"unknown chain key: {sorted(unknown)[0][:32]}"
    if chain.get("v") != 1 or type(chain.get("v")) is not int:
        return "chain version is not 1"
    if type(chain.get("truncated")) is not bool:
        return "truncated is not a boolean"
    steps = chain.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_CHAIN_STEPS:
        return f"chain needs 1 to {MAX_CHAIN_STEPS} steps"
    total = chain.get("steps_total")
    if not _uint(total, 2**32 - 1) or total < len(steps):
        return "steps_total is smaller than the steps"
    if total > len(steps) and not chain["truncated"]:
        return "steps cut without truncated=true"
    last = 0
    for step in steps:
        why = _step_error(step, last)
        if why is not None:
            return why
        last = step["n"]
        if step.get("truncated") and not chain["truncated"]:
            return "truncated step without truncated=true"
    return None


def sanitize(columns: dict[str, str], device: str = "") -> dict[str, str]:
    """The columns of a ``behavior_observation`` row as stored: an invalid ``behavior_chain`` is dropped and
    ``behavior_chain_rejected`` says why (a value the agent put there is never kept). The row always stays."""
    columns.pop(CHAIN_REJECTED_COLUMN, None)
    chain = columns.get(CHAIN_COLUMN)
    if chain is None:
        return columns
    why = chain_error(chain)
    if why is not None:
        del columns[CHAIN_COLUMN]
        columns[CHAIN_REJECTED_COLUMN] = why[:128]
        BEHAVIOR_CHAINS_REJECTED.inc()
        log_event(
            logger,
            logging.WARNING,
            "behavior_chain rejected, row kept without it",
            device=device,
            detection_id=columns.get("detection_id", "")[:32],
            rule_id=columns.get("rule_id", "")[:32],
            reason=why[:128],
        )
    return columns


# ----------------------------------------------------------------------------- read side (console)


def _one_of(value: Any, allowed: tuple[str, ...]) -> str:
    v = value.strip().lower() if isinstance(value, str) else ""
    return v if v in allowed else ""


def _bounded(value: Any, limit: int) -> str:
    if not isinstance(value, str) or _control(value):
        return ""
    return value[:limit]


def _list(value: Any, pattern: re.Pattern[str]) -> list[str]:
    if not isinstance(value, str):
        return []
    return [t for t in [p.strip() for p in value.split(",")][:16] if pattern.fullmatch(t)]


def parse_chain(text: Any) -> dict[str, Any] | None:
    """The stored chain as an object for the console, or None (absent, or invalid: re-checked, never trusted)."""
    if not isinstance(text, str) or not text or chain_error(text) is not None:
        return None
    return json.loads(text)


def observation_view(columns: dict[str, str]) -> dict[str, Any]:
    """What the console shows of one observation: every value bounded or checked against its vocabulary."""
    c = columns
    return {
        "detection_id": c.get("detection_id", "") if valid_detection_id(c.get("detection_id")) else "",
        "rule_id": c.get("rule_id", "") if RULE_ID_RE.fullmatch(c.get("rule_id", "")) else "",
        "rule_version": int(c["rule_version"]) if VERSION_RE.fullmatch(c.get("rule_version") or "") else None,
        "rule_title": _bounded(c.get("rule_title"), 120),
        "severity": _one_of(c.get("severity"), SEVERITIES),
        "confidence": _one_of(c.get("confidence"), CONFIDENCES),
        "mitre": _list(c.get("mitre"), TECHNIQUE_RE),
        "mitre_primary": c.get("mitre_primary", "") if TECHNIQUE_RE.fullmatch(c.get("mitre_primary", "")) else "",
        "mitre_tactics": _list(c.get("mitre_tactics"), TACTIC_RE),
        "mode": _one_of(c.get("mode"), ("shadow",)),
        "action": _one_of(c.get("action"), ("observed",)),
        "scope": _one_of(c.get("behavior_scope"), SCOPES),
        "first_ts": c.get("behavior_first_ts", "") if valid_rfc3339_ns(c.get("behavior_first_ts")) else "",
        "last_ts": c.get("behavior_last_ts", "") if valid_rfc3339_ns(c.get("behavior_last_ts")) else "",
        "pack": c.get("behavior_pack", "") if _token(c.get("behavior_pack"), 96) else "",
        "path": _bounded(c.get("path"), 1024),
        "process_guid": c.get("process_guid", "") if _token(c.get("process_guid"), 64) else "",
        "parent_guid": c.get("parent_guid", "") if _token(c.get("parent_guid"), 64) else "",
        "chain": parse_chain(c.get(CHAIN_COLUMN)),
        "chain_rejected": _bounded(c.get(CHAIN_REJECTED_COLUMN), 128),
        "ai_instance": ai_instance(c.get(AI_INSTANCE_COLUMN)),
    }


def ai_instance(value: Any) -> str:
    """The AI instance root of a ``mark_origin`` detection (``behavior_ai_instance``); empty when absent or bad."""
    text = value.strip() if isinstance(value, str) else ""
    return text if AI_INSTANCE_RE.fullmatch(text) else ""
