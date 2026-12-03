"""What the SIEM collector API exports of an alert beyond the list fields: the detection block.

The alert summary is agent-supplied and heterogeneous (detection, AV, RansomGuard, platform); this module reads
it field by field from an allowlist, validates each value and leaves out what is empty or malformed. Nothing is
copied wholesale, so a new summary key never reaches a SIEM by accident, and the parsed lineage (``context``),
the RansomGuard detail and the ML features (``features_b64``) never leave.

Shape (every key optional; absent = unknown, never ``""``)::

    {"process": {"pid", "ppid", "guid", "path", "cmdline", "user", "uid", "start", "sha256"},
     "parent": {"pid", "guid", "path", "cmdline"},
     "file": {"path", "sha256"},
     "threat": {"name", "type", "source", "rule_id", "reputation_score", "reputation_origin",
                "engine_generation", "scan_type", "blocked", "detect_only", "detect_only_reason"},
     "ml": {"score", "band", "model", "mode", "extractor", "engine_verdict"}}

``file`` is the object the verdict is about (AV events and AV verdicts forwarded as detections: the detected file
and its hash). For a behavioural detection the hash is the process image's (agent ``sensor_wire`` D15), so it goes
in ``process.sha256`` and ``file`` is the target the process acted on (``target_kind=file``), when there is one.
"""

import re
from typing import Any

from openedr.alerts import GUID_RE, SHA256_RE
from openedr.models import Alert

TEXT_LIMIT = 1024
TOKEN_RE = re.compile(r"[A-Za-z0-9._:/+@-]{1,160}")
_TRUE = {"true", "sim", "1", "yes"}
_FALSE = {"false", "nao", "não", "0", "no"}
# Contract K6 (``ml``) and the Windows PE ML row (agent CONTRATO_BACKEND_v1 §7.6: ml_band, engine_verdict).
ML_MODES = {"off", "report", "alert", "block"}
ML_BANDS = {"block", "alert", "below"}
ENGINE_VERDICTS = {"allowed", "blocked", "unavailable"}


def _text(value: Any, limit: int = TEXT_LIMIT) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:limit] if text else None


def _token(value: Any) -> str | None:
    """An identifier-like value whole, or nothing: clipping would export a different identifier."""
    text = value.strip() if isinstance(value, str) else ""
    return text if TOKEN_RE.fullmatch(text) else None


def _uint(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value < 2**63 else None
    text = _text(value, 20)
    return int(text) if text and text.isdigit() else None


def _guid(value: Any) -> str | None:
    text = _text(value, 64)
    return text if text and GUID_RE.fullmatch(text) else None


def _sha256(value: Any) -> str | None:
    text = _text(value, 64)
    return text.lower() if text and SHA256_RE.fullmatch(text) else None


def _flag(value: Any) -> bool | None:
    text = (_text(value, 8) or "").lower()
    return True if text in _TRUE else False if text in _FALSE else None


def _score(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            return None
    if isinstance(value, int | float) and 0 <= value <= 1:
        return float(value)
    return None


def _pick(value: Any, allowed: set[str]) -> str | None:
    text = (_text(value, 32) or "").lower()
    return text if text in allowed else None


def _compact(values: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None and v != {}}


def _ml(summary: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    """K6 block (``summary.ml``) first, then the flat ``ml_*`` columns of the Windows PE ML row (kept in ``raw``)."""
    block = summary.get("ml") if isinstance(summary.get("ml"), dict) else {}
    return _compact(
        {
            "score": _score(block.get("score")) if "score" in block else _score(raw.get("ml_score")),
            "band": _pick(raw.get("ml_band"), ML_BANDS),
            "model": _token(block.get("model")) or _token(raw.get("ml_model")),
            "mode": _pick(block.get("mode"), ML_MODES) or _pick(raw.get("ml_mode"), ML_MODES),
            "extractor": _token(block.get("extractor")) or _token(raw.get("ml_extractor")),
            "engine_verdict": _pick(raw.get("engine_verdict"), ENGINE_VERDICTS),
        }
    )


def detection_view(alert: Alert) -> dict[str, Any]:
    summary = alert.summary if isinstance(alert.summary, dict) else {}
    raw = alert.raw if isinstance(alert.raw, dict) else {}
    ctx = summary.get("context") if isinstance(summary.get("context"), dict) else {}
    me = ctx.get("process") if isinstance(ctx.get("process"), dict) else {}
    up = ctx.get("parent") if isinstance(ctx.get("parent"), dict) else {}
    who = ctx.get("user") if isinstance(ctx.get("user"), dict) else {}
    # The verdict is about a file: AV events, and AV verdicts the sensor forwards as detections (``threat_name``).
    file_verdict = alert.source == "av" or "threat_name" in summary
    sha256 = _sha256(summary.get("sha256"))
    target_is_file = (_text(summary.get("target_kind"), 16) or "").lower() == "file"

    process = _compact(
        {
            "pid": _uint(summary.get("pid")) if _uint(summary.get("pid")) is not None else _uint(me.get("pid")),
            "ppid": _uint(summary.get("ppid")) if _uint(summary.get("ppid")) is not None else _uint(me.get("ppid")),
            "guid": _guid(summary.get("process_guid")) or _guid(me.get("guid")),
            "path": _text(summary.get("exe")) or _text(me.get("exe")),
            "cmdline": _text(summary.get("cmdline")) or _text(me.get("cmdline")),
            "user": _text(summary.get("user"), 184) or _text(who.get("user"), 184),
            "uid": _token(who.get("uid")) or _token(who.get("user_sid")),
            "start": _uint(me.get("start")),
            "sha256": None if file_verdict else sha256,
        }
    )
    parent = _compact(
        {
            "pid": _uint(up.get("pid")),
            "guid": _guid(summary.get("parent_guid")) or _guid(up.get("guid")),
            "path": _text(summary.get("parent_exe")) or _text(up.get("exe")),
            "cmdline": _text(summary.get("parent_cmdline")) or _text(up.get("cmdline")),
        }
    )
    if file_verdict:
        file = _compact({"path": _text(summary.get("path")) or _text(summary.get("target_path")), "sha256": sha256})
    else:
        file = _compact({"path": _text(summary.get("target_path")) if target_is_file else None})
    threat = _compact(
        {
            "name": _text(summary.get("threat_name"), 200),
            "type": _token(summary.get("threat_type")),
            "source": _token(summary.get("threat_source")),
            "rule_id": _token(summary.get("rule_id")),
            "reputation_score": _uint(summary.get("reputation_score")),
            "reputation_origin": _token(summary.get("reputation_origin")),
            "engine_generation": _token(summary.get("engine_generation")),
            "scan_type": _token(summary.get("scan_type")),
            "blocked": _flag(summary.get("blocked")),
            "detect_only": _flag(summary.get("detect_only")),
            "detect_only_reason": _token(summary.get("detect_only_reason")),
        }
    )
    return _compact({"process": process, "parent": parent, "file": file, "threat": threat, "ml": _ml(summary, raw)})
