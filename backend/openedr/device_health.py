"""Device health in four states (good, warning, bad, unknown).

Derived at read time from the device's presence (``last_seen_at``) and from the last
``computerStatus`` the agent sent (``status_snapshot``: crate 14 writes ``<sensorHealth>``,
``<logSources>``, ``<policy>``, ``<datafeed>``, ``<update>``, ``<responder>``, ``<integrity>``, ``<services>`` and
``<crashes>``;
every attribute arrives as a string, see ``gateway/status_xml.py``). Nothing is stored: presence changes with the clock.
The ``clock`` check reads ``platformClock``, the gateway's own measurement of the host clock (``<meta timestamp>``
against the moment the status arrived).

Two implementations of the same rules live here and must agree (tests/test_device_health.py
checks that they do on every case):
- :func:`evaluate` gives the per-check breakdown for the rows on screen;
- :func:`state_expr` is the overall state as a SQL expression, so the list can be filtered,
  faceted and counted in PostgreSQL without loading every device.

Overall state: a device that is not ``active`` is ``unknown`` (not evaluated); otherwise the
worst check wins, in the order bad > warning > unknown > good. Checks in state ``off`` (a
feature the agent does not report, e.g. log sources disabled in its config) never count.
"""

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import (
    BigInteger,
    ColumnElement,
    and_,
    case,
    cast,
    exists,
    func,
    literal,
    literal_column,
    not_,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH
from sqlalchemy.orm import Session

from openedr import av_content
from openedr.actions import ISOLATION_MISMATCH, isolation_disagrees
from openedr.gateway.status_xml import (
    ANTI_TAMPER_MODES,
    ANTI_TAMPER_STATES,
    FIM_COUNTERS,
    INTEGRITY_ERRORS,
    INTEGRITY_STATES,
    ISOLATION_STATES,
    RESPONDER_MODES,
    RESPONDER_STATES,
    SELF_HEAL_RESULTS,
    parse_fim,
    parse_isolation,
)
from openedr.loss_window import GROUPS as LOSS_GROUPS
from openedr.models import AvContentPack, Device, DevicePolicy, DeviceState, PolicyChunk, ReleaseRing, UpdateCatalog
from openedr.timeutil import iso, to_utc

GOOD, WARNING, BAD, UNKNOWN = "good", "warning", "bad", "unknown"
STATES = (GOOD, WARNING, BAD, UNKNOWN)
# Check states: OK and OFF never degrade the device.
OK, OFF = "ok", "off"
_RANK = {BAD: 3, WARNING: 2, UNKNOWN: 1, OK: 0, OFF: 0}
# Sort order of the overall state (worst first).
STATE_RANK = {BAD: 0, WARNING: 1, UNKNOWN: 2, GOOD: 3}

# Thresholds. The agent reports status every 900 s by default (`intervals.status_secs`).
OFFLINE_BAD_AFTER = timedelta(hours=24)
STATUS_STALE_AFTER = timedelta(hours=2)
JOURNAL_BACKLOG_WARN = 100  # alerts waiting in the agent's journal for an acknowledgement
PENDING_BATCHES_WARN = 50  # telemetry batches queued on the host (agents that do not report the age)
# Age of the oldest batch still queued on the host (``oldestPendingAgeSecs``): how far behind the console is.
# Preferred over the batch count when reported: a batch holds 1 to 2000 rows, and an agent catching up seals
# fewer, larger batches, so the count alone says little about the delay.
BACKLOG_AGE_WARN_S = 15 * 60
SENSOR_STATES = ("connected", "disconnected", "never_connected")
_DIGITS = re.compile(r"[0-9]{1,18}")


SILENCED_SERVER = "server"  # silence.SERVER (not imported: silence imports the alerts, health must stay light)


def is_silenced(device: Device) -> bool:
    """The job raised SENSOR-SILENCED and the device has not been heard from since (a status, a feed or any
    authenticated request moves ``last_seen_at`` past ``silenced_since`` and ends it at once, before the job
    clears the columns)."""
    return (
        device.silenced_since is not None
        and device.last_seen_at is not None
        and to_utc(device.last_seen_at) <= to_utc(device.silenced_since)
    )


def silenced_expr() -> ColumnElement[bool]:
    """SQL twin of :func:`is_silenced`."""
    return and_(
        Device.silenced_since.isnot(None),
        Device.last_seen_at.isnot(None),
        Device.last_seen_at <= Device.silenced_since,
    )


@dataclass
class Check:
    key: str
    state: str
    codes: list[str]
    metrics: dict[str, Any] = field(default_factory=dict)

    def view(self) -> dict[str, Any]:
        return {"key": self.key, "state": self.state, "codes": self.codes, "metrics": self.metrics}


@dataclass
class Health:
    state: str
    checks: list[Check]

    @property
    def reasons(self) -> list[str]:
        """Codes of the checks that degrade the device, worst first."""
        bad = sorted((c for c in self.checks if c.state in (BAD, WARNING, UNKNOWN)), key=lambda c: -_RANK[c.state])
        return list(dict.fromkeys(code for c in bad for code in c.codes if code != "no_data"))

    def summary(self) -> dict[str, Any]:
        return {"state": self.state, "reasons": self.reasons}

    def view(self, evaluated_at: datetime) -> dict[str, Any]:
        return {**self.summary(), "checks": [c.view() for c in self.checks], "evaluated_at": iso(evaluated_at)}


def _num(value: Any) -> int:
    """Attribute value as a non-negative integer; anything else (absent, garbage) is 0."""
    text = str(value) if value is not None else ""
    return int(text) if _DIGITS.fullmatch(text) else 0


def _flag(value: Any) -> bool:
    return str(value) == "true"


def _check(key: str, issues: list[tuple[str, str]], ok_code: str, metrics: dict[str, Any]) -> Check:
    if not issues:
        return Check(key, OK, [ok_code], metrics)
    worst = max(issues, key=lambda i: _RANK[i[0]])[0]
    return Check(key, worst, [code for _, code in issues], metrics)


def evaluate(
    device: Device,
    now: datetime,
    presence_timeout_s: int,
    *,
    fim_expected: bool = False,
    feeds_published: "frozenset[str] | PublishedContent" = frozenset(),
) -> Health:
    """``fim_expected``: the device's manifest carries a ``fim`` chunk with ``enabled=true`` (fim_expected_ids).
    ``feeds_published``: o conteúdo que esta plataforma publica (:func:`published_feeds`; um ``frozenset`` = só
    as vagas de feeds); o mesmo valor vai para :func:`state_expr`, e os dois lados julgam ``av_content`` igual."""
    checks: list[Check] = []
    last_seen = to_utc(device.last_seen_at) if device.last_seen_at else None
    last_status = to_utc(device.last_status_at) if device.last_status_at else None
    active = device.state == DeviceState.ACTIVE.value

    # Presence.
    if not active:
        checks.append(Check("presence", UNKNOWN, ["not_active"], {"device_state": device.state}))
    elif last_seen is None:
        checks.append(Check("presence", UNKNOWN, ["never_seen"]))
    else:
        age = (now - last_seen).total_seconds()
        metrics = {"last_seen_at": iso(last_seen), "seconds_since": max(0, int(age))}
        if is_silenced(device) and now - last_seen <= OFFLINE_BAD_AFTER:
            # Sensor silenced (openedr/silence.py): past the device's threshold, not the 24 h of offline_long.
            metrics.update(silenced_since=iso(device.silenced_since), silenced_kind=device.silenced_kind)
            state = BAD if device.silenced_kind == SILENCED_SERVER else WARNING
            checks.append(Check("presence", state, ["silenced"], metrics))
        elif age <= presence_timeout_s:
            checks.append(Check("presence", OK, ["online"], metrics))
        elif now - last_seen <= OFFLINE_BAD_AFTER:
            checks.append(Check("presence", WARNING, ["offline"], metrics))
        else:
            checks.append(Check("presence", BAD, ["offline_long"], metrics))

    # The last computerStatus.
    snap = device.status_snapshot or {}
    if last_status is None:
        checks.append(Check("status", UNKNOWN, ["status_missing"]))
        for key in ("sensor", "log_sources", "datafeed", "policy"):
            checks.append(Check(key, UNKNOWN, ["no_data"]))
    else:
        stale = now - last_status > STATUS_STALE_AFTER
        checks.append(
            Check(
                "status",
                WARNING if stale else OK,
                ["status_stale" if stale else "status_recent"],
                {"last_status_at": iso(last_status), "agent_time": snap.get("timestamp") or None},
            )
        )
        checks += [_sensor(snap, device.os), _log_sources(snap), _datafeed(snap), _policy(snap, device.os)]
    checks.append(update_check(device))  # Onda 4 (UPD): agent contract §8.6
    checks.append(av_content_check(device, feeds_published))  # antimalware content channels installed (K3)
    checks.append(responder_check(device))  # agent contract §13.3 (sensor-responder)
    checks.append(integrity_check(device))  # agent contract §14.2 (W4.1a)
    checks.append(services_check(device))  # agent contract §14.2 (W4.1b)
    checks.append(self_heal_check(device))  # agent K5 (T6.1): docs/contratos/autorreparo-autoprotecao.md §1.4
    checks.append(anti_tamper_check(device))  # agent K5 (T6.2): §2.2
    checks.append(tls_pins_check(device))  # agent contract §17.4 (informational: never degrades the device)
    checks.append(crashes_check(device))  # agent docs/contratos/crash-reporting.md (panics of earlier runs)
    checks.append(clock_check(device))  # Windows e2e: a host clock the agent's signed-action checks refuse
    # Políticas de controle (docs/features/politicas-de-controle.md §3), Windows e Linux.
    checks.append(device_control_check(device))
    checks.append(firewall_check(device))
    checks.append(disk_encryption_check(device))
    checks.append(network_block_check(device))  # bloqueio de rede (contrato do agente bloqueio-rede.md §3)
    if device.os == "windows":
        checks.append(windows_runtime_check(device))
        checks.append(isolation_check(device))
        checks.append(fim_check(device, fim_expected))

    if not active:
        state = UNKNOWN
    else:
        worst = max((_RANK[c.state] for c in checks), default=0)
        state = {3: BAD, 2: WARNING, 1: UNKNOWN}.get(worst, GOOD)
    return Health(state, checks)


def windows_runtime_check(device: Device) -> Check:
    """Crate 23: runtime evidence only; it never asserts AV/kernel coverage.

    Freshness of the received status is handled by the existing status/presence checks.
    The agent itself expires local evidence before producing this extension.
    """
    if device.os != "windows" or device.last_status_at is None:
        return Check("windows_runtime", OFF, ["windows_runtime_unreported"])
    raw = (device.status_snapshot or {}).get("health")
    if raw is None:
        return Check("windows_runtime", OFF, ["windows_runtime_unreported"])
    if not isinstance(raw, dict) or raw.get("schema") != "1" or raw.get("coverage") != "runtime":
        return Check("windows_runtime", UNKNOWN, ["windows_runtime_invalid"])
    reported = raw.get("state")
    state = {"good": OK, "suspicious": WARNING, "bad": BAD}.get(reported) if isinstance(reported, str) else None
    # at=0 is used by the agent for a report not available yet; state=bad still wins.
    if state is None or (state != BAD and _num(raw.get("at")) == 0):
        return Check("windows_runtime", UNKNOWN, ["windows_runtime_invalid"])
    code = {OK: "windows_runtime_ok", WARNING: "windows_runtime_degraded", BAD: "windows_runtime_failed"}[state]
    return Check("windows_runtime", state, [code], {"coverage": "runtime", "runtimeCheckedAt": _num(raw.get("at"))})


# Windows ``<isolation>`` (gateway/status_xml.py ``parse_isolation``): requested vs enforced. ``isolated`` is only
# reported when a backend confirmed it, so the console's ``isolation_state`` (the confirmed request) is checked
# against the enforcement here: asked and not enforced, or a rejoin that left a layer blocking, is bad; a degraded
# layer (WFP lease renewal failed, the persistent firewall holds) is a warning.
ISOLATION_BAD = {"not_enforced": "isolation_not_enforced", "release_pending": "isolation_release_pending"}


def isolation_check(device: Device) -> Check:
    if device.os != "windows" or device.last_status_at is None:
        return Check("isolation", OFF, ["isolation_unreported"])
    raw = (device.status_snapshot or {}).get("isolation")
    rep = parse_isolation(raw)
    if rep.state is None:
        return Check("isolation", OFF, ["isolation_unreported"])
    metrics: dict[str, Any] = {
        "isolationState": rep.state,
        "isolationRequested": rep.requested,
        "isolationEnforced": rep.enforced,
        "isolationBackend": rep.backend,
        "isolationLayer": rep.layer,
        "isolationWfpUser": rep.wfp_user,
        "isolationDegraded": rep.degraded,
        "isolationWfp": rep.wfp,
        "isolationExpiresAt": rep.expires_at,
        "isolationLeaseExpiresAt": rep.lease_expires_at,
        "isolationLastChange": rep.last_change,
        "isolationError": rep.error,
    }
    metrics["isolationPlatformState"] = device.isolation_state
    metrics["isolationSeq"] = rep.seq
    metrics["isolationPolicyRejected"] = rep.policy_rejected
    reports = _num(((device.status_snapshot or {}).get(ISOLATION_MISMATCH) or {}).get("count"))
    metrics["isolationMismatchReports"] = reports
    # The console's confirmed state and the agent's request disagree (an agent that lost its state, a rejoin
    # the platform never confirmed, or the reverse) in at least two consecutive reports and still now: bad
    # until an action or the agent reconciles them. One report is the normal ack -> next-status window.
    if reports >= 2 and isolation_disagrees(device.isolation_state, rep.requested):
        return Check("isolation", BAD, ["isolation_mismatch"], metrics)
    if rep.state in ISOLATION_BAD:
        return Check("isolation", BAD, [ISOLATION_BAD[rep.state]], metrics)
    if rep.state == "isolated" and rep.degraded:
        return Check("isolation", WARNING, ["isolation_degraded"], metrics)
    return Check("isolation", OK, ["isolation_enforced" if rep.state == "isolated" else "isolation_off"], metrics)


# Windows Server ``<fim>`` (gateway/status_xml.py ``parse_fim``, agent crate 24). Off when not reported, disabled
# by policy or not applicable (FIM is server-only: workstations report ``not_applicable``). A failed source
# (``degraded``) or a backlog of records not yet uploaded is a warning; ``error`` (nothing monitors) is bad.
FIM_PENDING_WARN = 10_000


def fim_check(device: Device, expected: bool = False) -> Check:
    """``expected``: a server whose signed manifest enables FIM. Then not running it is a warning, never "off":
    the agent says not_applicable/disabled (or nothing) while the platform thinks the server is monitored."""
    if device.os != "windows" or device.last_status_at is None:
        return Check("fim", OFF, ["fim_unreported"])
    rep = parse_fim((device.status_snapshot or {}).get("fim"))
    mismatch = expected and device.is_server is True
    if rep.state is None:
        if mismatch:
            return Check("fim", WARNING, ["fim_policy_not_applied"])
        return Check("fim", OFF, ["fim_unreported"])
    metrics: dict[str, Any] = {
        "fimState": rep.state,
        "fimSources": list(rep.sources) if rep.sources is not None else None,
        "fimLastEventAt": rep.last_event_at,
        "fimLastError": rep.last_error,
        **{f"fim{attr[0].upper()}{attr[1:]}": rep.counters[key] for attr, key in FIM_COUNTERS if key in rep.counters},
    }
    if rep.state in ("not_applicable", "disabled"):
        if mismatch:
            return Check("fim", WARNING, ["fim_policy_not_applied"], metrics)
        return Check("fim", OFF, ["fim_not_applicable" if rep.state == "not_applicable" else "fim_disabled"], metrics)
    if rep.state == "error":
        # product_type_unknown: the agent could not read its product type and no longer guesses "workstation".
        code = "fim_product_type_unknown" if rep.last_error == "product_type_unknown" else "fim_error"
        return Check("fim", BAD, [code], metrics)
    issues: list[tuple[str, str]] = []
    if rep.state == "degraded":
        issues.append((WARNING, "fim_degraded"))
    if rep.counters.get("pending", 0) >= FIM_PENDING_WARN:
        issues.append((WARNING, "fim_upload_backlog"))
    return _check("fim", issues, "fim_starting" if rep.state == "starting" else "fim_active", metrics)


def fim_expected_expr() -> ColumnElement[bool]:
    """The device's manifest (signed or pending) carries a ``fim`` chunk whose content says ``enabled: true``.
    Correlated to ``Device.id``; the chunk content is the canonical JSON the compiler stored.

    The manifest's sha256 is extracted as TEXT (``#>> '{}'``) so the join is an equality on
    ``policy_chunk.sha256`` (its primary key). The content is cast to JSONB only inside ``CASE WHEN
    kind = 'fim'``: CASE fixes the evaluation order, so a non-JSON chunk of another kind can never make the
    cast (and with it the whole device list) fail, whatever plan the planner picks."""
    fim_sha = func.jsonb_path_query_first(DevicePolicy.chunks, cast('$[*] ? (@.kind == "fim").sha256', JSONPATH)).op(
        "#>>"
    )(literal_column("'{}'::text[]"))
    enabled = case(
        (PolicyChunk.kind == "fim", cast(func.convert_from(PolicyChunk.content, "UTF8"), JSONB)["enabled"].astext),
        else_=None,
    )
    return exists(
        select(1)
        .select_from(DevicePolicy)
        .join(PolicyChunk, PolicyChunk.sha256 == fim_sha)
        .where(DevicePolicy.device_id == Device.id, PolicyChunk.kind == "fim", enabled == "true")
    )


def fim_expected_ids(db: Session, device_ids: list[uuid.UUID]) -> set[uuid.UUID]:
    if not device_ids:
        return set()
    rows = db.execute(select(Device.id).where(Device.id.in_(device_ids), fim_expected_expr())).scalars()
    return set(rows)


def _window(snap: dict[str, Any]) -> dict[str, Any]:
    """``sensorWindow`` (gateway, contract §12.2): the sensor's drops since the previous status. Absent (a
    status stored before the window existed) = no drop in the window."""
    win = snap.get("sensorWindow")
    return win if isinstance(win, dict) else {}


def sensor_degraded(snap: dict[str, Any]) -> dict[str, Any] | None:
    """Agent contract §14.2 ``<sensorMode state="degraded">``: the host runs without the eBPF sensor on purpose
    (installed with ``--allow-degraded``); the metrics to show, None in the normal mode."""
    mode = snap.get("sensorMode")
    if not isinstance(mode, dict) or mode.get("state") != "degraded":
        return None
    reasons = mode.get("reasons")
    return {
        "sensorModeReasons": [r for r in reasons.split(",") if r] if isinstance(reasons, str) else [],
        "sensorModeSince": _num(mode.get("since")) or None,
    }


def _sensor(snap: dict[str, Any], os_name: str | None = None) -> Check:
    degraded = sensor_degraded(snap)
    if degraded is not None:
        # Not a sensor that went down: whatever <sensorHealth> says (absent, never_connected), it is off by design.
        return Check("sensor", WARNING, ["sensor_degraded"], degraded)
    sh = snap.get("sensorHealth")
    if not isinstance(sh, dict):
        if os_name == "windows":
            # The Windows agent has no eBPF sensor and sends no <sensorHealth> (yet): not applicable, never a warning.
            return Check("sensor", OFF, ["sensor_not_applicable"])
        # crate 14 omits <sensorHealth> when the eBPF integration is disabled in agentd's config.
        return Check("sensor", WARNING, ["sensor_off"])
    metrics: dict[str, Any] = {
        k: _num(sh.get(k))
        for k in (
            "programsLoaded",
            "programsAttached",
            "lostSamples",
            "decodeErrors",
            "rulesLoaded",
            "uptimeSeconds",
            "alertsReceived",
            "alertsPendingInJournal",
            "exportDropped",
            "alertsDropped",
            "alertsDroppedHigh",
            "eventsDroppedRate",
            "eventsDroppedQueue",
            "eventsDroppedDisconnected",
        )
    }
    win = _window(snap)
    split = _flag(win.get("split"))
    window = {
        "windowAlertsDropped": _num(win.get("alertsDropped")),
        "windowAlertsDroppedHigh": _num(win.get("alertsDroppedHigh")),
        "windowEventsDropped": _num(win.get("eventsDropped")),
        "windowExportDropped": _num(win.get("exportDropped")),
        "windowLostSamples": _num(win.get("lostSamples")),
    }
    metrics.update(window)
    # Agent contract telemetria-perdas §4: what <telemetryLoss> added since the previous status (loss_window).
    lw = snap.get("lossWindow") if isinstance(snap.get("lossWindow"), dict) else {}
    loss = {f"window{k[0].upper()}{k[1:]}": _num(lw.get(k)) for k in LOSS_GROUPS}
    metrics.update(loss)
    metrics["windowSince"] = str(win.get("since") or "") or None
    metrics["sensorRestarted"] = _flag(win.get("restarted"))
    metrics["state"] = str(sh.get("state", ""))
    state = metrics["state"]
    if state in ("disconnected", "never_connected"):
        return Check("sensor", BAD, [f"sensor_{state}"], metrics)
    if state != "connected":
        return Check("sensor", UNKNOWN, ["sensor_state_unknown"], metrics)
    issues: list[tuple[str, str]] = []
    if metrics["programsAttached"] == 0:
        issues.append((WARNING, "sensor_no_programs"))
    # Contract §12.2: judged per window (since the previous status), never on the lifetime counters.
    if split and window["windowAlertsDropped"] > 0:
        issues.append((BAD, "sensor_alerts_dropped"))
    if split and window["windowEventsDropped"] > 0:
        issues.append((WARNING, "sensor_events_dropped"))
    if window["windowLostSamples"] > 0 or (not split and window["windowExportDropped"] > 0):
        issues.append((WARNING, "sensor_data_lost"))
    if metrics["alertsPendingInJournal"] >= JOURNAL_BACKLOG_WARN:
        issues.append((WARNING, "sensor_alert_backlog"))
    # §6.2: events that never reached the detection engine are bad; the rest is attention.
    if loss["windowEngineDropped"] > 0:
        issues.append((BAD, "sensor_engine_dropped"))
    if loss["windowProcessLost"] > 0:
        issues.append((WARNING, "sensor_process_events_lost"))
    if loss["windowOriginLimited"] > 0:
        issues.append((WARNING, "sensor_origin_limited"))
    if loss["windowTelemetryCut"] > 0:
        issues.append((WARNING, "sensor_telemetry_cut"))
    if loss["windowGapsEvicted"] > 0:
        issues.append((WARNING, "sensor_loss_unrecorded"))
    return _check("sensor", issues, "sensor_connected", metrics)


def _log_sources(snap: dict[str, Any]) -> Check:
    ls = snap.get("logSources")
    if not isinstance(ls, dict):
        return Check("log_sources", OFF, ["log_sources_off"])
    keys = ("sources", "active", "missing", "disabled", "linesRead", "eventsEmitted", "dropped", "parseErrors")
    metrics = {k: _num(ls.get(k)) for k in keys}
    # §12.3: ``dropped`` is a lifetime counter; the gateway keeps what each status added (log_sources_window).
    lw = snap.get("logSourcesWindow") if isinstance(snap.get("logSourcesWindow"), dict) else {}
    metrics["windowDropped"] = _num(lw.get("dropped"))
    if metrics["sources"] == 0:
        return Check("log_sources", OFF, ["log_sources_off"], metrics)
    # Contract §12.3: a file this distribution does not have (missing) or a source turned off (disabled)
    # is not a failure; an older agent sends neither (both 0).
    metrics["inactive"] = max(0, metrics["sources"] - metrics["active"] - metrics["missing"] - metrics["disabled"])
    issues: list[tuple[str, str]] = []
    if metrics["inactive"] > 0:
        issues.append((WARNING, "log_sources_inactive"))
    # Judged per window (since the previous status), never on the lifetime counter: one burst at boot kept the
    # device yellow until the agentd restarted (lab, 2026-12-11).
    if metrics["windowDropped"] > 0:
        issues.append((WARNING, "log_sources_dropped"))
    return _check("log_sources", issues, "log_sources_ok", metrics)


def _datafeed(snap: dict[str, Any]) -> Check:
    df = snap.get("datafeed")
    if not isinstance(df, dict):
        return Check("datafeed", OFF, ["datafeed_unreported"])
    keys = (
        "dailyLimitBytes",
        "telemetryLimitBytes",
        "usedBytes",
        "pendingBatches",
        "bufferedRows",
        "droppedRows",
        # Agent contract telemetria-perdas §1: rows pruned from the local journal before the queue (lifetime, like
        # droppedRows); absent on older agents (0).
        "rowsLostPruned",
        # Agent contract (telemetria-perdas §1): lifetime counters of the on-disk queue; absent on older agents (0).
        "queueLostBatches",
        "queueLostItems",
        "queueDropsTtl",
        "queueDropsQuota",
        "queueDropsCorrupt",
        "queueDropsTooLarge",
        # Backlog size and age (absent on older agents: 0)
        "pendingItems",
        "pendingBytes",
        "oldestPendingAgeSecs",
        "highPriorityBatches",
        "dispatchConcurrency",
    )
    metrics: dict[str, Any] = {k: _num(df.get(k)) for k in keys}
    metrics["catchUp"] = _flag(df.get("catchUp"))
    metrics["enabled"] = _flag(df.get("enabled"))
    metrics["dailyDataLimitExceeded"] = _flag(df.get("dailyDataLimitExceeded"))
    issues: list[tuple[str, str]] = []
    if not metrics["enabled"]:
        issues.append((WARNING, "datafeed_disabled"))
    if metrics["dailyDataLimitExceeded"]:
        issues.append((WARNING, "datafeed_quota_exceeded"))
    if metrics["droppedRows"] > 0:
        issues.append((WARNING, "datafeed_dropped"))
    if metrics["rowsLostPruned"] > 0:
        issues.append((WARNING, "datafeed_pruned"))
    # Batches that left the queue without the server's ack (quota + TTL + corruption): lost telemetry, distinct
    # from droppedRows (rows that never entered the queue).
    if metrics["queueLostBatches"] > 0:
        issues.append((WARNING, "datafeed_queue_lost"))
    if _backlog_warn(df, metrics):
        issues.append((WARNING, "datafeed_backlog"))
    return _check("datafeed", issues, "datafeed_ok", metrics)


def _backlog_warn(df: dict[str, Any], metrics: dict[str, Any]) -> bool:
    """The age of the oldest queued batch when the agent reports it; the batch count otherwise."""
    if "oldestPendingAgeSecs" in df:
        return metrics["oldestPendingAgeSecs"] >= BACKLOG_AGE_WARN_S
    return metrics["pendingBatches"] >= PENDING_BATCHES_WARN


def _kinds(value: Any) -> list[str]:
    """A comma-separated list of chunk kinds (``chunkKinds``, ``enforcedKinds``, ``storedKinds``)."""
    return [k for k in (part.strip() for part in str(value or "").split(",")) if k]


def policy_enforcement(snap: dict[str, Any], os_name: str | None) -> dict[str, list[str]] | None:
    """What the agent says it IMPOSES of the policy it applied. None = everything it applied is imposed (agentd:
    Linux never sends ``enforcedKinds``). The Windows agent sends ``<policy enforcedKinds="" storedKinds="...">``:
    its ``revApplied`` means "verified and persisted", not "imposed", so a Windows device that does not send the
    attribute (an older build) imposes nothing. Any agent that sends ``enforcedKinds`` is read the same way."""
    pol = snap.get("policy")
    pol = pol if isinstance(pol, dict) else {}
    if "enforcedKinds" not in pol and os_name != "windows":
        return None
    return {"enforced": _kinds(pol.get("enforcedKinds")), "stored": _kinds(pol.get("storedKinds"))}


def _policy(snap: dict[str, Any], os_name: str | None = None) -> Check:
    pol = snap.get("policy")
    if not isinstance(pol, dict):
        return Check("policy", OFF, ["policy_unreported"])
    metrics: dict[str, Any] = {
        "revApplied": str(pol.get("revApplied", "")) or None,
        "revAvailable": str(pol.get("revAvailable", "")) or None,
        "lastCheck": _num(pol.get("lastCheck")) or None,
        "rollbacks": _num(pol.get("rollbacks")),
        "hasError": _flag(pol.get("hasError")),
    }
    if metrics["hasError"]:
        return Check("policy", BAD, ["policy_error"], metrics)
    if not metrics["revApplied"]:
        return Check("policy", OFF, ["policy_none_applied"], metrics)
    enforcement = policy_enforcement(snap, os_name)
    if enforcement is not None:
        metrics.update({"enforcedKinds": enforcement["enforced"], "storedKinds": enforcement["stored"]})
        not_enforced = [k for k in enforcement["stored"] if k not in enforcement["enforced"]]
        if not enforcement["enforced"] or not_enforced:
            # Received and verified, not imposed on this system: informative (never degrades the device, so the
            # SQL twin needs no rule), but never "applied".
            return Check("policy", OFF, ["policy_not_enforced"], {**metrics, "notEnforcedKinds": not_enforced})
    return Check("policy", OK, ["policy_applied"], metrics)


# ------------------------------------------------------------------------------ update (Onda 4, UPD)
# Agent contract §8.6: the ``<update>`` element; thresholds of the reference (F12 §6: download credit 72,
# -18 per ordinary failure = bad after 4, a failure without connection costing 1 = 72 h; install credit 3).
# The reference point is the last status the platform received (``last_status_at``), not the clock, so a
# host that is only offline shows in "presence", not here.
UPDATE_FIRST_CHECK_WITHIN = timedelta(hours=2)
UPDATE_SUCCESS_BAD_AFTER = timedelta(hours=72)
UPDATE_FAIL_STREAK_BAD = 4
UPDATE_INSTALL_FAIL_STREAK_BAD = 3
PRODUCT_MODES = ("auto", "scheduled", "paused")


def update_check(device: Device) -> Check:
    """The ``update`` check of :func:`evaluate` (also what ``routes_devices`` shows on the update card)."""
    if device.last_status_at is None:
        return Check("update", UNKNOWN, ["no_data"])
    return _update(device.status_snapshot or {}, device, to_utc(device.last_status_at))


def _update(snap: dict[str, Any], device: Device, last_status: datetime) -> Check:
    up = snap.get("update")
    if not isinstance(up, dict):
        return Check("update", OFF, ["update_unreported"])  # agent before contract §8.6
    enrolled = to_utc(device.enrolled_at) if device.enrolled_at else last_status
    since_enrolled = last_status - enrolled
    last_check = _num(up.get("lastCheck"))
    metrics: dict[str, Any] = {"lastCheck": last_check or None, "lastResult": str(up.get("lastResult", "")) or None}
    if last_check == 0:
        if since_enrolled > UPDATE_FIRST_CHECK_WITHIN:
            return Check("update", BAD, ["update_never_checked"], metrics)
        return Check("update", OK, ["update_first_check_pending"], metrics)
    issues: list[tuple[str, str]] = []
    if "failStreak" in up:  # an agent with the health attributes (Onda 4)
        last_success = _num(up.get("lastSuccess"))
        fail_streak, install_streak = _num(up.get("failStreak")), _num(up.get("installFailStreak"))
        mode = str(up.get("productMode", ""))
        metrics.update(
            {
                "lastSuccess": last_success or None,
                "failStreak": fail_streak,
                "installFailStreak": install_streak,
                "productMode": mode if mode in PRODUCT_MODES else None,
            }
        )
        if last_success > 0:
            if int(last_status.timestamp()) - last_success > UPDATE_SUCCESS_BAD_AFTER.total_seconds():
                issues.append((BAD, "update_stale"))
        elif since_enrolled > UPDATE_SUCCESS_BAD_AFTER:
            issues.append((BAD, "update_never_succeeded"))
        if fail_streak >= UPDATE_FAIL_STREAK_BAD:
            issues.append((BAD, "update_failing"))
        elif fail_streak > 0:
            issues.append((WARNING, "update_failures"))
        if install_streak >= UPDATE_INSTALL_FAIL_STREAK_BAD:
            issues.append((BAD, "update_install_failing"))
    return _check("update", issues, "update_ok", metrics)


# ------------------------------------------------------------------------------ antimalware content (K3)
# The Linux agent reports every installed content slot in ``<update content="slot:seq,...">`` (a slot that is not
# installed is simply absent; the authored slots keep the legacy names ``signatures``/``hashes``). A Linux device
# without the open-feeds slots this platform publishes runs on the ~two dozen authored rules only: the
# DTNTESTAV01 incident (2026-11-07/08) went unnoticed for days that way. Published and not installed is a
# warning; the platform publishing no feeds keeps the check ok.
#
# Windows: o agente de hoje manda ``content=""`` fixo, então fica fora do check. Entra quando declara a ABI do
# scanner (``<capabilities engineAbi="N">``), e quem declara se compromete a listar em ``<update content>`` as
# vagas instaladas (mesmo formato do Linux). Aí só se cobra o que o host PODE receber: uma vaga acompanhada
# (WINDOWS_SLOTS) que o catálogo Windows ativo do anel dele lista E cuja ABI mínima (av_content.CHANNEL_REQUIREMENTS;
# K3 a partir da 3) a ABI declarada atende. Um host ABI 3 nunca é cobrado por ``model-pe``; um Linux também não
# (o canal não é do alvo). O anel do host é o que ele diz ler (``<update ring>``), senão o padrão.
FEEDS_SLOTS = ("signatures-feeds", "hashes-feeds")
WINDOWS_SLOTS = (*FEEDS_SLOTS, "model-pe")
# Código do aviso por vaga faltando.
_MISSING_CODE = {
    "signatures-feeds": "av_feeds_missing",
    "hashes-feeds": "av_feeds_missing",
    "model-pe": "av_model_missing",
}


@dataclass(frozen=True)
class PublishedContent:
    """O que :func:`published_feeds` lê do banco para o check ``av_content`` (o mesmo valor vai para
    :func:`evaluate` e :func:`state_expr`): ``feeds``, as vagas de feeds publicadas (Linux); ``windows``, por anel,
    as vagas de WINDOWS_SLOTS que o catálogo Windows ativo daquele anel lista; ``rings`` e ``default_ring``,
    para resolver o anel que o host diz ler."""

    feeds: frozenset[str] = frozenset()
    windows: tuple[tuple[str, frozenset[str]], ...] = ()
    rings: frozenset[str] = frozenset()
    default_ring: str = "broad"


def _published(value: "frozenset[str] | PublishedContent") -> PublishedContent:
    return value if isinstance(value, PublishedContent) else PublishedContent(feeds=frozenset(value))


def published_feeds(db: Session) -> PublishedContent:
    """As vagas de feeds com ao menos um pacote ainda servido (não retirado) e, por anel, as vagas acompanhadas
    que o catálogo Windows ativo lista (agent_updates: ``agent:windows-x86_64:<anel>``)."""
    from openedr.agent_release import WINDOWS_TARGET

    feeds = frozenset(
        db.execute(
            select(AvContentPack.channel)
            .where(AvContentPack.channel.in_(FEEDS_SLOTS), AvContentPack.withdrawn_at.is_(None))
            .distinct()
        ).scalars()
    )
    prefix = f"agent:{WINDOWS_TARGET}:"
    windows: dict[str, frozenset[str]] = {}
    for scope, body in db.execute(
        select(UpdateCatalog.scope, UpdateCatalog.body).where(
            UpdateCatalog.active.is_(True), UpdateCatalog.scope.startswith(prefix)
        )
    ).all():
        try:
            packages = json.loads(bytes(body)).get("packages", [])
        except (ValueError, AttributeError):
            continue
        listed = {
            av_content.slot(p["name"].removeprefix("av-content-"))
            for p in packages
            if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"].startswith("av-content-")
        }
        windows[scope.removeprefix(prefix)] = frozenset(s for s in WINDOWS_SLOTS if s in listed)
    rings = list(db.execute(select(ReleaseRing.name, ReleaseRing.is_default).order_by(ReleaseRing.position)).all())
    default = next((n for n, d in rings if d), rings[-1][0] if rings else "broad")
    return PublishedContent(
        feeds=feeds,
        windows=tuple(sorted((r, s) for r, s in windows.items() if s)),
        rings=frozenset(n for n, _ in rings),
        default_ring=default,
    )


def _content_slots(value: Any) -> list[str] | None:
    """The slot names of ``<update content>``, or None when the attribute is absent (agent before K3)."""
    if not isinstance(value, str):
        return None
    return [part.partition(":")[0] for part in value.split(",") if part]


def windows_min_abi(slot: str) -> int:
    """A ABI do scanner Windows a partir da qual a vaga é entregue (K3: 3; requisito do canal, se maior)."""
    req = av_content.requirement(slot)
    return max(av_content.WINDOWS_K3_ABI, req.min_engine_abi if req is not None else 0)


def _reported_ring(up: dict[str, Any], pub: PublishedContent) -> str:
    raw = up.get("ring")
    return raw if isinstance(raw, str) and raw in pub.rings else pub.default_ring


def av_content_check(device: Device, feeds_published: "frozenset[str] | PublishedContent" = frozenset()) -> Check:
    pub = _published(feeds_published)
    if device.os not in ("linux", "windows") or device.last_status_at is None:
        return Check("av_content", OFF, ["av_content_unreported"])
    snap = device.status_snapshot or {}
    up = snap.get("update")
    slots = _content_slots(up.get("content")) if isinstance(up, dict) else None
    if slots is None or not isinstance(up, dict):
        return Check("av_content", OFF, ["av_content_unreported"])
    metrics: dict[str, Any] = {"contentSlots": sorted(set(slots))}
    if device.os == "linux":
        expected = [s for s in FEEDS_SLOTS if s in pub.feeds]
        metrics["feedsPublished"] = sorted(pub.feeds)
    else:
        abi = av_content.announced_engine_abi(snap)
        if abi is None:  # agente Windows que não declara a ABI (e manda content vazio)
            return Check("av_content", OFF, ["av_content_unreported"])
        ring = _reported_ring(up, pub)
        listed = dict(pub.windows).get(ring, frozenset())
        expected = [s for s in WINDOWS_SLOTS if s in listed and abi >= windows_min_abi(s)]
        metrics.update(engineAbi=abi, ring=ring, contentExpected=expected)
    missing = [s for s in expected if s not in slots]
    if missing:
        feeds_missing = [s for s in missing if s in FEEDS_SLOTS]
        if feeds_missing:
            metrics["feedsMissing"] = feeds_missing
        metrics["contentMissing"] = missing
        codes = sorted({_MISSING_CODE[s] for s in missing})
        return Check("av_content", WARNING, codes, metrics)
    return Check("av_content", OK, ["av_content_ok"], metrics)


def _slot_absent(slot: str) -> ColumnElement[bool]:
    content = Device.status_snapshot["update"]["content"].astext
    return func.coalesce(content.op("~")(f"(^|,){re.escape(slot)}:"), False).is_(False)


def av_content_warning_expr(feeds_published: "frozenset[str] | PublishedContent" = frozenset()) -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcome of :func:`av_content_check` (same ``feeds_published``)."""
    pub = _published(feeds_published)
    reported = and_(
        Device.last_status_at.isnot(None),
        _has("update"),
        # jsonb_typeof: a string ``content`` (a non-string is "absent", like _content_slots)
        func.jsonb_typeof(Device.status_snapshot["update"]["content"]).is_not_distinct_from("string"),
    )
    outcomes: list[ColumnElement[bool]] = []
    linux_missing = [_slot_absent(s) for s in FEEDS_SLOTS if s in pub.feeds]
    if linux_missing:
        outcomes.append(and_(Device.os == "linux", reported, or_(*linux_missing)))
    abi = av_content.announced_engine_abi_expr()
    raw_ring = Device.status_snapshot["update"]["ring"].astext
    ring = (
        case((raw_ring.in_(sorted(pub.rings)), raw_ring), else_=literal(pub.default_ring))
        if pub.rings
        else literal(pub.default_ring)
    )
    windows_missing = [
        and_(ring == name, abi >= windows_min_abi(s), _slot_absent(s))
        for name, listed in pub.windows
        for s in WINDOWS_SLOTS
        if s in listed
    ]
    if windows_missing:
        outcomes.append(and_(Device.os == "windows", reported, abi.isnot(None), or_(*windows_missing)))
    return or_(*outcomes) if outcomes else literal_column("false")


# ------------------------------------------------------------------------------ responder (contract §13)
# Agent contract §13.3: ``<responder state mode/>``. The response actions that touch the host (LiveTerminal,
# LiveQuery, file upload and download, RunCommands) run in the root service ``sensor-responder``; agentd never
# runs them in its place, so with the service unreachable they fail ("responder indisponível"), and with a
# ``binding_mismatch`` (the binding root pinned differs from the agent's identity, e.g. after a re-enrollment)
# the responder refuses them until root runs ``sensor-responder rebind``. Isolation, AV and UpdateNow do not
# depend on it. ``in_process`` = agentd runs them itself, without root (the responder is not enabled).
RESPONDER_IN_PROCESS = "in_process"
# States of the ``responder`` mode in which the response actions fail: the check's code for each.
RESPONDER_FAILING = {"unavailable": "responder_unavailable", "binding_mismatch": "responder_binding_mismatch"}


def _token(value: Any, allowed: tuple[str, ...]) -> str | None:
    """The exact token (the gateway stored only recognised ones; a snapshot stored before it may hold
    anything), else None. Exact on purpose: the SQL twin compares the same way."""
    return value if isinstance(value, str) and value in allowed else None


def responder_check(device: Device) -> Check:
    """The ``responder`` check of :func:`evaluate` (also what the console reads for its Live Response notice)."""
    if device.last_status_at is None:
        return Check("responder", UNKNOWN, ["no_data"])
    return _responder(device.status_snapshot or {})


def _responder(snap: dict[str, Any]) -> Check:
    rs = snap.get("responder")
    if not isinstance(rs, dict):
        # An agent before contract §13 (or one that never says): nothing to judge, no alert.
        return Check("responder", OFF, ["responder_unreported"])
    mode, state = _token(rs.get("mode"), RESPONDER_MODES), _token(rs.get("state"), RESPONDER_STATES)
    metrics: dict[str, Any] = {"responderMode": mode, "responderState": state}
    if mode == RESPONDER_IN_PROCESS:  # the state is always "unavailable" there: the mode says it all
        return Check("responder", WARNING, ["responder_in_process"], metrics)
    if mode == "responder" and state in RESPONDER_FAILING:
        return Check("responder", BAD, [RESPONDER_FAILING[state]], metrics)
    if mode == "responder" and state == "connected":
        return Check("responder", OK, ["responder_connected"], metrics)
    return Check("responder", UNKNOWN, ["responder_state_unknown"], metrics)


# ------------------------------------------------------------------------------ integrity (contract §14)
# Agent contract §14: the hourly ``sensor-installer verify --signed`` checks the installed payload against the
# signed manifest kept at install time (W4.1a). ``deviated`` (a file changed, the record rewritten) and a manifest
# error (the signed manifest or the release key gone or not matching) are bad; any other error (not installed,
# unreadable record) is a warning; ``unknown`` (no result yet, the first 15 min after boot) is not judged, unless
# the sensor has been up for more than 3 h (audit B4: the hourly timer should have written a result long ago, so
# the file is missing, unreadable or the timer is stopped: warning). A result older than 3 h (the timer stopped:
# it runs every hour) is a warning, and so is an ``<integrity>`` element that **disappears** after the device
# reported one (audit B4: the platform remembers it in ``integritySeenAt``; ``self_protection.enabled`` turned
# off or a tampered agentd). A reported ``manifestSha256`` (round 2 contract) that matches no release this
# platform published for the device's architecture is bad (``integrity_unknown_manifest``). The reference point is
# the status, not the clock, like ``update``.
INTEGRITY_MANIFEST_ERRORS = ("manifest_missing", "manifest_invalid", "key_missing", "state_unsafe")
INTEGRITY_STALE_AFTER = timedelta(hours=3)
# Audit B4: ``unknown`` with the sensor up longer than this is no longer "the first minutes after boot".
INTEGRITY_UNKNOWN_AFTER_UPTIME = timedelta(hours=3)
# Platform-owned snapshot key (the gateway keeps it across statuses): when the device last reported ``<integrity>``
# (Unix seconds, as text). Never an element name the gateway accepts from the agent.
INTEGRITY_SEEN = "integritySeenAt"
# Platform-owned snapshot key (round 2 contract with the agent): the gateway's verdict on ``<integrity
# manifestSha256>`` against the manifests of the releases this platform published for the device's architecture:
# ``known`` or ``unknown`` (absent: no hash reported, or no release of that architecture to compare with).
INTEGRITY_MANIFEST = "integrityManifest"
# Agent contract §14.2: sensor restarts agentd saw in the last hour; this many is a restart loop.
SENSOR_RESTART_LOOP = 3


def manifest_verdict(db: Any, arch: str | None, manifest_sha256: str) -> str | None:
    """``known`` when a release this platform published (withdrawn or not) for ``arch`` has this signed manifest,
    ``unknown`` when it has releases of that architecture and none matches, None when there is nothing to compare
    with (no release of that architecture: an agent installed before the platform had one)."""
    from sqlalchemy import select

    from openedr.models import AgentRelease

    query = select(AgentRelease.manifest_sha256)
    if arch:
        query = query.where(AgentRelease.arch == arch)
    hashes = {h.lower() for (h,) in db.execute(query).all()}
    if not hashes:
        return None
    return "known" if manifest_sha256.lower() in hashes else "unknown"


def integrity_check(device: Device) -> Check:
    """The ``integrity`` check of :func:`evaluate`."""
    if device.last_status_at is None:
        return Check("integrity", UNKNOWN, ["no_data"])
    return _integrity(device.status_snapshot or {}, to_utc(device.last_status_at))


def _integrity(snap: dict[str, Any], last_status: datetime) -> Check:
    it = snap.get("integrity")
    if not isinstance(it, dict):
        if _num(snap.get(INTEGRITY_SEEN)):  # reported before, gone now (B4)
            return Check("integrity", WARNING, ["integrity_missing"], {"integritySeenAt": _num(snap[INTEGRITY_SEEN])})
        return Check("integrity", OFF, ["integrity_unreported"])  # an agent before contract §14
    state = _token(it.get("state"), INTEGRITY_STATES)
    error = _token(it.get("error"), INTEGRITY_ERRORS)
    checked = _num(it.get("checkedAt"))
    metrics: dict[str, Any] = {
        "integrityState": state,
        "checkedAt": checked or None,
        "deviations": _num(it.get("deviations")),
        "manifestVersion": str(it.get("manifestVersion") or "") or None,
        "integrityError": error,
    }
    if state == "unknown":
        sh = snap.get("sensorHealth")
        uptime = _num(sh.get("uptimeSeconds")) if isinstance(sh, dict) else 0
        if uptime > INTEGRITY_UNKNOWN_AFTER_UPTIME.total_seconds():
            return Check("integrity", WARNING, ["integrity_unknown_too_long"], {**metrics, "uptimeSeconds": uptime})
        return Check("integrity", OFF, ["integrity_pending"], metrics)
    if state == "deviated":
        return Check("integrity", BAD, ["integrity_deviated"], metrics)
    if state in ("ok", "error") and snap.get(INTEGRITY_MANIFEST) == "unknown":
        # The host verified itself against a signed manifest no release of this platform has: a payload
        # installed from elsewhere (or a manifest swapped together with the release key).
        return Check(
            "integrity", BAD, ["integrity_unknown_manifest"], {**metrics, "manifestSha256": it.get("manifestSha256")}
        )
    if state == "error":
        if error in INTEGRITY_MANIFEST_ERRORS:
            return Check("integrity", BAD, ["integrity_manifest_error"], metrics)
        return Check("integrity", WARNING, ["integrity_error"], metrics)
    if state != "ok":
        return Check("integrity", UNKNOWN, ["integrity_state_unknown"], metrics)
    if int(last_status.timestamp()) - checked > INTEGRITY_STALE_AFTER.total_seconds():
        return Check("integrity", WARNING, ["integrity_stale"], metrics)
    return Check("integrity", OK, ["integrity_ok"], metrics)


def services_check(device: Device) -> Check:
    """The ``services`` check of :func:`evaluate` (agent contract §14.2)."""
    if device.last_status_at is None:
        return Check("services", UNKNOWN, ["no_data"])
    sv = (device.status_snapshot or {}).get("services")
    if not isinstance(sv, dict):
        return Check("services", OFF, ["services_unreported"])
    metrics: dict[str, Any] = {
        "sensorRestarts": _num(sv.get("sensorRestarts")),
        "lastSensorDown": _num(sv.get("lastSensorDown")) or None,
        "lastDownReason": str(sv.get("lastDownReason") or "") or None,
    }
    if "sensorPlannedRestarts" in sv:
        # Agent pacote 5: restarts the sensor announced (content sensors the policy asked for), never in
        # sensorRestarts and never a SENSOR-DOWN: shown, never judged.
        metrics["sensorPlannedRestarts"] = _num(sv.get("sensorPlannedRestarts"))
    if metrics["sensorRestarts"] >= SENSOR_RESTART_LOOP:
        return Check("services", WARNING, ["sensor_restart_loop"], metrics)
    return Check("services", OK, ["services_ok"], metrics)


# ------------------------------------------------------------------------------ selfHeal / antiTamper (agent K5)
# Agent docs/contratos/autorreparo-autoprotecao.md §1.4: ``<selfHeal enabled last result count24h max24h/>``, the
# last decision of the root ``sensor-repair`` (it reinstalls the agent from the signed payload kept at install time
# when the hourly verify finds a deviation). Bad: a failed repair (``failed``, ``payload_invalid``, ``no_payload``,
# ``interrupted``) in the last 24 h, or with no attempt time. Warning: a repair attempt in the last 24 h (the agent
# was tampered with, even if it healed), or a deviated host the repair could not touch (vetoed by the package mode,
# the local configuration or the policy, or over its 24 h ceiling). The reference point is the status, like
# ``integrity``. ``<antiTamper mode mechanism state/>`` (§2.2): ``error`` is a warning, and so is ``unavailable``
# while the policy asks for ``enforce`` (no BPF-LSM nor fanotify: detection only); the rest is shown, never judged.
SELF_HEAL_FAILED = ("failed", "payload_invalid", "no_payload", "interrupted")
SELF_HEAL_BLOCKED = ("vetoed_package", "vetoed_local", "vetoed_policy", "rate_limited")
SELF_HEAL_RECENT = timedelta(hours=24)


def self_heal_check(device: Device) -> Check:
    """The ``self_heal`` check of :func:`evaluate`."""
    if device.last_status_at is None:
        return Check("self_heal", UNKNOWN, ["no_data"])
    return _self_heal(device.status_snapshot or {}, to_utc(device.last_status_at))


def _self_heal(snap: dict[str, Any], last_status: datetime) -> Check:
    sh = snap.get("selfHeal")
    if not isinstance(sh, dict):
        return Check("self_heal", OFF, ["self_heal_unreported"])  # an agent before K5
    result = _token(sh.get("result"), SELF_HEAL_RESULTS)
    last = _num(sh.get("last"))
    metrics: dict[str, Any] = {
        "selfHealEnabled": sh.get("enabled") if sh.get("enabled") in ("true", "false") else None,
        "selfHealResult": result,
        "selfHealLast": last or None,
        "selfHealCount24h": _num(sh.get("count24h")),
        "selfHealMax24h": _num(sh.get("max24h")) if "max24h" in sh else None,
    }
    recent = last > 0 and int(last_status.timestamp()) - last <= SELF_HEAL_RECENT.total_seconds()
    if result in SELF_HEAL_FAILED and (last == 0 or recent):
        return Check("self_heal", BAD, ["self_heal_failed"], metrics)
    if result is None:
        return Check("self_heal", UNKNOWN, ["self_heal_state_unknown"], metrics)
    it = snap.get("integrity")
    deviated = isinstance(it, dict) and it.get("state") == "deviated"
    if result in SELF_HEAL_BLOCKED and deviated:
        return Check("self_heal", WARNING, ["self_heal_blocked"], metrics)
    if recent and metrics["selfHealCount24h"] > 0:
        return Check("self_heal", WARNING, ["self_heal_recent"], metrics)
    if sh.get("enabled") == "false":
        return Check("self_heal", OK, ["self_heal_disabled"], metrics)
    return Check("self_heal", OK, ["self_heal_ok"], metrics)


def anti_tamper_check(device: Device) -> Check:
    """The ``anti_tamper`` check of :func:`evaluate`."""
    if device.last_status_at is None:
        return Check("anti_tamper", UNKNOWN, ["no_data"])
    at = (device.status_snapshot or {}).get("antiTamper")
    if not isinstance(at, dict):
        return Check("anti_tamper", OFF, ["anti_tamper_unreported"])
    mode, state = _token(at.get("mode"), ANTI_TAMPER_MODES), _token(at.get("state"), ANTI_TAMPER_STATES)
    metrics: dict[str, Any] = {
        "antiTamperMode": mode,
        "antiTamperMechanism": at.get("mechanism") if at.get("mechanism") in ("bpf_lsm", "fanotify", "none") else None,
        "antiTamperState": state,
        "antiTamperDenied24h": _num(at.get("denied24h")),
        "antiTamperAudited24h": _num(at.get("audited24h")),
    }
    if state is None:
        return Check("anti_tamper", UNKNOWN, ["anti_tamper_state_unknown"], metrics)
    if state == "error":
        return Check("anti_tamper", WARNING, ["anti_tamper_error"], metrics)
    if state == "unavailable" and mode == "enforce":
        return Check("anti_tamper", WARNING, ["anti_tamper_unavailable"], metrics)
    if state == "off" or mode == "off":
        return Check("anti_tamper", OFF, ["anti_tamper_off"], metrics)
    if state == "unavailable":
        return Check("anti_tamper", OK, ["anti_tamper_detect_only"], metrics)
    return Check("anti_tamper", OK, ["anti_tamper_active"], metrics)


# ------------------------------------------------------------------------------ tlsPins (contract §17)
# Agent contract §17.4: ``<tlsPins source active retiring policyRev/>``, the backend SPKI pins the agent accepts.
# Informational (OK or OFF only, so the SQL twin below needs no rule): it shows a certificate rotation reaching
# the fleet (``retiring`` > 0 = the old pin is still accepted, waiting for not_before or a handshake with the
# new one).


def tls_pins_check(device: Device) -> Check:
    if device.last_status_at is None:
        return Check("tls_pins", OFF, ["no_data"])
    tp = (device.status_snapshot or {}).get("tlsPins")
    if not isinstance(tp, dict) or not tp:
        return Check("tls_pins", OFF, ["tls_pins_unreported"])
    source = tp.get("source") if tp.get("source") in ("config", "policy") else None
    metrics: dict[str, Any] = {
        "tlsPinsSource": source,
        "tlsPinsActive": _num(tp.get("active")),
        "tlsPinsRetiring": _num(tp.get("retiring")),
        "tlsPinsPolicyRev": tp.get("policyRev") if isinstance(tp.get("policyRev"), str) else None,
    }
    if metrics["tlsPinsRetiring"] > 0:
        return Check("tls_pins", OK, ["tls_pins_rotating"], metrics)
    return Check("tls_pins", OK, ["tls_pins_policy" if source == "policy" else "tls_pins_config"], metrics)


# ------------------------------------------------------------------------------ crashes (crash reporting)
# Agent contract docs/contratos/crash-reporting.md: ``<crashes count lastAt lastComponent lastVersion lastLocation/>``
# describes the panics of earlier runs kept on the host (the next agentd process reports them). A new panic (``count``
# grew from one status to the next, or ``lastAt`` moved forward: at the agent's cap of 20 records the count stops
# growing) is a warning for 24 h, never bad: the agent restarted and runs. The gateway records it in ``crashNew``
# (``crash_news``), because the snapshot only holds the last status. The reference point is the status, not the
# clock, like ``integrity``. Old records alone (``count`` > 0, nothing new) are OK and only shown.
CRASH_NEW_FOR = timedelta(hours=24)
# Platform-owned snapshot key (the gateway keeps it across statuses): ``at`` (Unix s, when the gateway saw the new
# panic), ``from`` and ``to`` (the counts). Never an element name the gateway accepts from the agent.
CRASH_NEW = "crashNew"


def crash_news(previous: Any, current: Any, carried: Any, now: datetime) -> dict[str, str] | None:
    """The ``crashNew`` record to store with this status: a new one when ``current`` (the parsed ``<crashes>``)
    shows a panic ``previous`` (the last status's) did not, else the ``carried`` one; None when the agent stopped
    reporting ``<crashes>``. Without a previous ``<crashes>`` (first status, or an agent that just learned it), the
    newest panic counts as new only if it happened within ``CRASH_NEW_FOR``."""
    if not isinstance(current, dict) or "count" not in current:
        return None
    count, last_at = _num(current.get("count")), _num(current.get("lastAt"))
    stamp = int(now.timestamp())
    if isinstance(previous, dict) and "count" in previous:
        before = _num(previous.get("count"))
        grew = count > before or (count > 0 and last_at > _num(previous.get("lastAt")))
    else:
        before = 0
        grew = count > 0 and last_at > 0 and stamp - last_at <= CRASH_NEW_FOR.total_seconds()
    if grew:
        return {"at": str(stamp), "from": str(before), "to": str(count)}
    return {k: str(v) for k, v in carried.items() if k in ("at", "from", "to")} if isinstance(carried, dict) else None


def crashes_check(device: Device) -> Check:
    """The ``crashes`` check of :func:`evaluate`."""
    if device.last_status_at is None:
        return Check("crashes", UNKNOWN, ["no_data"])
    snap = device.status_snapshot or {}
    cr = snap.get("crashes")
    if not isinstance(cr, dict) or "count" not in cr:
        return Check("crashes", OFF, ["crashes_unreported"])  # an agent before crash reporting
    news = snap.get(CRASH_NEW)
    new_at = _num(news.get("at")) if isinstance(news, dict) else 0
    metrics: dict[str, Any] = {
        "crashCount": _num(cr.get("count")),
        "lastCrashAt": _num(cr.get("lastAt")) or None,
        "crashComponent": cr.get("lastComponent") if isinstance(cr.get("lastComponent"), str) else None,
        "crashVersion": cr.get("lastVersion") if isinstance(cr.get("lastVersion"), str) else None,
        "crashLocation": cr.get("lastLocation") if isinstance(cr.get("lastLocation"), str) else None,
        "newCrashAt": new_at or None,
    }
    reference = int(to_utc(device.last_status_at).timestamp())
    if new_at and reference - new_at <= CRASH_NEW_FOR.total_seconds():
        return Check("crashes", WARNING, ["crash_new"], metrics)
    if metrics["crashCount"] > 0:
        return Check("crashes", OK, ["crashes_recorded"], metrics)
    return Check("crashes", OK, ["no_crashes"], metrics)


# ------------------------------------------------------------------------------ clock
# The agent refuses a signed action whose ``issued_at`` is more than ``max_clock_skew_secs`` (120 s; agentd
# ``actions.auth_max_clock_skew_secs``, 17_sensor_wire ``action.rs``) in its future, and one it receives more than
# 120 s after its ``expires_at``; the signer gives envelopes at most 900 s of life (``MAX_ENVELOPE_TTL_S`` = the
# agent's ``auth_max_ttl_secs``). So, with the skew = host clock - platform clock:
# * behind by more than 120 s: every signed action is refused (``issued_at`` in the host's future): bad;
# * ahead by more than 120 s: an action that reaches the host with less than (skew - 120) s of validity left is
#   refused (already expired there): warning; ahead by more than 900 + 120 s, every one is: bad.
# Measured by the gateway on each status (``platformClock``, gateway/app.py ``_status``): ``<meta timestamp>`` is
# written when the status is sent (crate 14 loops.rs, 13_cloud_agent status.rs), one-second resolution, so the
# network time of one request is the error (a status re-sent late reads as "behind" until the next one). An agent's
# own measurement (the Windows agent: ``<clock skewSeconds="N"/>``, host minus server) is shown next to it
# (``agentClockSkewSeconds``) and does not change this verdict.
CLOCK = "platformClock"
AGENT_CLOCK = "clock"
CLOCK_SKEW_MAX_S = 120
ENVELOPE_TTL_MAX_S = 900
CLOCK_AHEAD_REFUSED_S = CLOCK_SKEW_MAX_S + ENVELOPE_TTL_MAX_S
# A stored skew is bounded (a host clock decades off is still "far off"), so it always fits the SQL twin's pattern.
CLOCK_SKEW_BOUND_S = 10**10
_SIGNED = re.compile(r"-?[0-9]{1,12}")


def clock_skew_s(agent_timestamp: Any, received_at: datetime) -> int | None:
    """Host clock minus platform clock, in whole seconds, from ``<meta timestamp>`` (ISO 8601; no zone = UTC) and
    the moment the status arrived; None when the timestamp is missing or not a time."""
    if not isinstance(agent_timestamp, str) or not agent_timestamp or len(agent_timestamp) > 64:
        return None
    try:
        agent = to_utc(datetime.fromisoformat(agent_timestamp))
    except (ValueError, OverflowError):
        return None
    skew = round((agent - to_utc(received_at)).total_seconds())
    return max(-CLOCK_SKEW_BOUND_S, min(CLOCK_SKEW_BOUND_S, skew))


def _signed(value: Any) -> int:
    text = str(value) if value is not None else ""
    return int(text) if _SIGNED.fullmatch(text) else 0


def _agent_skew(snap: dict[str, Any]) -> dict[str, Any]:
    """The agent's own measurement (``<clock skewSeconds>``), informative only; {} when absent or not a number."""
    own = snap.get(AGENT_CLOCK)
    value = own.get("skewSeconds") if isinstance(own, dict) else None
    if not isinstance(value, str) or not _SIGNED.fullmatch(value):
        return {}
    return {"agentClockSkewSeconds": int(value)}


def clock_check(device: Device) -> Check:
    """The ``clock`` check of :func:`evaluate`."""
    if device.last_status_at is None:
        return Check("clock", UNKNOWN, ["no_data"])
    snap = device.status_snapshot or {}
    ck = snap.get(CLOCK)
    if not isinstance(ck, dict):
        # A status stored before the platform measured it, or one without a readable timestamp.
        return Check("clock", OFF, ["clock_unreported"], _agent_skew(snap))
    skew = _signed(ck.get("skewSeconds"))
    metrics: dict[str, Any] = {
        "clockSkewSeconds": skew,
        "clockSkewLimitSeconds": CLOCK_SKEW_MAX_S,
        **_agent_skew(snap),
    }
    if skew < -CLOCK_SKEW_MAX_S:
        return Check("clock", BAD, ["clock_behind"], metrics)
    if skew > CLOCK_AHEAD_REFUSED_S:
        return Check("clock", BAD, ["clock_ahead_refused"], metrics)
    if skew > CLOCK_SKEW_MAX_S:
        return Check("clock", WARNING, ["clock_ahead"], metrics)
    return Check("clock", OK, ["clock_ok"], metrics)


# ------------------------------------------------------------------------------ SQL twin


def _text(element: str, attr: str) -> ColumnElement[Any]:
    return Device.status_snapshot[element][attr].astext


def _int(element: str, attr: str) -> ColumnElement[Any]:
    value = _text(element, attr)
    return case((value.op("~")("^[0-9]{1,18}$"), cast(value, BigInteger)), else_=0)


def _has(element: str) -> ColumnElement[bool]:
    # Like isinstance(..., dict) above, and never NULL (NOT NULL would be NULL, not true).
    return func.jsonb_typeof(Device.status_snapshot[element]).is_not_distinct_from("object")


def _update_checked_with_health() -> ColumnElement[bool]:
    """``<update>`` with ``lastCheck`` > 0 and the Onda 4 health attributes (``failStreak`` present)."""
    has_health = func.coalesce(Device.status_snapshot["update"].has_key("failStreak"), False)
    return and_(_int("update", "lastCheck") > 0, has_health)


def update_bad_expr() -> ColumnElement[bool]:
    """SQL twin of the ``bad`` outcomes of :func:`update_check`."""
    since_enrolled = Device.last_status_at - Device.enrolled_at
    last_success = _int("update", "lastSuccess")
    reference = func.floor(func.extract("epoch", Device.last_status_at))
    stale = or_(
        and_(last_success > 0, reference - last_success > UPDATE_SUCCESS_BAD_AFTER.total_seconds()),
        and_(last_success == 0, since_enrolled > UPDATE_SUCCESS_BAD_AFTER),
    )
    return and_(
        Device.last_status_at.isnot(None),
        _has("update"),
        or_(
            and_(_int("update", "lastCheck") == 0, since_enrolled > UPDATE_FIRST_CHECK_WITHIN),
            and_(
                _update_checked_with_health(),
                or_(
                    stale,
                    _int("update", "failStreak") >= UPDATE_FAIL_STREAK_BAD,
                    _int("update", "installFailStreak") >= UPDATE_INSTALL_FAIL_STREAK_BAD,
                ),
            ),
        ),
    )


def update_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcome of :func:`update_check` (``bad`` is tested first)."""
    return and_(
        Device.last_status_at.isnot(None),
        _has("update"),
        _update_checked_with_health(),
        _int("update", "failStreak") > 0,
    )


def _responder_reported() -> ColumnElement[bool]:
    return and_(Device.last_status_at.isnot(None), _has("responder"))


def responder_bad_expr() -> ColumnElement[bool]:
    """SQL twin of the ``bad`` outcome of :func:`responder_check`."""
    return and_(
        _responder_reported(),
        _text("responder", "mode") == "responder",
        _text("responder", "state").in_(tuple(RESPONDER_FAILING)),
    )


def responder_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcome of :func:`responder_check`."""
    return and_(_responder_reported(), _text("responder", "mode") == RESPONDER_IN_PROCESS)


def responder_unknown_expr() -> ColumnElement[bool]:
    """SQL twin of the ``unknown`` outcome of :func:`responder_check` with a status (an unknown mode, or the
    ``responder`` mode with an unknown state); never NULL."""
    mode = func.coalesce(_text("responder", "mode"), "")
    state = func.coalesce(_text("responder", "state"), "")
    return and_(
        _responder_reported(),
        or_(mode.notin_(RESPONDER_MODES), and_(mode == "responder", state.notin_(RESPONDER_STATES))),
    )


def _integrity_reported() -> ColumnElement[bool]:
    return and_(Device.last_status_at.isnot(None), _has("integrity"))


def integrity_bad_expr() -> ColumnElement[bool]:
    """SQL twin of the ``bad`` outcomes of :func:`integrity_check`."""
    state = _text("integrity", "state")
    return and_(
        _integrity_reported(),
        or_(
            state == "deviated",
            and_(state == "error", _text("integrity", "error").in_(INTEGRITY_MANIFEST_ERRORS)),
            and_(state.in_(("ok", "error")), Device.status_snapshot[INTEGRITY_MANIFEST].astext == "unknown"),
        ),
    )


def integrity_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcomes of :func:`integrity_check` (``bad`` is tested first)."""
    state = _text("integrity", "state")
    reference = func.floor(func.extract("epoch", Device.last_status_at))
    seen = Device.status_snapshot[INTEGRITY_SEEN].astext
    return or_(
        and_(
            _integrity_reported(),
            or_(
                and_(
                    state == "error", func.coalesce(_text("integrity", "error"), "").notin_(INTEGRITY_MANIFEST_ERRORS)
                ),
                and_(state == "ok", reference - _int("integrity", "checkedAt") > INTEGRITY_STALE_AFTER.total_seconds()),
                and_(
                    state == "unknown",
                    _int("sensorHealth", "uptimeSeconds") > INTEGRITY_UNKNOWN_AFTER_UPTIME.total_seconds(),
                ),
            ),
        ),
        and_(
            Device.last_status_at.isnot(None),
            not_(_has("integrity")),
            case((seen.op("~")("^[0-9]{1,18}$"), cast(seen, BigInteger)), else_=0) > 0,
        ),
    )


def integrity_unknown_expr() -> ColumnElement[bool]:
    """SQL twin of the ``unknown`` outcome of :func:`integrity_check` with a status (a state outside the tokens)."""
    return and_(_integrity_reported(), func.coalesce(_text("integrity", "state"), "").notin_(INTEGRITY_STATES))


def services_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcome of :func:`services_check`."""
    return and_(
        Device.last_status_at.isnot(None),
        _has("services"),
        _int("services", "sensorRestarts") >= SENSOR_RESTART_LOOP,
    )


def _self_heal_recent() -> ColumnElement[bool]:
    reference = func.floor(func.extract("epoch", Device.last_status_at))
    last = _int("selfHeal", "last")
    return and_(last > 0, reference - last <= SELF_HEAL_RECENT.total_seconds())


def self_heal_bad_expr() -> ColumnElement[bool]:
    """SQL twin of the ``bad`` outcome of :func:`self_heal_check`."""
    return and_(
        Device.last_status_at.isnot(None),
        _has("selfHeal"),
        _text("selfHeal", "result").in_(SELF_HEAL_FAILED),
        or_(_int("selfHeal", "last") == 0, _self_heal_recent()),
    )


def self_heal_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcomes of :func:`self_heal_check` (``bad`` and ``unknown`` are tested first:
    a warning needs a recognised result)."""
    result = _text("selfHeal", "result")
    return and_(
        Device.last_status_at.isnot(None),
        _has("selfHeal"),
        result.in_(SELF_HEAL_RESULTS),
        or_(
            and_(result.in_(SELF_HEAL_BLOCKED), _has("integrity"), _text("integrity", "state") == "deviated"),
            and_(_self_heal_recent(), _int("selfHeal", "count24h") > 0),
        ),
    )


def self_heal_unknown_expr() -> ColumnElement[bool]:
    """SQL twin of the ``unknown`` outcome of :func:`self_heal_check` with a status (no recognised result)."""
    return and_(
        Device.last_status_at.isnot(None),
        _has("selfHeal"),
        func.coalesce(_text("selfHeal", "result"), "").notin_(SELF_HEAL_RESULTS),
    )


def anti_tamper_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcomes of :func:`anti_tamper_check`."""
    state = _text("antiTamper", "state")
    return and_(
        Device.last_status_at.isnot(None),
        _has("antiTamper"),
        or_(state == "error", and_(state == "unavailable", _text("antiTamper", "mode") == "enforce")),
    )


def anti_tamper_unknown_expr() -> ColumnElement[bool]:
    """SQL twin of the ``unknown`` outcome of :func:`anti_tamper_check` with a status."""
    return and_(
        Device.last_status_at.isnot(None),
        _has("antiTamper"),
        func.coalesce(_text("antiTamper", "state"), "").notin_(ANTI_TAMPER_STATES),
    )


def crashes_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcome of :func:`crashes_check`."""
    reference = func.floor(func.extract("epoch", Device.last_status_at))
    new_at = _int(CRASH_NEW, "at")
    return and_(
        Device.last_status_at.isnot(None),
        _has("crashes"),
        func.coalesce(Device.status_snapshot["crashes"].has_key("count"), False),
        new_at > 0,
        reference - new_at <= CRASH_NEW_FOR.total_seconds(),
    )


def _clock_skew() -> ColumnElement[Any]:
    value = _text(CLOCK, "skewSeconds")
    return case((value.op("~")("^-?[0-9]{1,12}$"), cast(value, BigInteger)), else_=0)


def clock_bad_expr() -> ColumnElement[bool]:
    """SQL twin of the ``bad`` outcomes of :func:`clock_check`."""
    skew = _clock_skew()
    return and_(
        Device.last_status_at.isnot(None),
        _has(CLOCK),
        or_(skew < -CLOCK_SKEW_MAX_S, skew > CLOCK_AHEAD_REFUSED_S),
    )


def clock_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcome of :func:`clock_check` (``bad`` is tested first)."""
    return and_(Device.last_status_at.isnot(None), _has(CLOCK), _clock_skew() > CLOCK_SKEW_MAX_S)


def state_expr(
    now: datetime, presence_timeout_s: int, feeds_published: "frozenset[str] | PublishedContent" = frozenset()
) -> ColumnElement[str]:
    """The overall state of :func:`evaluate` as a SQL expression over the ``device`` row (``feeds_published``:
    the same value given to :func:`evaluate`)."""
    seen = Device.last_seen_at
    has_status = Device.last_status_at.isnot(None)
    isolation_reported = and_(Device.os == "windows", has_status, _has("isolation"))
    isolation_requested = _text("isolation", "requested")
    isolation_mismatch = and_(
        _int(ISOLATION_MISMATCH, "count") >= 2,
        or_(
            and_(Device.isolation_state == "isolated", isolation_requested == "false"),
            and_(Device.isolation_state == "not_isolated", isolation_requested == "true"),
        ),
    )
    isolation_bad = and_(
        isolation_reported,
        _text("isolation", "state").isnot(None),
        _text("isolation", "state").in_(ISOLATION_STATES),
        or_(_text("isolation", "state").in_(tuple(ISOLATION_BAD)), isolation_mismatch),
    )
    isolation_warning = and_(
        isolation_reported, _text("isolation", "state") == "isolated", _text("isolation", "degraded") == "true"
    )
    # SQL twins of fim_check (parse_fim: schema absent or "1", the state a recognised token).
    fim_reported = and_(
        Device.os == "windows",
        has_status,
        _has("fim"),
        or_(_text("fim", "schema").is_(None), _text("fim", "schema") == "1"),
    )
    fim_state = _text("fim", "state")
    fim_bad = and_(fim_reported, fim_state == "error")
    # A server whose manifest enables FIM but reports it off, not applicable or not at all (fim_check).
    fim_mismatch = and_(
        Device.os == "windows",
        has_status,
        Device.is_server.is_(True),
        or_(not_(fim_reported), fim_state.in_(("not_applicable", "disabled"))),
        fim_expected_expr(),
    )
    fim_warning = or_(
        and_(
            fim_reported,
            or_(
                fim_state == "degraded",
                and_(fim_state.in_(("active", "starting")), _int("fim", "pending") >= FIM_PENDING_WARN),
            ),
        ),
        fim_mismatch,
    )
    online = and_(seen.isnot(None), seen >= now - timedelta(seconds=presence_timeout_s))
    # Contract §14.2: <sensorMode state="degraded"> replaces every <sensorHealth> outcome (sensor_degraded).
    degraded = and_(_has("sensorMode"), _text("sensorMode", "state").is_not_distinct_from("degraded"))
    normal = not_(degraded)
    sensor_state = _text("sensorHealth", "state")
    # sensorWindow (contract §12.2): absent attributes read as 0, like _num() above.
    split = _text("sensorWindow", "split") == "true"
    not_split = _text("sensorWindow", "split").is_distinct_from("true")
    runtime_present = and_(
        Device.os == "windows",
        has_status,
        Device.status_snapshot["health"].isnot(None),
        func.jsonb_typeof(Device.status_snapshot["health"]).is_distinct_from("null"),
    )
    runtime_valid = and_(_has("health"), _text("health", "schema") == "1", _text("health", "coverage") == "runtime")
    runtime_state = _text("health", "state")
    runtime_bad = and_(runtime_present, runtime_valid, runtime_state == "bad")
    runtime_warning = and_(runtime_present, runtime_valid, runtime_state == "suspicious", _int("health", "at") > 0)
    runtime_known = func.coalesce(
        and_(
            runtime_valid,
            or_(runtime_state == "bad", and_(runtime_state.in_(("good", "suspicious")), _int("health", "at") > 0)),
        ),
        False,
    )

    silenced = silenced_expr()
    bad = or_(
        and_(seen.isnot(None), seen < now - OFFLINE_BAD_AFTER),
        and_(silenced, Device.silenced_kind == SILENCED_SERVER),
        and_(has_status, normal, _has("sensorHealth"), sensor_state.in_(("disconnected", "never_connected"))),
        and_(
            has_status,
            normal,
            _has("sensorHealth"),
            sensor_state == "connected",
            split,
            _int("sensorWindow", "alertsDropped") > 0,
        ),
        and_(
            has_status,
            normal,
            _has("sensorHealth"),
            sensor_state == "connected",
            _int("lossWindow", "engineDropped") > 0,
        ),
        and_(has_status, _has("policy"), _text("policy", "hasError") == "true"),
        update_bad_expr(),
        responder_bad_expr(),
        integrity_bad_expr(),
        self_heal_bad_expr(),
        clock_bad_expr(),
        runtime_bad,
        isolation_bad,
        fim_bad,
    )
    sensor_warn = and_(
        sensor_state == "connected",
        or_(
            _int("sensorHealth", "programsAttached") == 0,
            _int("sensorWindow", "lostSamples") > 0,
            and_(split, _int("sensorWindow", "eventsDropped") > 0),
            and_(not_split, _int("sensorWindow", "exportDropped") > 0),
            _int("sensorHealth", "alertsPendingInJournal") >= JOURNAL_BACKLOG_WARN,
            *(_int("lossWindow", g) > 0 for g in LOSS_GROUPS if g != "engineDropped"),
        ),
    )
    inactive_sources = (
        _int("logSources", "sources")
        - _int("logSources", "active")
        - _int("logSources", "missing")
        - _int("logSources", "disabled")
    )
    logs_warn = and_(
        _has("logSources"),
        _int("logSources", "sources") > 0,
        or_(
            inactive_sources > 0,
            _int("logSourcesWindow", "dropped") > 0,
        ),
    )
    feed_warn = and_(
        _has("datafeed"),
        or_(
            _text("datafeed", "enabled").is_distinct_from("true"),
            _text("datafeed", "dailyDataLimitExceeded") == "true",
            _int("datafeed", "droppedRows") > 0,
            _int("datafeed", "rowsLostPruned") > 0,
            _int("datafeed", "queueLostBatches") > 0,
            case(
                (
                    func.coalesce(Device.status_snapshot["datafeed"].has_key("oldestPendingAgeSecs"), False),
                    _int("datafeed", "oldestPendingAgeSecs") >= BACKLOG_AGE_WARN_S,
                ),
                else_=_int("datafeed", "pendingBatches") >= PENDING_BATCHES_WARN,
            ),
        ),
    )
    warning = or_(
        and_(seen.isnot(None), not_(online)),
        silenced,
        and_(has_status, Device.last_status_at < now - STATUS_STALE_AFTER),
        # Windows has no eBPF sensor: no <sensorHealth> is "not applicable" there (device.os, migration 0026).
        and_(has_status, normal, not_(_has("sensorHealth")), Device.os.is_distinct_from("windows")),
        and_(has_status, normal, _has("sensorHealth"), sensor_warn),
        and_(has_status, degraded),
        and_(has_status, logs_warn),
        and_(has_status, feed_warn),
        update_warning_expr(),
        av_content_warning_expr(feeds_published),
        responder_warning_expr(),
        integrity_warning_expr(),
        services_warning_expr(),
        self_heal_warning_expr(),
        anti_tamper_warning_expr(),
        crashes_warning_expr(),
        clock_warning_expr(),
        control_warning_expr(),
        runtime_warning,
        isolation_warning,
        fim_warning,
    )
    unknown = or_(
        seen.is_(None),
        not_(has_status),
        and_(normal, _has("sensorHealth"), sensor_state.is_distinct_from(None), sensor_state.notin_(SENSOR_STATES)),
        and_(normal, _has("sensorHealth"), sensor_state.is_(None)),
        responder_unknown_expr(),
        integrity_unknown_expr(),
        self_heal_unknown_expr(),
        anti_tamper_unknown_expr(),
        and_(runtime_present, not_(runtime_known)),
    )
    return case(
        (Device.state != DeviceState.ACTIVE.value, UNKNOWN),
        (bad, BAD),
        (warning, WARNING),
        (unknown, UNKNOWN),
        else_=GOOD,
    )


def rank_expr(state: ColumnElement[str]) -> ColumnElement[int]:
    """Worst first, for ORDER BY."""
    return case(*((state == s, r) for s, r in STATE_RANK.items()), else_=9)


# ------------------------------------------------------------------------------ políticas de controle
# docs/features/politicas-de-controle.md §3: ``<deviceControl>``, ``<firewallPolicy>`` e ``<diskEncryption>`` chegam
# convertidos (booleanos e números; ``status_xml.parse_control_element``). Só avisos: ausente, ``unavailable`` (o
# Linux sem o recurso sempre manda) ou modo ``off`` = OFF (não conta).


def _as_text(value: Any) -> str | None:
    """O valor como o ``->>`` do PostgreSQL o lê (o gêmeo SQL compara textos)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


# Um texto de erro presente: nem vazio, nem "false"/"0" (um atributo que o agente zera).
_NO_ERROR = ("", "false", "0")
# Capacidades em que a ausência do BitLocker é esperada (Windows Server sem o recurso, Windows Home), contrato do
# agente criptografia-disco.md §3.2: o ``error`` não é falha. Agentes até 3.3.0-dev.962 mandavam nele o HRESULT do
# WMI (ex.: ``0x8004100e``, namespace inexistente) e o host aparecia com problema.
DISK_UNSUPPORTED_CAPABILITIES = ("server_feature_missing", "edition_unsupported")


def _has_error(value: Any) -> bool:
    text = _as_text(value)
    return text is not None and text not in _NO_ERROR


def _control_off(raw: dict[str, Any]) -> bool:
    return _as_text(raw.get("state")) == "unavailable" or _as_text(raw.get("mode")) == "off"


def device_control_check(device: Device) -> Check:
    """Serviço parado ou adulterado (``stale``/``tamper``) e política recusada (``policyError``)."""
    raw = (device.status_snapshot or {}).get("deviceControl")
    if device.last_status_at is None or not isinstance(raw, dict):
        return Check("device_control", OFF, ["device_control_unreported"])
    metrics = {
        "deviceControlMode": _as_text(raw.get("mode")),
        "deviceControlRev": _as_text(raw.get("rev")),
        "deviceControlPlatform": _as_text(raw.get("platform")) or device.os,
    }
    if _control_off(raw):
        return Check("device_control", OFF, ["device_control_off"], metrics)
    issues: list[tuple[str, str]] = []
    if _as_text(raw.get("stale")) == "true":
        issues.append((WARNING, "device_control_stale"))
    if _has_error(raw.get("tamper")):
        issues.append((WARNING, "device_control_tamper"))
    if _has_error(raw.get("policyError")):
        issues.append((WARNING, "device_control_policy_error"))
    return _check("device_control", issues, "device_control_active", metrics)


def firewall_check(device: Device) -> Check:
    """Política com erro (``state=error`` no Linux, ``hasError`` no Windows), status velho e conflitos."""
    raw = (device.status_snapshot or {}).get("firewallPolicy")
    if device.last_status_at is None or not isinstance(raw, dict):
        return Check("firewall", OFF, ["firewall_unreported"])
    metrics = {
        "firewallState": _as_text(raw.get("state")),
        "firewallMode": _as_text(raw.get("mode")),
        "firewallRev": _as_text(raw.get("rev")),
    }
    if _control_off(raw) or _as_text(raw.get("state")) == "off":
        return Check("firewall", OFF, ["firewall_off"], metrics)
    issues: list[tuple[str, str]] = []
    if _as_text(raw.get("state")) == "error" or _as_text(raw.get("hasError")) == "true":
        issues.append((WARNING, "firewall_error"))
    if _as_text(raw.get("state")) == "stale":
        issues.append((WARNING, "firewall_stale"))
    if _has_error(raw.get("conflicts")):
        issues.append((WARNING, "firewall_conflicts"))
    return _check("firewall", issues, "firewall_applied", metrics)


def _escrow_pending(raw: dict[str, Any]) -> bool:
    volumes = raw.get("volumes")
    return isinstance(volumes, list) and any(
        isinstance(v, dict)
        and v.get("escrowed") is False
        and isinstance(v.get("recoveryKeyIds"), str)
        and v["recoveryKeyIds"] != ""
        for v in volumes
    )


def _boot_config_blocked(raw: dict[str, Any]) -> bool:
    """Volume do sistema que o agente não arma por causa da configuração de boot (``reason``/``blocked`` =
    ``boot_config_*``, contrato do agente criptografia-disco.md §3.3.1)."""
    volumes = raw.get("volumes")
    return isinstance(volumes, list) and any(
        isinstance(v, dict)
        and v.get("kind") == "os"
        and any(isinstance(v.get(k), str) and v[k].startswith("boot_config_") for k in ("reason", "blocked"))
        for v in volumes
    )


def disk_encryption_check(device: Device) -> Check:
    """Política recusada (``policyError``), erro do host (``error``), verificação da guarda com erro, volume com
    senha de recuperação que a plataforma ainda não confirmou ter guardado (``escrowed="false"``) e volume do
    sistema segurado pela configuração de boot (``boot_config_*``: o host fica sem cifra até o operador agir)."""
    raw = (device.status_snapshot or {}).get("diskEncryption")
    if device.last_status_at is None or not isinstance(raw, dict):
        return Check("disk_encryption", OFF, ["disk_encryption_unreported"])
    metrics = {
        "diskEncryptionMode": _as_text(raw.get("mode")),
        "diskEncryptionState": _as_text(raw.get("state")),
        "diskEncryptionCompliant": raw.get("compliant") if isinstance(raw.get("compliant"), bool) else None,
    }
    if _control_off(raw):
        return Check("disk_encryption", OFF, ["disk_encryption_off"], metrics)
    issues: list[tuple[str, str]] = []
    if _has_error(raw.get("policyError")):
        issues.append((WARNING, "disk_encryption_policy_error"))
    if _has_error(raw.get("error")) and _as_text(raw.get("capability")) not in DISK_UNSUPPORTED_CAPABILITIES:
        issues.append((WARNING, "disk_encryption_error"))
    if _as_text(raw.get("escrowVerify")) == "error":
        issues.append((WARNING, "disk_encryption_escrow_verify_error"))
    if _escrow_pending(raw):
        issues.append((WARNING, "disk_encryption_escrow_pending"))
    if _boot_config_blocked(raw):
        issues.append((WARNING, "disk_encryption_boot_config"))
    return _check("disk_encryption", issues, "disk_encryption_reported", metrics)


def network_block_check(device: Device) -> Check:
    """Bloqueio de rede (``<networkBlock>``, contrato do agente bloqueio-rede.md §3;
    ``status_xml.parse_network_block``): política recusada ou não aplicada (``state=error`` ou ``lastError``) e estado
    velho (``stale``, mais de 180 s sem o watchdog atualizar) são avisos. Ausente, ``unavailable``, ``off`` ou modo
    ``off`` = OFF (não conta)."""
    raw = (device.status_snapshot or {}).get("networkBlock")
    if device.last_status_at is None or not isinstance(raw, dict):
        return Check("network_block", OFF, ["network_block_unreported"])
    metrics = {
        "networkBlockState": _as_text(raw.get("state")),
        "networkBlockMode": _as_text(raw.get("mode")),
        "networkBlockDynamicMode": _as_text(raw.get("dynamicMode")),
        "networkBlockRev": _as_text(raw.get("rev")),
    }
    if _control_off(raw) or _as_text(raw.get("state")) == "off":
        return Check("network_block", OFF, ["network_block_off"], metrics)
    issues: list[tuple[str, str]] = []
    if _as_text(raw.get("state")) == "error" or _has_error(raw.get("lastError")):
        issues.append((WARNING, "network_block_error"))
    if _as_text(raw.get("state")) == "stale":
        issues.append((WARNING, "network_block_stale"))
    return _check("network_block", issues, "network_block_applied", metrics)


def _error_text(element: str, attr: str) -> ColumnElement[bool]:
    value = _text(element, attr)
    return and_(value.isnot(None), value.notin_(_NO_ERROR))


def _control_on(element: str) -> ColumnElement[bool]:
    return and_(
        Device.last_status_at.isnot(None),
        _has(element),
        _text(element, "state").is_distinct_from("unavailable"),
        _text(element, "mode").is_distinct_from("off"),
    )


def control_warning_expr() -> ColumnElement[bool]:
    """SQL twin of the ``warning`` outcomes of :func:`device_control_check`, :func:`firewall_check`,
    :func:`disk_encryption_check` and :func:`network_block_check`."""
    escrow_pending = func.jsonb_path_exists(
        Device.status_snapshot,
        cast('$.diskEncryption.volumes[*] ? (@.escrowed == false && @.recoveryKeyIds != "")', JSONPATH),
    )
    boot_config = func.jsonb_path_exists(
        Device.status_snapshot,
        cast(
            '$.diskEncryption.volumes[*] ? (@.kind == "os" && (@.reason starts with "boot_config_"'
            ' || @.blocked starts with "boot_config_"))',
            JSONPATH,
        ),
    )
    return or_(
        and_(
            _control_on("deviceControl"),
            or_(
                _text("deviceControl", "stale") == "true",
                _error_text("deviceControl", "tamper"),
                _error_text("deviceControl", "policyError"),
            ),
        ),
        and_(
            _control_on("firewallPolicy"),
            _text("firewallPolicy", "state").is_distinct_from("off"),
            or_(
                _text("firewallPolicy", "state").in_(("error", "stale")),
                _text("firewallPolicy", "hasError") == "true",
                _error_text("firewallPolicy", "conflicts"),
            ),
        ),
        and_(
            _control_on("diskEncryption"),
            or_(
                _error_text("diskEncryption", "policyError"),
                and_(
                    _error_text("diskEncryption", "error"),
                    func.coalesce(_text("diskEncryption", "capability"), "").notin_(DISK_UNSUPPORTED_CAPABILITIES),
                ),
                _text("diskEncryption", "escrowVerify") == "error",
                func.coalesce(escrow_pending, False),
                func.coalesce(boot_config, False),
            ),
        ),
        and_(
            _control_on("networkBlock"),
            _text("networkBlock", "state").is_distinct_from("off"),
            or_(
                _text("networkBlock", "state").in_(("error", "stale")),
                _error_text("networkBlock", "lastError"),
            ),
        ),
    )
