"""Sensor silenced: the platform's dead-man's switch (docs/features/sensor-silenciado.md).

Incident of 2026-11-06: root stopped the agent's services and removed the execute bit of its binaries. The
agent's own alerts (``SENSOR-STOPPING``, ``SENSOR-DOWN``, ``SENSOR-TAMPER-INTEGRITY``) never arrived: the uplink
died first. Only the platform can see that silence, so it raises the alert itself.

The API's periodic maintenance (``openedr/api/app.py``) calls :func:`run_once` every cycle. Under a transaction
advisory lock (one API worker per cycle; the others skip), it:

1. **opens** an episode for every ``active`` device that was heard from (``last_seen_at``) and whose last contact
   — the latest of ``device.last_seen_at``, ``device_presence.polled_at``, ``stream_seen_at`` and
   ``stream_closed_at`` (when the gateway saw its push stream end) — is older than its threshold: a HIGH
   ``SENSOR-SILENCED`` alert (``source='platform'``, T1562.001) and ``device.silenced_since`` = that contact. The
   threshold and severity depend on the device class (:func:`device_kind`): a server 10 min / high, a
   workstation or laptop (sleep is normal) 60 min / medium, both per tenant (``tenant.silence_*``, NULL = the
   ``OPENEDR_SILENCE_*`` default). Exempt: a tenant with the alert off, a device isolated by the platform
   (``isolation_state`` pending/isolated/release pending), a device with a valid maintenance window (a signed
   maintenance token whose window is open, ``routes_maintenance``), a device that left ``active`` (uninstalled,
   revoked, superseded, blocked), and a silence older than ``silence_max_age_s`` when first seen (no flood of
   old silences when the feature is deployed).
   **One alert per episode**: ``external_id`` = ``SENSOR-SILENCED:<last contact, epoch s>`` (unique per device),
   and a device already silenced is not looked at again until it talks.
2. **marks the return** when the device talks again (contact after ``silenced_since``) or leaves ``active``:
   the device's ``silenced_*`` are cleared (health is good again at once) and the alert gets ``returned_at``.
3. **concludes** the episode ``silence_return_grace_s`` after the return (time for the alerts the agent journaled
   while cut off to arrive): the alerts of the device observed from 10 min before the silence to the end of the
   grace go to ``summary.reported`` and to a system note. Tamper evidence among them (a ``SENSOR-TAMPER-*``, a
   ``SENSOR-STOPPING`` with ``authorized=false``, a self-heal that repaired or failed to repair the agent's
   files) keeps the alert open and raises it to at least HIGH; without any, an alert nobody has touched
   (``new``) is resolved automatically (audited ``alert.auto_resolve``); one under analysis only gets the note.
   A device that left ``active`` while silent: revoked, superseded or blocked (operator/platform actions) are
   resolved; deregistered (the agent uninstalled itself without an open maintenance window) stays open.
"""

import logging
import uuid
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, exists, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr import audit
from openedr.alerts import PLATFORM_SOURCE, SENSOR_SILENCED, SENSOR_TAMPER_PREFIX, alert_category
from openedr.db import session_scope
from openedr.metrics import ALERTS_CREATED
from openedr.models import (
    INCLUDE_DELETED,
    SEVERITY_RANK,
    Alert,
    AlertHistory,
    AlertNote,
    Device,
    DevicePresence,
    DeviceState,
    IsolationState,
    MaintenanceToken,
    Tenant,
)
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso, to_utc, utc_now

log = logging.getLogger(__name__)

LOCK_KEY = 0x53494C454E43  # "SILENC": one API worker runs the job per cycle
SERVER, WORKSTATION = "server", "workstation"
SILENCED, RETURNED, CLOSED = "silenced", "returned", "closed"
EXEMPT_ISOLATION = (
    IsolationState.ISOLATION_PENDING.value,
    IsolationState.ISOLATED.value,
    IsolationState.RELEASE_PENDING.value,
)
# Tags that say what the host is (``device.tags``, set at enrollment or in the console): a key that names the class,
# or a key whose value does.
WORKSTATION_TAGS = frozenset({"laptop", "notebook", "workstation", "desktop"})
WORKSTATION_VALUES = frozenset({"laptop", "notebook", "workstation", "desktop", "estacao", "estação"})
SERVER_VALUES = frozenset({"server", "servidor"})
CLASS_TAG_KEYS = ("device_type", "type", "class", "role", "tipo", "classe")
REPORT_LOOKBACK = timedelta(minutes=10)  # the last gasp leaves just before the uplink dies
MAX_REPORTED = 20
BATCH = 500
SYSTEM_ACTOR = "system:sensor-silenced"
RESOLVING_STATES = (DeviceState.REVOKED.value, DeviceState.SUPERSEDED.value, DeviceState.BLOCKED.value)


@dataclass(frozen=True)
class TenantSilence:
    enabled: bool
    server_after_s: int
    workstation_after_s: int
    workstation_severity: str

    def after_s(self, kind: str) -> int:
        return self.server_after_s if kind == SERVER else self.workstation_after_s

    def severity(self, kind: str) -> str:
        return "high" if kind == SERVER else self.workstation_severity


def tenant_config(tenant: Tenant, settings: Settings | None = None) -> TenantSilence:
    s = settings or get_settings()
    return TenantSilence(
        enabled=tenant.silence_enabled is not False,
        server_after_s=tenant.silence_server_after_s or s.silence_server_after_s,
        workstation_after_s=tenant.silence_workstation_after_s or s.silence_workstation_after_s,
        workstation_severity=tenant.silence_workstation_severity or s.silence_workstation_severity,
    )


def device_kind(device: Device) -> str:
    """``workstation`` (sleep is normal) or ``server``. A tag wins (``laptop``, ``device_type:workstation``,
    ``tipo:servidor``…), then the ``isServer`` the agent reported; a host that never said is a server (the
    stricter threshold: Linux hosts under EDR are mostly servers)."""
    tags = device.tags if isinstance(device.tags, dict) else {}
    for key in CLASS_TAG_KEYS:
        value = str(tags.get(key) or "").strip().lower()
        if value in WORKSTATION_VALUES:
            return WORKSTATION
        if value in SERVER_VALUES:
            return SERVER
    if any(str(k).lower() in WORKSTATION_TAGS for k in tags):
        return WORKSTATION
    is_server = device.is_server
    if is_server is None:
        reported = (device.status_snapshot or {}).get("isServer")
        is_server = reported if isinstance(reported, bool) else None
    return WORKSTATION if is_server is False else SERVER


def contact_expr() -> Any:
    """The device's last contact of any kind (PostgreSQL's GREATEST ignores NULLs); needs the outer join on
    ``device_presence``."""
    return func.greatest(
        Device.last_seen_at,
        DevicePresence.polled_at,
        DevicePresence.stream_seen_at,
        DevicePresence.stream_closed_at,
    )


def maintenance_open(now: datetime) -> Any:
    """A signed maintenance token of the device whose window is open (routes_maintenance): stopping or removing
    the agent is authorized now."""
    return exists(
        select(MaintenanceToken.id).where(
            MaintenanceToken.device_id == Device.id,
            MaintenanceToken.state == "signed",
            MaintenanceToken.not_before <= now,
            MaintenanceToken.not_after > now,
        )
    )


@dataclass
class Result:
    opened: int = 0
    returned: int = 0
    concluded: int = 0


def run_once(now: datetime | None = None) -> Result:
    """One cycle of the job, in its own transaction. Does nothing when another worker holds the lock."""
    now = now or utc_now()
    with session_scope() as db:
        if not db.scalar(select(func.pg_try_advisory_xact_lock(LOCK_KEY))):
            return Result()
        return run(db, now)


def run(db: Session, now: datetime, tenants: Collection[uuid.UUID] | None = None) -> Result:
    """``tenants``: only these tenants (the tests; operations), every tenant when None."""
    result = Result()
    result.opened = open_episodes(db, now, tenants)
    result.returned = mark_returns(db, now, tenants)
    result.concluded = conclude(db, now, tenants)
    if result.opened or result.returned or result.concluded:
        log.info(
            "sensor silenced: %d opened, %d returned, %d concluded",
            result.opened,
            result.returned,
            result.concluded,
        )
    return result


# ------------------------------------------------------------------------------ 1. open


def open_episodes(db: Session, now: datetime, only: Collection[uuid.UUID] | None = None) -> int:
    settings = get_settings()
    query = select(Tenant).where(Tenant.disabled_at.is_(None), Tenant.purged_at.is_(None), Tenant.silence_enabled)
    if only is not None:
        query = query.where(Tenant.id.in_(list(only)))
    tenants = {t.id: tenant_config(t, settings) for t in db.execute(query).scalars()}
    if not tenants:
        return 0
    shortest = min(min(c.server_after_s, c.workstation_after_s) for c in tenants.values())
    contact = contact_expr().label("contact")
    rows = db.execute(
        select(Device, contact)
        .outerjoin(DevicePresence, DevicePresence.device_id == Device.id)
        .where(
            Device.tenant_id.in_(list(tenants)),
            Device.state == DeviceState.ACTIVE.value,
            Device.silenced_since.is_(None),
            Device.last_seen_at.isnot(None),
            Device.isolation_state.notin_(EXEMPT_ISOLATION),
            contact_expr() < now - timedelta(seconds=shortest),
            contact_expr() >= now - timedelta(seconds=settings.silence_max_age_s),
            ~maintenance_open(now),
        )
        .order_by(Device.id)
        .limit(BATCH)
    ).all()
    opened = 0
    for device, last in rows:
        config = tenants[device.tenant_id]
        kind = device_kind(device)
        last = to_utc(last)
        if (now - last).total_seconds() <= config.after_s(kind):
            continue
        opened += _open(db, device, kind, last, config, now)
    return opened


def _open(db: Session, device: Device, kind: str, last: datetime, config: TenantSilence, now: datetime) -> int:
    severity = config.severity(kind)
    after_s = config.after_s(kind)
    minutes = max(1, after_s // 60)
    kind_label = "servidor" if kind == SERVER else "estação de trabalho"
    presence = db.get(DevicePresence, device.id)
    summary = {
        "hostname": device.hostname[:255],
        "device_kind": kind,
        "silence_state": SILENCED,
        "silenced_since": iso(last),
        "threshold_s": str(after_s),
        "last_seen_at": iso(device.last_seen_at) or "",
        "last_command_poll_at": iso(presence.polled_at) if presence and presence.polled_at else "",
        "push_stream_closed_at": iso(presence.stream_closed_at) if presence and presence.stream_closed_at else "",
        "details": f"O dispositivo ({kind_label}) parou de falar com a plataforma às {_hhmm(last)} UTC e está "
        f"calado há mais de {minutes} min, fora de janela de manutenção, sem isolamento e sem desinstalação pela "
        "plataforma. Pode ser o agente parado ou adulterado (o alerta do próprio agente não chega com o enlace "
        "caído), o host desligado ou sem rede. Verifique o host; quando ele voltar, o que o agente registrou "
        "enquanto calado aparece aqui.",
    }
    title = f"Sensor silenciado: sem contato com a plataforma há mais de {minutes} min"
    alert_id = db.execute(
        pg_insert(Alert)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            source=PLATFORM_SOURCE,
            external_id=f"{SENSOR_SILENCED}:{int(last.timestamp())}",
            group_key=f"policy:{SENSOR_SILENCED}",
            severity=severity,
            severity_rank=SEVERITY_RANK[severity],
            title=title,
            policy_id=SENSOR_SILENCED,
            mitre=["T1562.001"],
            summary=summary,
            raw={},
            event_id="",
            observed_at=now,
            first_seen=last,
            last_seen=now,
        )
        .on_conflict_do_nothing(constraint="uq_alert_external")
        .returning(Alert.id)
    ).scalar()
    created = alert_id is not None
    if not created:
        # The same episode again (a cleared device whose contact did not move): take the existing alert while it
        # is still silenced, never open a second one. A deleted one (openedr/deletion.py) also counts: the episode is
        # marked (the job stops retrying it) and its alert stays deleted; the return then finds no alert to update.
        existing = db.execute(
            select(Alert.id, Alert.summary)
            .where(
                Alert.tenant_id == device.tenant_id,
                Alert.device_id == device.id,
                Alert.source == PLATFORM_SOURCE,
                Alert.external_id == f"{SENSOR_SILENCED}:{int(last.timestamp())}",
            )
            .execution_options(**INCLUDE_DELETED)
        ).first()
        if existing is None or (existing.summary or {}).get("silence_state") != SILENCED:
            return 0
        alert_id = existing.id
    db.execute(
        update(Device)
        .where(Device.id == device.id, Device.silenced_since.is_(None), Device.state == DeviceState.ACTIVE.value)
        .values(silenced_since=last, silenced_kind=kind, silence_alert_id=alert_id)
    )
    if created:
        ALERTS_CREATED.inc()
    return int(created)


def _hhmm(value: datetime) -> str:
    return to_utc(value).strftime("%H:%M")


# ------------------------------------------------------------------------------ 2. return


def mark_returns(db: Session, now: datetime, only: Collection[uuid.UUID] | None = None) -> int:
    contact = contact_expr().label("contact")
    query = (
        select(Device, contact)
        .outerjoin(DevicePresence, DevicePresence.device_id == Device.id)
        .where(Device.silenced_since.isnot(None))
    )
    if only is not None:
        query = query.where(Device.tenant_id.in_(list(only)))
    rows = db.execute(query.order_by(Device.id).limit(BATCH)).all()
    returned = 0
    for device, last in rows:
        since = to_utc(device.silenced_since)
        removed = device.state != DeviceState.ACTIVE.value
        back = last is not None and to_utc(last) > since
        if not (removed or back):
            continue
        alert = db.get(Alert, device.silence_alert_id) if device.silence_alert_id else None
        device.silenced_since = device.silenced_kind = device.silence_alert_id = None
        returned += 1
        if alert is None or (alert.summary or {}).get("silence_state") != SILENCED:
            continue
        at = to_utc(last) if back and last is not None else now
        summary = {
            **(alert.summary or {}),
            "silence_state": RETURNED,
            "returned_at": iso(at),
            "silence_duration_s": str(max(0, int((at - since).total_seconds()))),
        }
        if removed:
            summary["device_state"] = device.state
        alert.summary = summary
        alert.last_seen = max(to_utc(alert.last_seen), at)
        alert.updated_at = now
        if removed:
            _conclude_one(db, alert, device, now)
    return returned


# ------------------------------------------------------------------------------ 3. conclude


def is_tamper_evidence(policy_id: str, summary: dict[str, Any]) -> bool:
    """What the device reported on return that says the silence was tampering, not a power cut."""
    if policy_id.startswith(SENSOR_TAMPER_PREFIX):
        return True
    if policy_id in ("SENSOR-STOPPING", "SENSOR-DOWN"):
        authorized = str(summary.get("authorized") or "")
        # Not authorized, or "authorized" only by the host (the installer base root can forge, §18.2).
        if authorized == "false" or (authorized == "true" and summary.get("authorization_check") == "unverified"):
            return True
    if summary.get("device_signature") in ("invalid", "key_mismatch"):
        return True
    return policy_id in ("SENSOR-SELF-HEALED", "SENSOR-SELF-HEAL-FAILED")


def conclude(db: Session, now: datetime, only: Collection[uuid.UUID] | None = None) -> int:
    grace = timedelta(seconds=get_settings().silence_return_grace_s)
    query = select(Alert).where(
        Alert.policy_id == SENSOR_SILENCED,
        Alert.source == PLATFORM_SOURCE,
        Alert.summary["silence_state"].astext == RETURNED,
    )
    if only is not None:
        query = query.where(Alert.tenant_id.in_(list(only)))
    alerts = db.execute(query.order_by(Alert.id).limit(BATCH)).scalars().all()
    done = 0
    for alert in alerts:
        returned_at = _parse((alert.summary or {}).get("returned_at")) or now
        if now < returned_at + grace:
            continue
        device = db.get(Device, alert.device_id)
        if device is None:
            continue
        _conclude_one(db, alert, device, now)
        done += 1
    return done


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError:
        return None


def reported_alerts(db: Session, alert: Alert, now: datetime) -> list[Alert]:
    """The device's agent alerts (category ``agent_tamper``) observed from just before the silence to the end of
    the grace after the return: the last gasp and what the agent journaled while it was cut off."""
    summary = alert.summary or {}
    since = _parse(summary.get("silenced_since")) or to_utc(alert.first_seen)
    until = (_parse(summary.get("returned_at")) or now) + timedelta(seconds=get_settings().silence_return_grace_s)
    rows = (
        db.execute(
            select(Alert)
            .where(
                Alert.tenant_id == alert.tenant_id,
                Alert.device_id == alert.device_id,
                Alert.id != alert.id,
                Alert.policy_id != SENSOR_SILENCED,
                Alert.policy_id.like("SENSOR-%"),  # the agent's own alerts; alert_category below keeps the tamper ones
                and_(Alert.observed_at >= since - REPORT_LOOKBACK, Alert.observed_at <= until),
            )
            .order_by(Alert.observed_at)
            .limit(MAX_REPORTED * 2)
        )
        .scalars()
        .all()
    )
    return [a for a in rows if alert_category(a.policy_id)][:MAX_REPORTED]


def _reported_view(a: Alert) -> dict[str, str]:
    s = a.summary or {}
    return {
        "id": str(a.id),
        "policy_id": a.policy_id,
        "title": a.title,
        "severity": a.severity,
        "observed_at": iso(a.observed_at) or "",
        "authorized": str(s.get("authorized") or ""),
        "component": str(s.get("component") or ""),
        "requested_by_user": str(s.get("requested_by_user") or ""),
        "requested_by_uid": str(s.get("requested_by_uid") or ""),
        "authorization_check": str(s.get("authorization_check") or ""),
        "device_signature": str(s.get("device_signature") or ""),
        "evidence": "true" if is_tamper_evidence(a.policy_id, s) else "false",
    }


def _conclude_one(db: Session, alert: Alert, device: Device, now: datetime) -> None:
    summary = dict(alert.summary or {})
    reported = [_reported_view(a) for a in reported_alerts(db, alert, now)]
    evidence = [r for r in reported if r["evidence"] == "true"]
    removed = device.state != DeviceState.ACTIVE.value or summary.get("device_state") not in (None, "", "active")
    duration_text = str(summary.get("silence_duration_s") or "")
    duration = int(duration_text) if duration_text.isdigit() else 0
    minutes = max(1, round(duration / 60)) if duration else 0
    lines: list[str] = []
    if removed:
        state = summary.get("device_state") or device.state
        lines.append(f"O dispositivo saiu do estado ativo ({state}) enquanto estava silenciado.")
        outcome = "device_removed"
    else:
        lines.append(
            f"O dispositivo voltou a falar com a plataforma às {_hhmm(_parse(summary.get('returned_at')) or now)} "
            f"UTC, após cerca de {minutes} min de silêncio."
        )
        outcome = "tamper_reported" if evidence else "returned_clean"
    if reported:
        lines.append("Ao voltar, o agente relatou:")
        for r in reported:
            extra = ""
            if r["authorized"] == "false":
                extra = " [NÃO autorizada]"
            elif r["authorized"] == "true":
                extra = " [autorizada]" if r["authorization_check"] != "unverified" else " [autorizada só no host]"
            lines.append(f"- {r['observed_at']} {r['policy_id']}: {r['title']}{extra}")
    else:
        lines.append("O agente não relatou parada, queda nem adulteração no período.")
    if evidence:
        lines.append("Há indícios de adulteração do agente: o alerta continua aberto.")
    summary.update(
        silence_state=CLOSED,
        outcome=outcome,
        reported=reported,
        tamper_reported="true" if evidence else "false",
    )
    alert.summary = summary
    alert.updated_at = now
    change: dict[str, Any] = {"silence": outcome}
    if evidence and alert.severity_rank < SEVERITY_RANK["high"]:
        change["severity"] = [alert.severity, "high"]
        alert.severity, alert.severity_rank = "high", SEVERITY_RANK["high"]
    resolve = alert.status == "new" and (
        (outcome == "returned_clean")
        or (outcome == "device_removed" and not evidence and device.state in RESOLVING_STATES)
    )
    if resolve:
        resolution = (
            "Resolvido automaticamente: o dispositivo voltou a se comunicar e não relatou adulteração."
            if outcome == "returned_clean"
            else f"Resolvido automaticamente: o dispositivo foi retirado pela plataforma ({device.state})."
        )
        change["status"] = [alert.status, "resolved"]
        alert.status, alert.resolution, alert.closed_at, alert.closed_by = "resolved", resolution, now, None
        lines.append(resolution)
    db.add(AlertNote(alert_id=alert.id, tenant_id=alert.tenant_id, author_id=None, body="\n".join(lines)))
    db.add(AlertHistory(alert_id=alert.id, tenant_id=alert.tenant_id, actor=SYSTEM_ACTOR, change=change))
    if resolve:
        audit.record(
            db,
            action="alert.auto_resolve",
            actor_type="system",
            actor_id="sensor-silenced",
            tenant_id=alert.tenant_id,
            target_type="alert",
            target_id=str(alert.id),
            detail={"policy_id": SENSOR_SILENCED, "outcome": outcome, "device_id": str(alert.device_id)},
        )
