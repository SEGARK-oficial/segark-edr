"""Alert triage. Alerts are created by the gateway from the agent's detections/av_events rows."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import ColumnElement, Select, String, and_, case, cast, func, literal, or_, select
from sqlalchemy.orm import Session

from openedr import attack, audit, deletion, reputation
from openedr.alerts import (
    AGENT_TAMPER,
    AGENT_TAMPER_POLICIES,
    ALERT_CATEGORIES,
    CONTROL_POLICY_IDS,
    ORIGIN_KEYS,
    SENSOR_TAMPER_PREFIX,
)
from openedr.alerts import alert_category as category_of
from openedr.api.paging import decode_cursor, encode_cursor, parse_time
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import (
    ALERT_SEVERITIES,
    CLOSED_ALERT_STATUSES,
    Alert,
    AlertHistory,
    AlertNote,
    AlertStatus,
    Device,
    InvestigationCase,
    User,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api/alerts", tags=["alerts"])
OPEN_STATUSES = (AlertStatus.NEW.value, AlertStatus.IN_PROGRESS.value)
ALERT_SOURCES = ("detection", "av", "platform", "policy")
# Alertas das políticas de controle: alert.details = {module, event} (docs/features/politicas-de-controle.md §4).
POLICY_MODULES = ("device_control", "disk_encryption", "firewall", "network_block")
DETAIL_ONLY = ("context", "ransomware", "repeat_ids")


def category_expr() -> ColumnElement[Any]:
    """SQL twin of :func:`openedr.alerts.alert_category`."""
    tamper = or_(
        Alert.policy_id.in_(sorted(AGENT_TAMPER_POLICIES)),
        Alert.policy_id.like(f"{SENSOR_TAMPER_PREFIX}%"),
    )
    control = [(Alert.policy_id.in_(sorted(ids)), literal(category)) for category, ids in CONTROL_POLICY_IDS.items()]
    return case((tamper, literal(AGENT_TAMPER)), *control, else_=None)


def policy_details(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    """``{module, event}`` de um alerta das políticas de controle (fonte ``policy`` ou o firewall da plataforma)."""
    if not isinstance(summary, dict) or summary.get("module") not in POLICY_MODULES:
        return None
    event = summary.get("event")
    return {"module": summary["module"], "event": event if isinstance(event, dict) else {}}


def alert_view(
    a: Alert,
    hostname: str | None = None,
    device_os: str | None = None,
    *,
    device_deleted: bool = False,
    case_deleted: bool = False,
) -> dict[str, Any]:
    """``device_os``: the device's platform (``linux`` | ``windows``), so the console shows the context of that
    system only; None where the caller did not read the device.

    Logical delete (openedr/deletion.py): the detections of a deleted device stay in the queue with its hostname and
    ``device_deleted`` (the console shows "dispositivo excluído" instead of a link); an alert whose case is deleted
    shows no case (``case_id`` None, ``case_deleted`` true) until the case is restored."""
    return {
        "id": str(a.id),
        "device_id": str(a.device_id),
        "hostname": hostname,
        "device_os": device_os,
        "device_deleted": device_deleted,
        "source": a.source,
        "external_id": a.external_id,
        "group_key": a.group_key,
        "severity": a.severity,
        "title": a.title,
        "policy_id": a.policy_id,
        # agent_tamper = "Adulteração do agente" (SENSOR-SILENCED, SENSOR-STOPPING/DOWN, SENSOR-TAMPER-*,
        # self-heal), None otherwise.
        "category": category_of(a.policy_id),
        "mitre": a.mitre,
        "status": a.status,
        "assignee_id": str(a.assignee_id) if a.assignee_id else None,
        "case_id": str(a.case_id) if a.case_id and not case_deleted else None,
        "case_deleted": bool(a.case_id) and case_deleted,
        "resolution": a.resolution,
        "first_seen": iso(a.first_seen),
        "last_seen": iso(a.last_seen),
        "observed_at": iso(a.observed_at),
        "closed_at": iso(a.closed_at),
        # The parsed detection context (lineage up to 32 nodes) and the RansomGuard detail (processes, files,
        # rollback steps) are served by the detail only.
        "summary": None if a.summary is None else {k: v for k, v in a.summary.items() if k not in DETAIL_ONLY},
        "details": policy_details(a.summary),
        "event_id": a.event_id,
    }


def _csv(value: str | None, allowed: tuple[str, ...] | set[str], field: str) -> list[str]:
    if not value:
        return []
    items = [v.strip() for v in value.split(",") if v.strip()]
    bad = [v for v in items if v not in allowed]
    if bad:
        raise ApiError(400, "invalid_request", f"unknown {field}: {', '.join(bad)}")
    return items


def _alert(db: Session, principal: Principal, alert_id: uuid.UUID, lock: bool = False) -> Alert:
    query = select(Alert).where(Alert.id == alert_id, Alert.tenant_id == principal.tenant_id)
    if lock:
        query = query.with_for_update()
    alert = db.execute(query).scalar_one_or_none()
    if alert is None:
        raise ApiError(404, "not_found", "alert not found")
    return alert


@dataclass
class AlertFilters:
    """Validated filters shared by the list and the facets; each one is also a facet."""

    statuses: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    device_id: uuid.UUID | None = None
    assignee_id: uuid.UUID | None = None
    case_id: uuid.UUID | None = None
    unassigned: bool = False
    mitre: str | None = None
    policy_id: str | None = None
    categories: list[str] = field(default_factory=list)
    threat_sources: list[str] = field(default_factory=list)
    q: str | None = None
    start: datetime | None = None
    end: datetime | None = None


def alert_filters(
    status: str | None = None,
    severity: str | None = None,
    device_id: uuid.UUID | None = None,
    source: str | None = None,
    q: str | None = None,
    mitre: str | None = None,
    policy_id: str | None = None,
    assignee_id: uuid.UUID | None = None,
    case_id: uuid.UUID | None = None,
    unassigned: bool = False,
    threat_source: str | None = None,
    category: str | None = None,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
) -> AlertFilters:
    """FastAPI dependency: the query string of GET /api/alerts and GET /api/alerts/facets."""
    if policy_id is not None and (len(policy_id) > 160 or not policy_id.isprintable()):
        raise ApiError(400, "invalid_request", "policy_id must be printable and at most 160 characters")
    return AlertFilters(
        statuses=_csv(status, {s.value for s in AlertStatus}, "status"),
        severities=_csv(severity, ALERT_SEVERITIES, "severity"),
        sources=_csv(source, ALERT_SOURCES, "source"),
        device_id=device_id,
        assignee_id=assignee_id,
        case_id=case_id,
        unassigned=unassigned,
        # Alert.mitre is stored in ATT&CK v20.1 (openedr/attack.py): a link with a former id finds the same alerts.
        mitre=attack.canonical((mitre or "").strip()[:32]) or None,
        policy_id=policy_id or None,
        categories=_csv(category, ALERT_CATEGORIES, "category"),
        threat_sources=_csv(threat_source, reputation.THREAT_SOURCES, "threat_source"),
        q=(q or "").strip()[:200] or None,
        start=parse_time(from_, "from"),
        end=parse_time(to, "to"),
    )


def _conditions(f: AlertFilters, tenant_id: uuid.UUID, skip: str | None = None) -> list[ColumnElement[bool]]:
    """WHERE clauses (the query joins Device); ``skip`` leaves one facet's own filter out."""
    where: list[ColumnElement[bool]] = [Alert.tenant_id == tenant_id]
    if f.statuses and skip != "status":
        where.append(Alert.status.in_(f.statuses))
    if f.severities and skip != "severity":
        where.append(Alert.severity.in_(f.severities))
    if f.sources and skip != "source":
        where.append(Alert.source.in_(f.sources))
    if f.device_id and skip != "device":
        where.append(Alert.device_id == f.device_id)
    if f.assignee_id:
        where.append(Alert.assignee_id == f.assignee_id)
    if f.case_id:
        # A deleted case lists nothing (the subquery hides it, openedr.models).
        where.append(Alert.case_id == f.case_id)
        where.append(Alert.case_id.in_(select(InvestigationCase.id).where(InvestigationCase.id == f.case_id)))
    if f.unassigned:
        where.append(Alert.assignee_id.is_(None))
    if f.mitre and skip != "mitre":
        where.append(Alert.mitre.contains([f.mitre]))
    if f.policy_id and skip != "policy":
        where.append(Alert.policy_id == f.policy_id)
    if f.categories and skip != "category":
        where.append(category_expr().in_(f.categories))
    if f.threat_sources and skip != "threat_source":
        where.append(Alert.summary["threat_source"].astext.in_(f.threat_sources))
    if f.q:
        pattern = "%" + f.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(
            or_(
                Alert.title.ilike(pattern, escape="\\"),
                Alert.policy_id.ilike(pattern, escape="\\"),
                cast(Alert.summary["exe"], String).ilike(pattern, escape="\\"),
                cast(Alert.summary["cmdline"], String).ilike(pattern, escape="\\"),
                Device.hostname.ilike(pattern, escape="\\"),
            )
        )
    if f.start and skip != "time":
        where.append(Alert.last_seen >= f.start)
    if f.end and skip != "time":
        where.append(Alert.last_seen < f.end)
    return where


def _joined(*columns: Any) -> Select[Any]:
    return select(*columns).select_from(Alert).join(Device, Device.id == Alert.device_id)


@router.get("")
def list_alerts(
    limit: int = 50,
    cursor: str | None = None,
    sort: Literal["recent", "priority", "oldest"] = "recent",
    filters: AlertFilters = Depends(alert_filters),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit = max(1, min(limit, 200))
    query = (
        _joined(Alert, Device.hostname, Device.os, Device.deleted_at, User.full_name, User.username)
        .outerjoin(User, and_(User.id == Alert.assignee_id, User.tenant_id == Alert.tenant_id))
        .where(*_conditions(filters, principal.tenant_id))
    )
    time_col = Alert.first_seen if sort == "oldest" else Alert.last_seen
    order = (time_col.asc(), Alert.id.asc()) if sort == "oldest" else (time_col.desc(), Alert.id.desc())
    if sort == "priority":
        order = (Alert.severity_rank.desc(), *order)
    if (after := decode_cursor(cursor, 3 if sort == "priority" else 2)) is not None:
        seen = parse_time(after[0], "cursor")
        try:
            last_id = uuid.UUID(after[1])
            rank = int(after[2]) if sort == "priority" else 0
        except ValueError as exc:
            raise ApiError(400, "invalid_cursor", "malformed cursor") from exc
        if seen is None:
            raise ApiError(400, "invalid_cursor", "malformed cursor")
        if sort == "oldest":
            after_time = or_(time_col > seen, and_(time_col == seen, Alert.id > last_id))
        else:
            after_time = or_(time_col < seen, and_(time_col == seen, Alert.id < last_id))
        if sort == "priority":
            after_time = or_(Alert.severity_rank < rank, and_(Alert.severity_rank == rank, after_time))
        query = query.where(after_time)
    rows = db.execute(query.order_by(*order).limit(limit + 1)).all()
    gone_cases = deletion.deleted_case_ids(db, [r[0].case_id for r in rows[:limit]])
    items = [
        {
            **alert_view(a, host, os, device_deleted=gone is not None, case_deleted=a.case_id in gone_cases),
            "assignee_name": full or username,
        }
        for a, host, os, gone, full, username in rows[:limit]
    ]
    next_cursor = None
    if len(rows) > limit:
        last = rows[limit - 1][0]
        at = last.first_seen if sort == "oldest" else last.last_seen
        parts = [iso(at), str(last.id)]
        if sort == "priority":
            parts.append(str(last.severity_rank))
        next_cursor = encode_cursor(*parts)
    return {"items": items, "next_cursor": next_cursor}


FACET_TOP = 25
HISTOGRAM_DEFAULT = timedelta(days=7)
HISTOGRAM_MAX = timedelta(days=366)


def severity_histogram(db: Session, f: AlertFilters, tenant_id: uuid.UUID) -> dict[str, Any]:
    """Alerts per time bucket and severity, within every filter; without a range: the last 7 days."""
    end = f.end or utc_now()
    start = f.start or end - HISTOGRAM_DEFAULT
    start = max(start, end - HISTOGRAM_MAX)
    unit, step = ("hour", timedelta(hours=1)) if end - start <= timedelta(hours=48) else ("day", timedelta(days=1))
    bucket = func.date_trunc(unit, func.timezone("UTC", Alert.last_seen)).label("b")
    sub = (
        _joined(bucket, Alert.severity)
        .where(*_conditions(f, tenant_id, skip="time"), Alert.last_seen >= start, Alert.last_seen < end)
        .subquery()
    )
    rows = db.execute(select(sub.c.b, sub.c.severity, func.count()).group_by(sub.c.b, sub.c.severity)).all()
    counts: dict[datetime, dict[str, int]] = {}
    for b, severity, n in rows:
        counts.setdefault(b.replace(tzinfo=UTC), {})[severity] = n
    first = start.replace(minute=0, second=0, microsecond=0)
    if unit == "day":
        first = first.replace(hour=0)
    items = []
    t = first
    while t < end and len(items) < 400:
        items.append({"ts": iso(t), "counts": counts.get(t, {})})
        t += step
    return {"bucket": unit, "from": iso(start), "to": iso(end), "items": items}


@router.get("/facets")
def alert_facets(
    filters: AlertFilters = Depends(alert_filters),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Counts per severity, status, source, MITRE technique, device and detector (policy/rule),
    each within the other filters, plus the severity histogram (the detections facet panel).

    A constant number of grouped queries, whatever the number of alerts."""
    tid = principal.tenant_id

    def grouped(column: ColumnElement[Any], skip: str, top: bool = False) -> list[dict[str, Any]]:
        sub = _joined(column.label("v")).where(*_conditions(filters, tid, skip)).subquery()
        query = select(sub.c.v, func.count()).group_by(sub.c.v).order_by(func.count().desc(), sub.c.v)
        rows = db.execute(query.limit(FACET_TOP) if top else query).all()
        return [{"value": v, "count": n} for v, n in rows if v not in (None, "")]

    def zero_filled(found: list[dict[str, Any]], domain: tuple[str, ...] | list[str]) -> list[dict[str, Any]]:
        counts = {x["value"]: x["count"] for x in found}
        return [{"value": v, "count": counts.get(v, 0)} for v in domain]

    devices = grouped(Alert.device_id, "device", top=True)
    names = dict(
        db.execute(
            select(Device.id, Device.hostname).where(
                Device.tenant_id == tid, Device.id.in_([d["value"] for d in devices])
            )
        ).all()
    )
    total = db.execute(
        select(func.count()).select_from(_joined(Alert.id).where(*_conditions(filters, tid)).subquery())
    ).scalar_one()
    # The queue's "affected devices" (the device facet lists only the top ones).
    devices_total = db.execute(
        _joined(func.count(func.distinct(Alert.device_id))).where(*_conditions(filters, tid))
    ).scalar_one()
    return {
        "total": total,
        "devices_total": devices_total,
        "critical_unassigned": db.scalar(
            select(func.count())
            .select_from(Alert)
            .where(
                Alert.tenant_id == tid,
                Alert.assignee_id.is_(None),
                Alert.severity == "critical",
                Alert.status.in_(OPEN_STATUSES),
            )
        ),
        "facets": {
            "severity": zero_filled(grouped(Alert.severity, "severity"), ALERT_SEVERITIES),
            "status": zero_filled(grouped(Alert.status, "status"), [s.value for s in AlertStatus]),
            "source": zero_filled(grouped(Alert.source, "source"), ALERT_SOURCES),
            "mitre": grouped(func.jsonb_array_elements_text(Alert.mitre), "mitre", top=True),
            "device": [
                {"value": str(d["value"]), "label": names.get(d["value"]), "count": d["count"]} for d in devices
            ],
            "policy": grouped(Alert.policy_id, "policy", top=True),
            # Alert category: agent_tamper ("Adulteração do agente"), only when present.
            "category": grouped(category_expr(), "category"),
            # Detection origin (contract §7.6): only the origins present, pre-W3.7 alerts have none.
            "threat_source": grouped(Alert.summary["threat_source"].astext, "threat_source"),
        },
        "histogram": severity_histogram(db, filters, tid),
    }


@router.get("/stats")
def alert_stats(
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    start = parse_time(from_, "from")
    end = parse_time(to, "to")
    base = [Alert.tenant_id == principal.tenant_id]
    if start:
        base.append(Alert.last_seen >= start)
    if end:
        base.append(Alert.last_seen < end)
    by_status = dict(db.execute(select(Alert.status, func.count()).where(*base).group_by(Alert.status)).all())
    by_severity = dict(
        db.execute(
            select(Alert.severity, func.count()).where(*base, Alert.status.in_(OPEN_STATUSES)).group_by(Alert.severity)
        ).all()
    )
    return {
        "by_status": {s.value: by_status.get(s.value, 0) for s in AlertStatus},
        "by_severity": {s: by_severity.get(s, 0) for s in ALERT_SEVERITIES},
        "open_total": sum(by_severity.values()),
    }


@router.get("/{alert_id}")
def get_alert(
    request: Request,
    alert_id: uuid.UUID,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = _alert(db, principal, alert_id)
    device = db.execute(
        select(Device.hostname, Device.os, Device.deleted_at).where(Device.id == alert.device_id)
    ).one_or_none()
    hostname, device_os = (device.hostname, device.os) if device else (None, None)
    device_deleted = device is not None and device.deleted_at is not None
    case_deleted = alert.case_id in deletion.deleted_case_ids(db, [alert.case_id])
    notes = db.execute(
        select(AlertNote, User.username)
        .outerjoin(User, User.id == AlertNote.author_id)
        .where(AlertNote.alert_id == alert.id)
        .order_by(AlertNote.created_at)
    ).all()
    history = (
        db.execute(select(AlertHistory).where(AlertHistory.alert_id == alert.id).order_by(AlertHistory.id))
        .scalars()
        .all()
    )
    owner = db.get(User, alert.assignee_id) if alert.assignee_id else None
    owner_name = (owner.full_name or owner.username) if owner and owner.tenant_id == alert.tenant_id else None
    block = reputation_block(db, alert)
    # The raw detection (command lines, paths) is investigation data: who read it is audited (R3-08).
    audit.record(
        db,
        action="alert.read",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="alert",
        target_id=str(alert.id),
        ip=client_ip(request),
    )
    db.commit()
    return {
        **alert_view(alert, hostname, device_os, device_deleted=device_deleted, case_deleted=case_deleted),
        "assignee_name": owner_name,
        "context": (alert.summary or {}).get("context"),
        "ransomware": (alert.summary or {}).get("ransomware"),
        "raw": alert.raw,
        "notes": [
            {"id": str(n.id), "author": name, "body": n.body, "created_at": iso(n.created_at)} for n, name in notes
        ],
        "history": [{"actor": h.actor, "change": h.change, "at": iso(h.created_at)} for h in history],
        "reputation": block,
    }


def reputation_block(db: Session, alert: Alert) -> dict[str, Any]:
    """Where the detection came from (§7.6 columns) and what the cloud lookup answers for the file now."""
    summary = alert.summary or {}
    sha = str(summary.get("sha256") or "").lower()
    sha = sha if len(sha) == 64 and all(c in "0123456789abcdef" for c in sha) else ""
    current = entry = None
    if sha:
        s = get_settings()
        verdict = reputation.verdicts(
            db,
            alert.tenant_id,
            [sha],
            fleet=s.reputation_fleet_verdicts,
            fleet_min_devices=s.reputation_fleet_min_devices,
            ttl=s.reputation_ttl_s,
            unknown_ttl=s.reputation_unknown_ttl_s,
        )[sha]
        current = verdict.view()
        live = reputation.live_entry(db, alert.tenant_id, sha)
        if live is not None:
            entry = reputation.entry_view(live, reputation.entry_names(db, [live]))
    return {
        "origin": {k: str(summary.get(k) or "") for k in ORIGIN_KEYS},
        "silent": False,  # silent detections never become alerts (openedr.alerts)
        # A detect-only detection (cloud-only verdict on a system path, or the breaker open): nothing
        # was killed, blocked or quarantined. None otherwise.
        "detect_only": str(summary.get("detect_only_reason") or "circuit_open") if summary.get("detect_only") else None,
        "circuit_open": summary.get("kind") == "reputation_circuit_open",
        "sha256": sha or None,
        "current": current,
        "entry": entry,
    }


class AlertPatch(BaseModel):
    status: AlertStatus | None = None
    assignee_id: uuid.UUID | None = None
    unassign: bool = False
    resolution: str | None = Field(default=None, min_length=1, max_length=2000)


def _apply(db: Session, principal: Principal, alert: Alert, body: AlertPatch) -> dict[str, Any]:
    change: dict[str, Any] = {}
    now = utc_now()
    if body.assignee_id is not None or body.unassign:
        if body.assignee_id is not None:
            assignee = db.get(User, body.assignee_id)
            if assignee is None or assignee.tenant_id != principal.tenant_id or assignee.disabled:
                raise ApiError(400, "invalid_request", "assignee must be an active user of this tenant")
        new = None if body.unassign else body.assignee_id
        if new != alert.assignee_id:
            change["assignee_id"] = [str(alert.assignee_id) if alert.assignee_id else None, str(new) if new else None]
            alert.assignee_id = new
    if body.status is not None and body.status.value != alert.status:
        closing = body.status in CLOSED_ALERT_STATUSES
        if closing and not (body.resolution or "").strip():
            raise ApiError(400, "resolution_required", "closing an alert requires a resolution")
        change["status"] = [alert.status, body.status.value]
        alert.status = body.status.value
        if closing:
            alert.closed_at, alert.closed_by, alert.resolution = now, principal.user.id, body.resolution
        else:
            alert.closed_at = alert.closed_by = None
    elif body.resolution is not None and body.resolution != alert.resolution:
        change["resolution"] = True
        alert.resolution = body.resolution
    if change:
        alert.updated_at = now
        db.add(
            AlertHistory(alert_id=alert.id, tenant_id=alert.tenant_id, actor=f"user:{principal.user.id}", change=change)
        )
    return change


@router.patch("/{alert_id}")
def patch_alert(
    alert_id: uuid.UUID,
    body: AlertPatch,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = _alert(db, principal, alert_id, lock=True)
    change = _apply(db, principal, alert, body)
    if change:
        audit.record(
            db,
            action="alert.update",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="alert",
            target_id=str(alert.id),
            ip=client_ip(request),
            detail=change,
        )
    db.commit()
    return alert_view(alert, case_deleted=alert.case_id in deletion.deleted_case_ids(db, [alert.case_id]))


class NoteBody(BaseModel):
    body: str = Field(min_length=1, max_length=10_000)


@router.post("/{alert_id}/notes", status_code=201)
def add_note(
    alert_id: uuid.UUID,
    body: NoteBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = _alert(db, principal, alert_id)
    note = AlertNote(alert_id=alert.id, tenant_id=alert.tenant_id, author_id=principal.user.id, body=body.body)
    db.add(note)
    db.flush()
    audit.record(
        db,
        action="alert.note",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="alert",
        target_id=str(alert.id),
        ip=client_ip(request),
    )
    db.commit()
    return {
        "id": str(note.id),
        "author": principal.user.username,
        "body": note.body,
        "created_at": iso(note.created_at),
    }


class BulkBody(BaseModel):
    """One change applied to several alerts: a status (with its resolution when it closes), an assignee,
    or the removal of the assignee. A status and an assignee may come together."""

    ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    status: AlertStatus | None = None
    assignee_id: uuid.UUID | None = None
    unassign: bool = False
    resolution: str | None = Field(default=None, min_length=1, max_length=2000)

    @model_validator(mode="after")
    def _one_change(self) -> "BulkBody":
        if self.status is None and self.assignee_id is None and not self.unassign:
            raise ValueError("status, assignee_id or unassign is required")
        if self.assignee_id is not None and self.unassign:
            raise ValueError("assignee_id and unassign are mutually exclusive")
        # Without a status the text would silently replace the resolution of every selected alert.
        if self.resolution is not None and self.status is None:
            raise ValueError("resolution requires status")
        return self


@router.post("/bulk")
def bulk_update(
    body: BulkBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alerts = (
        db.execute(
            select(Alert).where(Alert.tenant_id == principal.tenant_id, Alert.id.in_(set(body.ids))).with_for_update()
        )
        .scalars()
        .all()
    )
    if len(alerts) != len(set(body.ids)):
        raise ApiError(404, "not_found", "one or more alerts were not found")
    patch = AlertPatch(
        status=body.status, assignee_id=body.assignee_id, unassign=body.unassign, resolution=body.resolution
    )
    updated = sum(1 for a in alerts if _apply(db, principal, a, patch))
    detail: dict[str, Any] = {"count": updated}
    if body.status is not None:
        detail["status"] = body.status.value
    if body.assignee_id is not None:
        detail["assignee_id"] = str(body.assignee_id)
    if body.unassign:
        detail["unassign"] = True
    audit.record(
        db,
        action="alert.bulk_update",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="alert",
        ip=client_ip(request),
        detail=detail,
    )
    db.commit()
    return {"updated": updated}
