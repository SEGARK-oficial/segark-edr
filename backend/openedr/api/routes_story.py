"""História do incidente (``openedr.incident_story``), for analysts and up:

* ``GET /api/alerts/{id}/incident-story``: from a detection, its actor process (``process_guid`` of the detection
  context), at the time it fired, with the alert's own ``lineage`` for the ancestors older than the telemetry. The
  window is centred on the detection, and the detection is always in the answer (``trigger``);
* ``POST /api/alerts/{id}/incident-story/snapshot``: the same story, as it is now, attached to a case as evidence
  (a versioned JSON document with the secrets of its command lines masked): evidence must not change or vanish when
  the telemetry it was read from ages out of the data lake;
* ``GET /api/devices/{id}/incident-story?guid=…``: from any process of the device (``at``: the moment that picks the
  guid's exec; ``alert_id``: an alert of this device whose lineage completes the ancestry).

The bounds are query parameters (``ancestors``, ``depth``, ``nodes``, ``window_h``, ``items``, ``prevalence_days``),
checked against the maximums of ``openedr.incident_story``; the answer repeats them with what was cut. Every read is
audited (``search.incident_story``), like the process tree.
"""

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from openedr import device_health, loss_history, root_cause
from openedr import incident_story as story
from openedr.api.paging import parse_time
from openedr.api.routes_cases import (
    MAX_ATTACHMENT,
    MAX_CASE_EVIDENCE,
    attachment_view,
    display_name,
    get_case,
    record_event,
    require_open,
)
from openedr.api.routes_devices import detection_device, tenant_device
from openedr.api.routes_search import _audit_query
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError
from openedr.models import Alert, CaseAttachment, Device
from openedr.redaction import redact_document
from openedr.search import GUID_RE
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["story"])

CONFIDENCES = ("low", "medium", "high")


def limits(
    ancestors: int = Query(default=32, ge=0, le=story.MAX_ANCESTORS),
    depth: int = Query(default=4, ge=0, le=story.MAX_DEPTH),
    nodes: int = Query(default=150, ge=1, le=story.MAX_NODES),
    window_h: int = Query(default=6, ge=1, le=story.MAX_WINDOW_HOURS),
    items: int = Query(default=20, ge=1, le=story.MAX_ITEMS),
    prevalence_days: int = Query(default=30, ge=1, le=story.MAX_PREVALENCE_DAYS),
) -> story.Limits:
    return story.Limits(
        ancestors=ancestors,
        depth=depth,
        nodes=nodes,
        window_hours=window_h,
        items=items,
        prevalence_days=prevalence_days,
    )


def _confidence(alert: Alert) -> str:
    """The rule's confidence of an L2/W2 alert (``summary.behavior``); ``""`` for every other detection."""
    block = (alert.summary or {}).get("behavior")
    value = block.get("confidence") if isinstance(block, dict) else None
    return value if value in CONFIDENCES else ""


def _alert_context(alert: Alert) -> tuple[str, list[dict[str, Any]], dict[str, int]]:
    summary = alert.summary or {}
    context = summary.get("context") if isinstance(summary.get("context"), dict) else {}
    process = context.get("process") if isinstance(context.get("process"), dict) else {}
    guid = str(process.get("guid") or summary.get("process_guid") or "")
    lineage = [n for n in context.get("lineage") or [] if isinstance(n, dict)]
    starts: dict[str, int] = {}
    for node in [process, *lineage]:
        if node.get("guid") and type(node.get("start")) is int:
            starts.setdefault(str(node["guid"]), node["start"])
    return (guid if GUID_RE.fullmatch(guid) else ""), lineage, starts


def _focus(alert: Alert) -> story.Focus:
    """The alert as the story's focus: its event, and what the alert keeps of it for when the telemetry does not."""
    summary = alert.summary or {}
    return story.Focus(
        guid=_alert_context(alert)[0],
        at=alert.observed_at,
        event_id=alert.event_id or "",
        external_id=alert.external_id if alert.source == "detection" else "",
        title=alert.title or "",
        severity=alert.severity or "",
        policy_id=alert.policy_id or "",
        mitre=tuple(str(m) for m in (alert.mitre or [])),
        sha256=str(summary.get("sha256") or ""),
    )


def _link_alerts(db: Session, principal: Principal, device: Device, answer: dict[str, Any]) -> None:
    """Each detection of the story gets its console alert (id, status) and, for an L2/W2, the rule's confidence."""
    detections = [d for n in answer["nodes"] for d in n["detections"]["items"]]
    if not detections:
        return
    external = sorted({d["external_id"] for d in detections if d["external_id"]})
    events = sorted({d["event_id"] for d in detections})
    rows = (
        db.execute(
            select(Alert).where(
                Alert.tenant_id == principal.tenant_id,
                Alert.device_id == device.id,
                Alert.source == "detection",
                or_(Alert.external_id.in_(external), Alert.event_id.in_(events)),
            )
        )
        .scalars()
        .all()
    )
    by_external = {a.external_id: a for a in rows}
    by_event = {a.event_id: a for a in rows}
    for d in detections:
        alert = by_external.get(d["external_id"]) or by_event.get(d["event_id"])
        if alert is not None:
            d["alert_id"], d["alert_status"], d["confidence"] = str(alert.id), alert.status, _confidence(alert)


# Losses of the agent's on-disk queue (agent contract telemetria-perdas §1): lifetime counters.
_QUEUE_LOSSES = ("queueLostBatches", "queueLostItems", "queueDropsTtl", "queueDropsQuota", "queueDropsCorrupt")


def _number(value: Any) -> int:
    text = str(value if value is not None else "").strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 18 else 0


def agent_coverage(device: Device, window_to: datetime) -> dict[str, Any] | None:
    """What the agent itself reports about delivering its telemetry, from its last status: whether the sensor runs
    degraded, how late the oldest queued batch is, and what its queue lost. These are the agent's CURRENT counters
    (``as_of``), lifetime ones for the losses: they say the device has gaps, not that this window has them. What was
    lost in the window is ``coverage.losses`` (:func:`openedr.loss_history.window`)."""
    snap = device.status_snapshot or {}
    if device.last_status_at is None or not snap:
        return None
    df = snap.get("datafeed") if isinstance(snap.get("datafeed"), dict) else {}
    health = snap.get("sensorHealth") if isinstance(snap.get("sensorHealth"), dict) else {}
    window = snap.get("sensorWindow") if isinstance(snap.get("sensorWindow"), dict) else {}
    as_of = to_utc(device.last_status_at)
    backlog_s = _number(df.get("oldestPendingAgeSecs"))
    return {
        "as_of": iso(as_of),
        # the agent reported after the window closed: its backlog cannot be hiding rows of the window
        "reported_after_window": as_of >= window_to,
        "sensor_degraded": device_health.sensor_degraded(snap) is not None,
        "datafeed_enabled": str(df.get("enabled", "true")).lower() != "false" if df else None,
        "backlog_seconds": backlog_s,
        "pending_batches": _number(df.get("pendingBatches")),
        "dropped_rows": _number(df.get("droppedRows")),
        "queue_losses": {k: _number(df.get(k)) for k in _QUEUE_LOSSES},
        "sensor_lost_samples": _number(health.get("lostSamples")),
        "sensor_lost_since_last_status": _number(window.get("lostSamples")),
    }


def _answer(
    db: Session,
    principal: Principal,
    request: Request,
    device: Device,
    guid: str,
    at: Any,
    bounds: story.Limits,
    lineage: list[dict[str, Any]],
    starts: dict[str, int],
    alert: Alert | None,
) -> dict[str, Any]:
    answer = story.build(
        str(principal.tenant_id),
        str(device.id),
        guid,
        at,
        bounds,
        starts=starts,
        lineage=lineage,
        focus=_focus(alert) if alert is not None else None,
    )
    _link_alerts(db, principal, device, answer)
    window_from = parse_time(answer["window"]["from"], "from") or utc_now()
    window_to = parse_time(answer["window"]["to"], "to") or utc_now()
    answer["coverage"]["agent"] = agent_coverage(device, window_to)
    # What the agent lost that can reach this window, from the history the gateway keeps of its counters.
    answer["coverage"]["losses"] = loss_history.window(db, device, window_from, window_to)
    _audit_query(
        db,
        principal,
        request,
        "search.incident_story",
        {
            "device_id": str(device.id),
            "guid": guid,
            **({"alert_id": str(alert.id)} if alert is not None else {}),
            "nodes": len(answer["nodes"]),
        },
    )
    focus = None
    if alert is not None:
        block = (alert.summary or {}).get("behavior")
        focus = {
            "id": str(alert.id),
            "title": alert.title,
            "severity": alert.severity,
            "confidence": _confidence(alert),
            "status": alert.status,
            "observed_at": iso(alert.observed_at),
            "event_id": alert.event_id,
            "chain": block.get("chain") if isinstance(block, dict) and isinstance(block.get("chain"), dict) else None,
        }
    return {"device_id": str(device.id), "hostname": device.hostname, "alert": focus, **answer}


def _origin(principal: Principal, device: Device, alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": str(alert.id),
        "device_id": str(device.id),
        "hostname": device.hostname,
        **root_cause.origin(
            str(principal.tenant_id), str(device.id), alert.summary or {}, alert.observed_at, alert.title
        ),
    }


@router.get("/alerts/{alert_id}/origin")
def alert_origin(
    alert_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Causa raiz do alerta: a entrada (login remoto e as falhas antes dele), de onde veio o executável e a cadeia até
    o alerta (openedr/root_cause.py)."""
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if alert is None:
        raise ApiError(404, "not_found", "alert not found")
    return _origin(principal, detection_device(db, principal, alert.device_id), alert)


@router.get("/cases/{case_id}/origin")
def case_origin(
    case_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Causa raiz do caso: a do seu primeiro alerta com a linhagem do processo (senão, a do primeiro alerta)."""
    case = get_case(db, principal, case_id)
    alerts = db.scalars(
        select(Alert)
        .where(Alert.tenant_id == principal.tenant_id, Alert.case_id == case.id)
        .order_by(Alert.observed_at, Alert.id)
        .limit(200)
    ).all()
    if not alerts:
        raise ApiError(404, "not_found", "this case has no detections")

    def has_lineage(a: Alert) -> bool:
        ctx = (a.summary or {}).get("context")
        return isinstance(ctx, dict) and bool(ctx.get("lineage"))

    alert = next((a for a in alerts if has_lineage(a)), alerts[0])
    return _origin(principal, detection_device(db, principal, alert.device_id), alert)


@router.get("/alerts/{alert_id}/incident-story")
def alert_story(
    request: Request,
    alert_id: uuid.UUID,
    bounds: story.Limits = Depends(limits),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if alert is None:
        raise ApiError(404, "not_found", "alert not found")
    device = detection_device(db, principal, alert.device_id)
    guid, lineage, starts = _alert_context(alert)
    if not guid:
        raise ApiError(
            409,
            "no_process_guid",
            "this detection names no process guid (agent without the detection context): use the process tree by pid",
        )
    return _answer(db, principal, request, device, guid, alert.observed_at, bounds, lineage, starts, alert)


@router.get("/devices/{device_id}/incident-story")
def device_story(
    request: Request,
    device_id: uuid.UUID,
    guid: str = Query(max_length=64),
    at: str | None = None,
    alert_id: uuid.UUID | None = None,
    bounds: story.Limits = Depends(limits),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id)
    if not GUID_RE.fullmatch(guid):
        raise ApiError(400, "invalid_request", "guid must be <boot>:<pid>:<start_ticks> or win:<pid>:<create_time>")
    when = parse_time(at, "at") or utc_now()
    alert = None
    lineage: list[dict[str, Any]] = []
    starts: dict[str, int] = {}
    if alert_id is not None:
        alert = db.execute(
            select(Alert).where(
                Alert.id == alert_id, Alert.tenant_id == principal.tenant_id, Alert.device_id == device.id
            )
        ).scalar_one_or_none()
        if alert is None:
            raise ApiError(404, "not_found", "alert not found")
        _, lineage, starts = _alert_context(alert)
    return _answer(db, principal, request, device, guid, when, bounds, lineage, starts, alert)


# ------------------------------------------------------------------------------ the story as case evidence

SNAPSHOT_SCHEMA = "segark.incident-story/1"


class SnapshotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: uuid.UUID
    note: str = Field(default="", max_length=2000)


@router.post("/alerts/{alert_id}/incident-story/snapshot", status_code=201)
def snapshot_alert_story(
    request: Request,
    alert_id: uuid.UUID,
    body: SnapshotRequest,
    bounds: story.Limits = Depends(limits),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Attach the detection's story, as it reads now, to a case of the tenant.

    The story is built here, from the same code as the page (never taken from the client), wrapped in a versioned
    document (``schema``, who captured it and when, the bounds used, what the window could see) and stored as a case
    attachment with its SHA-256, under the case's access rules and quota. Command lines have their recognisable
    credentials masked (``openedr.redaction``) and the document says how many were. The telemetry itself is not
    touched: this is a copy that stays when the data lake's retention removes the rows."""
    alert = db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if alert is None:
        raise ApiError(404, "not_found", "alert not found")
    device = detection_device(db, principal, alert.device_id)
    guid, lineage, starts = _alert_context(alert)
    if not guid:
        raise ApiError(409, "no_process_guid", "this detection names no process guid: there is no story to attach")
    case = get_case(db, principal, body.case_id, lock=True)
    require_open(case)
    answer = _answer(db, principal, request, device, guid, alert.observed_at, bounds, lineage, starts, alert)
    masked, secrets = redact_document(answer)
    now = utc_now()
    document = {
        "schema": SNAPSHOT_SCHEMA,
        "captured_at": iso(now),
        "captured_by": display_name(principal.user),
        "alert": {
            "id": str(alert.id),
            "title": alert.title,
            "severity": alert.severity,
            "status": alert.status,
            "policy_id": alert.policy_id,
            "mitre": list(alert.mitre or []),
            "observed_at": iso(alert.observed_at),
            "event_id": alert.event_id,
        },
        "redaction": {"command_line_secrets_masked": secrets},
        "story": masked,
    }
    content = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    if len(content) > MAX_ATTACHMENT:
        raise ApiError(413, "evidence_too_large", "the story is over 8 MiB: lower the node or item limits")
    occupied = db.scalar(
        select(func.coalesce(func.sum(CaseAttachment.size), 0)).where(
            CaseAttachment.case_id == case.id, CaseAttachment.tenant_id == principal.tenant_id
        )
    )
    if (occupied or 0) + len(content) > MAX_CASE_EVIDENCE:
        raise ApiError(409, "evidence_quota", "case evidence is limited to 64 MiB")
    attachment_id = uuid.uuid4()
    sha256 = hashlib.sha256(content).hexdigest()
    window = answer["window"]
    text = body.note.strip() or (
        f'Investigação da detecção "{alert.title}" anexada: {len(answer["nodes"])} processos, '
        f"janela de {window['from']} a {window['to']}."
    )
    note = record_event(
        db,
        principal,
        request,
        case,
        "note",
        {
            "body": text,
            "attachment_id": str(attachment_id),
            "sha256": sha256,
            "evidence": "incident_story",
            "alert_id": str(alert.id),
            "schema": SNAPSHOT_SCHEMA,
            "secrets_masked": secrets,
        },
    )
    db.flush()
    attachment = CaseAttachment(
        id=attachment_id,
        tenant_id=principal.tenant_id,
        case_id=case.id,
        note_id=note.id,
        filename=f"historia-{str(alert.id)[:8]}-{now.strftime('%Y%m%dT%H%M%SZ')}.json",
        media_type="application/json",
        size=len(content),
        sha256=sha256,
        content=content,
    )
    db.add(attachment)
    db.commit()
    return {
        "case_id": str(case.id),
        "note_id": note.id,
        "attachment": attachment_view(attachment),
        "schema": SNAPSHOT_SCHEMA,
        "nodes": len(answer["nodes"]),
        "secrets_masked": secrets,
    }
