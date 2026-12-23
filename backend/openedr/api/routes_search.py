"""Search and investigation over the data lake, scoped to the caller's tenant (see openedr.search)."""

import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from openedr import ai_overview, audit, deletion, device_health, search
from openedr.api.paging import decode_cursor, encode_cursor, parse_time, time_range
from openedr.api.routes_alerts import AlertFilters, alert_view, severity_histogram
from openedr.api.routes_devices import OPEN_ALERT_STATUSES, SEVERITY_BY_RANK, tenant_device
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import TERMINAL_ACTION_STATES, Action, Alert, Device, DeviceState, InvestigationCase, IsolationState
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["search"])


def _hostnames(db: Session, tenant_id: uuid.UUID, device_ids: set[str]) -> dict[str, str]:
    ids = []
    for d in device_ids:
        try:
            ids.append(uuid.UUID(d))
        except ValueError:
            continue
    if not ids:
        return {}
    rows = db.execute(select(Device.id, Device.hostname).where(Device.tenant_id == tenant_id, Device.id.in_(ids)))
    return {str(i): h for i, h in rows}


def _ts(value: Any) -> str | None:
    if isinstance(value, datetime):
        return iso(value if value.tzinfo else value.replace(tzinfo=UTC))
    return value


def _event_view(e: dict[str, Any], hosts: dict[str, str]) -> dict[str, Any]:
    return {
        **e,
        "hostname": hosts.get(e["device_id"]),
        "observed_at": _ts(e["observed_at"]),
        "received_at": _ts(e["received_at"]),
    }


@router.get("/search/schema")
def search_schema(_: Principal = Depends(current_principal)) -> dict[str, Any]:
    return search.schema()


class FilterBody(BaseModel):
    field: str = Field(min_length=1, max_length=64)
    op: str
    value: Any = None


class SearchBody(BaseModel):
    feed: str | None = Field(default=None, max_length=64)
    device_id: uuid.UUID | None = None
    from_: str | None = Field(default=None, alias="from")
    to: str | None = None
    filters: list[FilterBody] = Field(default_factory=list, max_length=20)
    text: str | None = Field(default=None, max_length=256)
    limit: int = Field(default=100, ge=1, le=search.MAX_LIMIT)
    cursor: str | None = None


def _run_search(db: Session, principal: Principal, body: "SearchBody", cursor: str | None, limit: int):  # type: ignore[no-untyped-def]
    start, end = time_range(body.from_, body.to)
    after = decode_cursor(cursor, 2)
    position = (parse_time(after[0], "cursor"), after[1]) if after else None
    if body.device_id is not None:
        tenant_device(db, principal, body.device_id)  # 404 for another tenant's device
    found = search.search_events(
        str(principal.tenant_id),
        start=start,
        end=end,
        feed=body.feed,
        device_id=str(body.device_id) if body.device_id else None,
        filters=[search.Filter(f.field, f.op, f.value) for f in body.filters],
        text=body.text,
        limit=limit,
        cursor=position,  # type: ignore[arg-type]
    )
    hosts = _hostnames(db, principal.tenant_id, {i["device_id"] for i in found["items"]})
    nxt = found["next"]
    return [_event_view(i, hosts) for i in found["items"]], (encode_cursor(_ts(nxt[0]), nxt[1]) if nxt else None), found


def _audit_query(db: Session, principal: Principal, request: Request, action: str, detail: dict[str, Any]) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        ip=client_ip(request),
        detail=detail,
    )
    db.commit()


def _query_detail(body: "SearchBody", results: int) -> dict[str, Any]:
    return {
        "feed": body.feed,
        "device_id": str(body.device_id) if body.device_id else None,
        "filters": [[f.field, f.op] for f in body.filters],
        "text": bool(body.text),
        "from": body.from_,
        "to": body.to,
        "results": results,
    }


@router.post("/search/events")
def search_events(
    body: SearchBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items, next_cursor, found = _run_search(db, principal, body, body.cursor, body.limit)
    if body.cursor is None:  # who searched for what: once per query, not once per page
        _audit_query(db, principal, request, "search.events", _query_detail(body, len(items)))
    return {"items": items, "next_cursor": next_cursor, "took_ms": found["took_ms"]}


EXPORT_MAX_ROWS = 10_000


@router.post("/search/export")
def export_events(
    body: SearchBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    """The same query as /search/events, all pages up to 10 000 rows, as NDJSON (audited)."""
    rows: list[dict[str, Any]] = []
    cursor: str | None = None
    while len(rows) < EXPORT_MAX_ROWS:
        items, cursor, _ = _run_search(db, principal, body, cursor, min(search.MAX_LIMIT, EXPORT_MAX_ROWS - len(rows)))
        rows += items
        if cursor is None:
            break
    _audit_query(
        db, principal, request, "search.export", {**_query_detail(body, len(rows)), "truncated": cursor is not None}
    )
    payload = "".join(json.dumps(r, default=str, separators=(",", ":")) + "\n" for r in rows)
    return Response(
        payload,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="openedr-events.ndjson"',
            "X-OpenEDR-Truncated": "true" if cursor is not None else "false",
        },
    )


@router.get("/search/ioc")
def search_ioc(
    request: Request,
    type: str,
    value: str,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    start, end = time_range(from_, to, limit=timedelta(days=366))
    hits = search.ioc_hits(str(principal.tenant_id), type, value, start, end)
    hosts = _hostnames(db, principal.tenant_id, {h["device_id"] for h in hits})
    _audit_query(db, principal, request, "search.ioc", {"type": type, "value": value[:256], "hits": len(hits)})
    return {
        "hits": [
            {
                **h,
                "hostname": hosts.get(h["device_id"]),
                "first_seen": _ts(h["first_seen"]),
                "last_seen": _ts(h["last_seen"]),
            }
            for h in hits
        ]
    }


@router.get("/events/{event_id}/related")
def related_events(
    request: Request,
    event_id: str,
    window_s: int = 600,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    window = timedelta(seconds=max(10, min(window_s, 3600)))
    event = search.get_event(str(principal.tenant_id), event_id)
    if event is None:
        raise ApiError(404, "not_found", "event not found")
    related, scopes, truncated = search.related(str(principal.tenant_id), event, window)
    _audit_query(db, principal, request, "search.related", {"event_id": event_id, "results": len(related)})
    hosts = _hostnames(db, principal.tenant_id, {event["device_id"]})
    return {
        "event": _event_view(event, hosts),
        "related": [_event_view(e, hosts) for e in related],
        "scopes": scopes,
        "truncated": truncated,
    }


@router.get("/devices/{device_id}/process-tree")
def process_tree(
    request: Request,
    device_id: uuid.UUID,
    pid: int | None = Query(default=None, ge=1, le=4_194_304),
    guid: str | None = Query(default=None, max_length=64),
    alert_id: uuid.UUID | None = None,
    at: str | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The tree of one process: by ``guid`` (contract deteccao-contexto: exact, joins ``parent_guid``) or, for
    older agents, by ``pid`` + time (nearest earlier exec). With ``alert_id`` (an alert of this device), the
    alert's own ``lineage`` (snapshotted by the agent when it fired) is returned as the primary ancestry; the
    telemetry adds the children."""
    device = tenant_device(db, principal, device_id)
    if guid is None and pid is None:
        raise ApiError(400, "invalid_request", "pid or guid is required")
    when = parse_time(at, "at") or utc_now()
    lineage: list[dict[str, Any]] = []
    starts: dict[str, int] = {}  # guid -> process start: narrows each hop's scan (search.process_tree_by_guid)
    if alert_id is not None:
        alert = db.execute(
            select(Alert).where(
                Alert.id == alert_id, Alert.tenant_id == principal.tenant_id, Alert.device_id == device.id
            )
        ).scalar_one_or_none()
        if alert is None:
            raise ApiError(404, "not_found", "alert not found")
        context = (alert.summary or {}).get("context") or {}
        lineage = list(context.get("lineage") or [])
        for node in [context.get("process") or {}, *lineage]:
            if isinstance(node, dict) and node.get("guid") and type(node.get("start")) is int:
                starts.setdefault(str(node["guid"]), node["start"])
    lineage_alert: uuid.UUID | None = alert_id if lineage else None
    if guid is not None:
        tree = search.process_tree_by_guid(str(principal.tenant_id), str(device.id), guid, when, starts)
        # The chain stopped short and no alert was named: the agent snapshotted the ancestry of this process (or of
        # one it started) when another detection fired on this device; that lineage reaches the root.
        if not lineage and tree.get("gap") is not None:
            chain = [guid] + [str((a.get("columns") or {}).get("process_guid") or "") for a in tree["ancestors"]]
            lineage, lineage_alert = _alert_lineage(db, principal.tenant_id, device.id, [g for g in chain if g])
    else:
        tree = search.process_tree(str(principal.tenant_id), str(device.id), int(pid or 0), when)
    _audit_query(
        db,
        principal,
        request,
        "search.process_tree",
        {"device_id": str(device.id), **({"guid": guid} if guid is not None else {"pid": pid})},
    )
    hosts = {str(device.id): device.hostname}

    def view(e: dict[str, Any] | None) -> dict[str, Any] | None:
        return None if e is None else _event_view(e, hosts)

    gap = tree.get("gap")
    if gap is not None:
        gap = {**gap, "start": iso(datetime.fromtimestamp(gap["start"], UTC)) if gap.get("start") else None}
    return {
        "key": "guid" if guid is not None else "pid",
        "process": view(tree["process"]),
        "ancestors": [view(e) for e in tree["ancestors"]],
        "children": [view(e) for e in tree["children"]],
        "lineage": lineage,
        "lineage_alert_id": str(lineage_alert) if lineage_alert else None,
        "gap": gap,
    }


def _alert_lineage(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, guids: list[str]
) -> tuple[list[dict[str, Any]], uuid.UUID | None]:
    """The lineage of the newest detection of this device whose chain has one of ``guids`` (the process and the
    ancestors the telemetry found; contract deteccao-contexto: the agent reads the chain up to the root from the host
    when the detection fires). A guid is exact (unique per boot), so above that process another detection's chain is
    this process's own ancestry; the console joins it at the highest process both know."""
    lineage_col = Alert.summary["context"]["lineage"]
    row = db.execute(
        select(Alert.id, Alert.summary)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device_id,
            or_(*[lineage_col.contains([{"guid": g}]) for g in guids[: search.TREE_DEPTH + 1]]),
        )
        .order_by(Alert.observed_at.desc())
        .limit(1)
    ).first()
    if row is None:
        return [], None
    lineage = ((row.summary or {}).get("context") or {}).get("lineage") or []
    return (list(lineage), row.id) if isinstance(lineage, list) and lineage else ([], None)


@router.get("/devices/{device_id}/timeline")
def device_timeline(
    request: Request,
    device_id: uuid.UUID,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
    bucket: str = "1h",
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id)
    start, end = time_range(from_, to)
    rows = search.timeline(str(principal.tenant_id), str(device.id), start, end, bucket)
    _audit_query(db, principal, request, "search.timeline", {"device_id": str(device.id), "bucket": bucket})
    return {"buckets": [{"ts": _ts(r["ts"]), "feed": r["feed"], "count": r["count"]} for r in rows]}


@router.get("/devices/{device_id}/fim")
def device_fim(
    request: Request,
    device_id: uuid.UUID,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
    path: str | None = Query(default=None, max_length=512),
    change: str | None = Query(default=None, max_length=512),
    alerts: bool = False,
    cursor: str | None = None,
    limit: int = Query(default=100, ge=1, le=search.MAX_LIMIT),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Windows Server FIM records of one device (feed ``fim_events``, table ``ev_fim``) with its ``<fim>`` state.

    ``path`` is a case-insensitive substring, ``change`` a comma list of change types, ``cursor`` the keyset of
    the previous page. Attribution (pid, process, user) is what the agent reported: empty when it did not know."""
    device = tenant_device(db, principal, device_id)
    start, end = time_range(from_, to)
    changes = [c.strip() for c in (change or "").split(",") if c.strip()]
    before = None
    keyset = decode_cursor(cursor, 2)
    if keyset is not None:
        at = parse_time(keyset[0], "cursor")
        if at is None or len(keyset[1]) != 64:
            raise ApiError(400, "invalid_cursor", "malformed cursor")
        before = (at, keyset[1])
    rows = search.fim_events(
        str(principal.tenant_id),
        str(device.id),
        start,
        end,
        path=(path or "").strip() or None,
        changes=changes,
        alerts_only=alerts,
        before=before,
        limit=limit + 1,
    )
    more = len(rows) > limit
    rows = rows[:limit]
    _audit_query(
        db,
        principal,
        request,
        "search.fim",
        {"device_id": str(device.id), "path": (path or "")[:128], "change": changes[:20], "results": len(rows)},
    )
    items = [
        {
            **{k: (bool(v) if k in ("security_changed", "value_redacted", "alert") else v) for k, v in r.items()},
            "event_id": str(r["event_id"]),
            "observed_at": _ts(r["observed_at"]),
            "received_at": _ts(r["received_at"]),
        }
        for r in rows
    ]
    last = rows[-1] if rows and more else None
    return {
        "items": items,
        "next_cursor": encode_cursor(_ts(last["observed_at"]), str(last["event_id"])) if last else None,
        "state": (device.status_snapshot or {}).get("fim"),
        "is_server": device.is_server,
        "changes": list(search.FIM_CHANGES),
    }


@router.get("/actions/{action_id}/result")
def action_result(
    request: Request,
    action_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = db.execute(
        select(Action).where(Action.id == action_id, Action.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if action is None:
        raise ApiError(404, "not_found", "action not found")
    result = search.action_result(str(principal.tenant_id), str(action.device_id), str(action.id))
    _audit_query(db, principal, request, "action.result_read", {"action_id": str(action.id)})
    if result is None:
        return {"state": action.state, "available": False}
    return {"state": action.state, "available": True, **result}


log = logging.getLogger("openedr.dashboard")
DASHBOARD_DAYS = (1, 7, 30)
DASHBOARD_TOP = 10
DASHBOARD_RECENT = 8


@router.get("/dashboard")
def dashboard(
    days: int = 7,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Data for the dashboard widgets. Everything but the ingest comes from PostgreSQL: when the
    data lake is down only ``ingest_24h`` is missing (``ingest_error``), never the page (R4-07)."""
    if days not in DASHBOARD_DAYS:
        raise ApiError(400, "invalid_request", "days must be 1, 7 or 30")
    tid = principal.tenant_id
    now = utc_now()
    current = (Device.tenant_id == tid, Device.superseded_by.is_(None), Device.visible())
    states = dict(db.execute(select(Device.state, func.count()).where(*current).group_by(Device.state)).all())
    cutoff = now - timedelta(seconds=get_settings().presence_timeout_s)
    online = db.execute(
        select(func.count()).where(
            Device.tenant_id == tid, Device.state == DeviceState.ACTIVE.value, Device.last_seen_at >= cutoff
        )
    ).scalar_one()
    isolated = db.execute(
        select(func.count()).where(
            Device.tenant_id == tid, Device.isolation_state == IsolationState.ISOLATED.value, Device.visible()
        )
    ).scalar_one()
    feeds = device_health.published_feeds(db)
    health_sub = (
        select(device_health.state_expr(now, get_settings().presence_timeout_s, feeds).label("h"))
        .where(*current, Device.state == DeviceState.ACTIVE.value)
        .subquery()
    )
    health = dict(db.execute(select(health_sub.c.h, func.count()).group_by(health_sub.c.h)).all())

    open_ = (Alert.tenant_id == tid, Alert.status.in_(OPEN_ALERT_STATUSES))
    open_alerts = dict(db.execute(select(Alert.severity, func.count()).where(*open_).group_by(Alert.severity)).all())
    since = now - timedelta(days=days)
    mitre_sub = (
        select(func.jsonb_array_elements_text(Alert.mitre).label("t"))
        .where(Alert.tenant_id == tid, Alert.last_seen >= since)
        .subquery()
    )
    top_mitre = db.execute(
        select(mitre_sub.c.t, func.count())
        .group_by(mitre_sub.c.t)
        .order_by(func.count().desc(), mitre_sub.c.t)
        .limit(DASHBOARD_TOP)
    ).all()
    # The detections of a deleted device stay in the queue (openedr/deletion.py): its name, flagged as deleted.
    deleted = Device.deleted_at.is_not(None)
    top_devices = db.execute(
        select(Alert.device_id, Device.hostname, func.count(), func.max(Alert.severity_rank), deleted)
        .join(Device, Device.id == Alert.device_id)
        .where(*open_)
        .group_by(Alert.device_id, Device.hostname, deleted)
        .order_by(func.max(Alert.severity_rank).desc(), func.count().desc(), Device.hostname)
        .limit(DASHBOARD_TOP)
    ).all()
    recent = db.execute(
        select(Alert, Device.hostname, Device.os, deleted)
        .join(Device, Device.id == Alert.device_id)
        .where(*open_)
        .order_by(Alert.last_seen.desc(), Alert.id.desc())
        .limit(DASHBOARD_RECENT)
    ).all()
    gone_cases = deletion.deleted_case_ids(db, [r[0].case_id for r in recent])

    try:
        ingest = search.ingest_by_feed(str(tid), now - timedelta(hours=24))
        ingest_error = None
    except ApiError as exc:
        if exc.status != 503:
            raise
        ingest, ingest_error = [], exc.code
    except Exception:  # noqa: BLE001 - the dashboard degrades instead of failing when the data lake is down
        ingest, ingest_error = [], "datalake_unavailable"
    critical_unassigned = db.scalar(
        select(func.count()).select_from(Alert).where(*open_, Alert.severity == "critical", Alert.assignee_id.is_(None))
    )
    pending = db.scalar(
        select(func.count())
        .select_from(Action)
        .where(Action.tenant_id == tid, Action.state.not_in(TERMINAL_ACTION_STATES))
    )
    operations = {"pending_actions": pending}
    if principal.has_role("analyst"):
        operations["open_cases"] = db.scalar(
            select(func.count())
            .select_from(InvestigationCase)
            .where(InvestigationCase.tenant_id == tid, InvestigationCase.status == "open")
        )
    # the AI governance numbers are of its analysts' screens; the dashboard never fails because of them
    ai = None
    if principal.has_role("analyst"):
        try:
            ai = ai_overview.dashboard(db, tid, days)
        except Exception:
            log.exception("dashboard: AI governance numbers failed")
    return {
        "ai": ai,
        "devices": {
            "total": sum(states.values()),
            "online": online,
            "isolated": isolated,
            "by_state": states,
            "health": {s: health.get(s, 0) for s in device_health.STATES},
        },
        "alerts": {
            "open_by_severity": open_alerts,
            "open_total": sum(open_alerts.values()),
            "critical_unassigned": critical_unassigned,
            "trend": severity_histogram(db, AlertFilters(start=since, end=now), tid),
            "top_mitre": [{"technique": t, "count": n} for t, n in top_mitre],
            "top_devices": [
                {
                    "device_id": str(d),
                    "hostname": host,
                    "count": n,
                    "max_severity": SEVERITY_BY_RANK.get(rank, "unknown"),
                    "device_deleted": bool(gone),
                }
                for d, host, n, rank, gone in top_devices
            ],
            "recent": [
                alert_view(a, host, device_os, device_deleted=bool(gone), case_deleted=a.case_id in gone_cases)
                for a, host, device_os, gone in recent
            ],
        },
        "operations": operations,
        "days": days,
        "ingest_24h": ingest,
        "ingest_error": ingest_error,
        "generated_at": iso(to_utc(now)),
    }
