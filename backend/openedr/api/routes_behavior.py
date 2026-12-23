"""Motor comportamental em modo sombra: what the console shows (agent contract ``docs/contratos/comportamental.md`` §5).

* ``GET /api/devices/{id}/behavior`` (analyst): the device's engine health (the ``<behavior/>`` of its last status,
  ``status_xml.parse_behavior``), its observations count per rule and the newest observations in the window, each
  with the rule, title, severity and confidence, ATT&CK and the chain step by step. Shadow mode: observation only,
  nothing was done on the host and no alert, case or incident exists for them. Also the ``behavior`` chunk versions
  the agent announces (``policy_versions``), the one the platform sends it (``policy_version_sent``: the v3 response
  only reaches an agent that announces 3) and the response gate's refusals by code (``response_refused_by``).
* ``GET /api/behavior/observations/counts`` (analyst): observations per rule (``by=rule``) or per rule and device
  (``by=device``) of the tenant in a time window (``days`` 1-90, or ``since``/``until``), optionally for one device or
  one rule: the base of the per-rule false-positive measurement.

Observations are read from ClickHouse ``ev_av`` (``kind=behavior_observation``, migration 0012) and counted by
``detection_id`` (``uniqExact``): the same detection sent twice is one observation. A data lake outage answers
``available: false``, never an error.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import behavior, clickhouse
from openedr.api.paging import parse_time
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.gateway.status_xml import parse_refused_by
from openedr.http import ApiError
from openedr.models import Device
from openedr.policy.compiler import behavior_versions_announced, behavior_wire_version
from openedr.search import Query as LakeQuery
from openedr.search import clickhouse_db
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["behavior"])

DEFAULT_DAYS = 7
MAX_DAYS = 90
MAX_ITEMS = 200
MAX_COUNT_ROWS = 1000
SHADOW_NOTICE = "Modo sombra: só observação. Nada foi feito no host e nenhuma detecção, caso ou incidente foi aberto."
# One observation = one detection_id (the agent's stable id); a row without a valid one counts by its own row id.
DEDUP_KEY = "if(detection_id != '', detection_id, toString(event_id))"
_VIEW_COLUMNS = (
    "detection_id",
    "rule_id",
    "rule_version",
    "rule_title",
    "severity",
    "confidence",
    "mitre",
    "mitre_primary",
    "mitre_tactics",
    "mode",
    "behavior_scope",
    "behavior_first_ts",
    "behavior_last_ts",
    "behavior_pack",
    "path",
    "process_guid",
    "parent_guid",
    "behavior_chain",
    "behavior_chain_rejected",
    "behavior_ai_instance",
)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _window(days: int, since: str | None, until: str | None) -> tuple[datetime, datetime]:
    if not 1 <= days <= MAX_DAYS:
        raise ApiError(400, "invalid_request", f"days must be 1..{MAX_DAYS}")
    end = parse_time(until, "until") or utc_now()
    start = parse_time(since, "since") or end - timedelta(days=days)
    if start >= end:
        raise ApiError(400, "invalid_request", "since must be before until")
    if end - start > timedelta(days=MAX_DAYS):
        raise ApiError(400, "invalid_request", f"the window is at most {MAX_DAYS} days")
    return start, end


def _query(tenant_id: str, start: datetime, end: datetime) -> LakeQuery:
    q = LakeQuery(tenant_id)
    q.where += [
        f"kind = '{behavior.OBSERVATION_KIND}'",
        f"observed_at >= {q.bind(start, 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
    ]
    return q


def _rule(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if behavior.RULE_ID_RE.fullmatch(value) is None:
        raise ApiError(400, "invalid_request", "rule_id must be OEDR-BHV-NNNN")
    return value


def _hostnames(db: Session, tenant_id: uuid.UUID, ids: set[str]) -> dict[str, str]:
    wanted = []
    for value in ids:
        try:
            wanted.append(uuid.UUID(value))
        except ValueError:
            continue
    if not wanted:
        return {}
    rows = db.execute(select(Device.id, Device.hostname).where(Device.tenant_id == tenant_id, Device.id.in_(wanted)))
    return {str(i): h for i, h in rows}


def per_rule(tenant_id: str, q: LakeQuery, by_device: bool = False) -> list[dict[str, Any]]:
    """Observations per rule (and device) for the query's filters, most observed first (raises ApiError)."""
    group = "rule_id, device_id" if by_device else "rule_id"
    sql = (
        f"SELECT {group}, uniqExact(device_id, {DEDUP_KEY}) AS observations, uniqExact(device_id) AS devices, "  # noqa: S608
        "argMax(rule_title, observed_at), argMax(rule_version, observed_at), argMax(severity, observed_at), "
        "argMax(confidence, observed_at), argMax(mitre_primary, observed_at), "
        "min(observed_at), max(observed_at) "
        f"FROM {clickhouse_db()}.ev_av FINAL WHERE {' AND '.join(q.where)} "
        f"GROUP BY {group} ORDER BY observations DESC, {group} LIMIT {MAX_COUNT_ROWS}"
    )
    out = []
    for row in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows:
        if by_device:
            rule_id, device_id, *rest = row
        else:
            (rule_id, *rest), device_id = row, None
        observations, devices, title, version, severity, confidence, technique, first, last = rest
        view = behavior.observation_view(
            {
                "rule_id": str(rule_id),
                "rule_title": str(title),
                "rule_version": str(version),
                "severity": str(severity),
                "confidence": str(confidence),
                "mitre_primary": str(technique),
            }
        )
        item = {
            "rule_id": view["rule_id"] or str(rule_id)[:32],
            "rule_title": view["rule_title"],
            "rule_version": view["rule_version"],
            "severity": view["severity"],
            "confidence": view["confidence"],
            "mitre_primary": view["mitre_primary"],
            "observations": int(observations),
            "devices": int(devices),
            "first_seen": iso(_utc(first)),
            "last_seen": iso(_utc(last)),
        }
        if by_device:
            item["device_id"] = str(device_id)
        out.append(item)
    return out


def recent(tenant_id: str, q: LakeQuery, limit: int) -> list[dict[str, Any]]:
    """The newest observations (one per detection_id) for the query's filters (raises ApiError)."""
    cols = ", ".join(_VIEW_COLUMNS)
    sql = (
        f"SELECT observed_at, toString(event_id), device_id, {cols} "  # noqa: S608
        f"FROM {clickhouse_db()}.ev_av FINAL WHERE {' AND '.join(q.where)} "
        f"ORDER BY observed_at DESC, event_id DESC LIMIT 1 BY device_id, {DEDUP_KEY} LIMIT {int(limit)}"
    )
    items = []
    for observed_at, event_id, device_id, *values in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows:
        view = behavior.observation_view(dict(zip(_VIEW_COLUMNS, (str(v) for v in values), strict=True)))
        items.append({"observed_at": iso(_utc(observed_at)), "event_id": event_id, "device_id": str(device_id), **view})
    return items


@router.get("/devices/{device_id}/behavior")
def device_behavior(
    device_id: uuid.UUID,
    days: int = DEFAULT_DAYS,
    limit: int = Query(default=50, ge=1, le=MAX_ITEMS),
    rule_id: str | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id)
    start, end = _window(days, None, None)
    rule = _rule(rule_id)
    snapshot = device.status_snapshot or {}
    engine = snapshot.get("behavior") if isinstance(snapshot.get("behavior"), dict) else None
    out: dict[str, Any] = {
        "notice": SHADOW_NOTICE,
        "days": days,
        "since": iso(start),
        "until": iso(end),
        "engine": engine,
        # The chunk versions the agent announces and the one the platform sends it (v3 response only with 3; the
        # compiler rebaixa the rest), and the gate's refusals by code (``engine.responseRefusedBy`` parsed).
        "policy_versions": sorted(behavior_versions_announced(device)),
        "policy_version_sent": behavior_wire_version(device),
        "response_refused_by": parse_refused_by((engine or {}).get("responseRefusedBy")),
        "available": True,
        "counts": [],
        "items": [],
    }
    tid = str(principal.tenant_id)
    q = _query(tid, start, end)
    q.where.append(f"device_id = {q.bind(str(device.id), 'String')}")
    if rule is not None:
        q.where.append(f"rule_id = {q.bind(rule, 'String')}")
    try:
        out["counts"] = per_rule(tid, q)
        out["items"] = recent(tid, q, limit)
    except ApiError as exc:
        if exc.status != 503:
            raise
        out["available"] = False
    return out


@router.get("/behavior/observations/counts")
def observation_counts(
    days: int = DEFAULT_DAYS,
    since: str | None = None,
    until: str | None = None,
    device_id: uuid.UUID | None = None,
    rule_id: str | None = None,
    by: Literal["rule", "device"] = "rule",
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    start, end = _window(days, since, until)
    rule = _rule(rule_id)
    tid = str(principal.tenant_id)
    q = _query(tid, start, end)
    if device_id is not None:
        q.where.append(f"device_id = {q.bind(str(tenant_device(db, principal, device_id).id), 'String')}")
    if rule is not None:
        q.where.append(f"rule_id = {q.bind(rule, 'String')}")
    out: dict[str, Any] = {
        "notice": SHADOW_NOTICE,
        "since": iso(start),
        "until": iso(end),
        "by": by,
        "available": True,
        "items": [],
    }
    try:
        items = per_rule(tid, q, by_device=by == "device")
    except ApiError as exc:
        if exc.status != 503:
            raise
        out["available"] = False
        return out
    if by == "device":
        hosts = _hostnames(db, principal.tenant_id, {i["device_id"] for i in items})
        for item in items:
            item["hostname"] = hosts.get(item["device_id"])
    out["items"] = items
    out["total"] = sum(i["observations"] for i in items)
    return out
