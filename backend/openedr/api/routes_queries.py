"""Live Discover: query library (system + saved), multi-device live query runs, LiveQuery table schema.
Owner: Live Discover team (docs/features/live-discover.md).

A run is the same read-only SQL sent as one signed ``LiveQuery`` action per target device through
the existing action pipeline (signer, poll, agent, ``action_result`` feed); ``action.run_id``
ties them together. Every query is scoped to the caller's tenant.
"""

import csv
import hashlib
import io
import re
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit, livediscover
from openedr.actions import notify_signer, validate_payload
from openedr.api.routes_admin import page
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.livediscover import VariableDef
from openedr.models import (
    TERMINAL_ACTION_STATES,
    Action,
    ActionEvent,
    ActionState,
    Device,
    DeviceState,
    LiveQueryRun,
    Role,
    SavedQuery,
    User,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api/live-discover", tags=["live-discover"])

MAX_RUN_DEVICES = 500
MAX_ACTIVE_RUNS_PER_USER = 4  # up to 4 queries at once per user
PREVIEW_DEVICES = 100
RESULT_PAGE_MAX = 1000
EXPORT_MAX_ROWS = 100_000
SCAN_CHUNK = 100  # actions per data lake query when filtering or exporting
# An action the agent acknowledged as succeeded whose result row has not arrived after this long.
RESULT_GRACE = timedelta(minutes=5)
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}(:.{0,128})?$")
CATEGORY_IDS = {c["id"] for c in livediscover.library()["categories"]} | {"custom"}
_TERMINAL = {s.value for s in TERMINAL_ACTION_STATES}


def _audit(
    db: Session,
    principal: Principal,
    request: Request,
    action: str,
    target_type: str,
    target_id: str,
    detail: dict[str, Any],
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type=target_type,
        target_id=target_id,
        ip=client_ip(request),
        detail=detail,
    )


def _sha(sql: str) -> str:
    return hashlib.sha256(sql.encode()).hexdigest()


# ------------------------------------------------------------------------------ library and schema


@router.get("/library")
def get_library(
    os_name: str = Query(default="linux", alias="os"), _: Principal = Depends(current_principal)
) -> dict[str, Any]:
    """One platform's library (``os=linux``, the default, or ``windows``) or ``os=all``: both in one answer, each
    query with ``os`` (the platforms whose library lists it) and the categories of both."""
    doc = livediscover.library(os_name)
    return {**doc, "queries": [{k: v for k, v in q.items() if k != "samples"} for q in doc["queries"]]}


@router.get("/schema")
def get_schema(
    os_name: str = Query(default="linux", alias="os"), _: Principal = Depends(current_principal)
) -> dict[str, Any]:
    return livediscover.schema(os_name)


# ------------------------------------------------------------------------------ saved queries


class SavedQueryBody(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    category: str = Field(default="custom", max_length=32)
    mitre: list[str] = Field(default_factory=list, max_length=20)
    sql: str = Field(min_length=1, max_length=livediscover.MAX_SQL_CHARS)
    variables: list[VariableDef] = Field(default_factory=list, max_length=livediscover.MAX_VARIABLES)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable():
            raise ValueError("printable name required")
        return value

    @field_validator("category")
    @classmethod
    def _category(cls, value: str) -> str:
        if value not in CATEGORY_IDS:
            raise ValueError("unknown category")
        return value

    @field_validator("mitre")
    @classmethod
    def _mitre(cls, value: list[str]) -> list[str]:
        if any(not MITRE_RE.match(t) for t in value):
            raise ValueError("MITRE ATT&CK technique ids like T1059 or T1059.004")
        return value

    @model_validator(mode="after")
    def _unique_variables(self) -> "SavedQueryBody":
        names = [v.name for v in self.variables]
        if len(names) != len(set(names)):
            raise ValueError("variable names must be unique")
        return self


def _can_edit(q: SavedQuery, principal: Principal) -> bool:
    return principal.has_role(Role.ADMIN) or (principal.has_role(Role.ANALYST) and q.created_by == principal.user.id)


def _saved_view(q: SavedQuery, author: str | None, principal: Principal) -> dict[str, Any]:
    return {
        "id": str(q.id),
        "ref": f"saved:{q.id}",
        "name": q.name,
        "description": q.description,
        "category": q.category,
        "mitre": q.mitre,
        "sql": q.sql,
        "variables": q.variables,
        "created_by": author,
        "created_at": iso(q.created_at),
        "updated_at": iso(q.updated_at),
        "can_edit": _can_edit(q, principal),
        "visibility": q.visibility,
    }


def _live_scope(principal: Principal) -> Any:
    """The tenant's Live Discover queries this user may see: ``saved_query`` also holds data lake hunts
    (``source = 'datalake'``, /api/hunt) and private queries of other users (migration 0065)."""
    return (
        (SavedQuery.tenant_id == principal.tenant_id)
        & (SavedQuery.source == "live")
        & ((SavedQuery.visibility == "tenant") | (SavedQuery.created_by == principal.user.id))
    )


def _tenant_saved(db: Session, principal: Principal, query_id: uuid.UUID, lock: bool = False) -> SavedQuery:
    scope = _live_scope(principal)
    if lock and principal.has_role(Role.ADMIN):  # an administrator changes or deletes anyone's, private ones too
        scope = (SavedQuery.tenant_id == principal.tenant_id) & (SavedQuery.source == "live")
    stmt = select(SavedQuery).where(SavedQuery.id == query_id, scope)
    if lock:
        stmt = stmt.with_for_update()
    found = db.execute(stmt).scalar_one_or_none()
    if found is None:
        raise ApiError(404, "not_found", "saved query not found")
    return found


def _author(db: Session, user_id: uuid.UUID | None) -> str | None:
    return db.execute(select(User.username).where(User.id == user_id)).scalar() if user_id else None


@router.get("/queries")
def list_saved(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.execute(
        select(SavedQuery, User.username)
        .outerjoin(User, User.id == SavedQuery.created_by)
        .where(_live_scope(principal))
        .order_by(SavedQuery.name)
        .limit(1000)
    ).all()
    return {"items": [_saved_view(q, author, principal) for q, author in rows]}


@router.get("/queries/{query_id}")
def get_saved(
    query_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    q = _tenant_saved(db, principal, query_id)
    return _saved_view(q, _author(db, q.created_by), principal)


def _store(db: Session, q: SavedQuery) -> None:
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "name_taken", "a saved query with this name already exists") from exc


@router.post("/queries", status_code=201)
def create_saved(
    body: SavedQueryBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    livediscover.lint_template(body.sql, body.variables)
    q = SavedQuery(
        tenant_id=principal.tenant_id,
        name=body.name,
        description=body.description,
        category=body.category,
        mitre=body.mitre,
        sql=body.sql,
        variables=[v.model_dump(exclude_none=True) for v in body.variables],
        created_by=principal.user.id,
        # Only an administrator shares a query with the organisation (the same rule as /api/hunt/queries, B1).
        visibility="tenant" if principal.has_role(Role.ADMIN) else "private",
    )
    db.add(q)
    _store(db, q)
    detail = {"name": q.name, "sql_sha256": _sha(q.sql)}
    _audit(db, principal, request, "live_discover.query.create", "saved_query", str(q.id), detail)
    db.commit()
    return _saved_view(q, principal.user.username, principal)


@router.put("/queries/{query_id}")
def update_saved(
    query_id: uuid.UUID,
    body: SavedQueryBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = _tenant_saved(db, principal, query_id, lock=True)
    if not _can_edit(q, principal):
        raise ApiError(403, "forbidden", "only the author or an admin can change this query")
    livediscover.lint_template(body.sql, body.variables)
    q.name, q.description, q.category, q.mitre = body.name, body.description, body.category, body.mitre
    q.sql, q.variables = body.sql, [v.model_dump(exclude_none=True) for v in body.variables]
    q.updated_at = utc_now()
    _store(db, q)
    detail = {"name": q.name, "sql_sha256": _sha(q.sql)}
    _audit(db, principal, request, "live_discover.query.update", "saved_query", str(q.id), detail)
    db.commit()
    return _saved_view(q, _author(db, q.created_by), principal)


@router.delete("/queries/{query_id}", status_code=204)
def delete_saved(
    query_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    q = _tenant_saved(db, principal, query_id, lock=True)
    if not _can_edit(q, principal):
        raise ApiError(403, "forbidden", "only the author or an admin can delete this query")
    _audit(db, principal, request, "live_discover.query.delete", "saved_query", str(q.id), {"name": q.name})
    db.delete(q)
    db.commit()
    return Response(status_code=204)


# ------------------------------------------------------------------------------ targets


class TargetBody(BaseModel):
    device_ids: list[uuid.UUID] | None = Field(default=None, min_length=1, max_length=MAX_RUN_DEVICES)
    group: str | None = Field(default=None, min_length=1, max_length=128)
    tag: str | None = Field(default=None, min_length=1, max_length=200)
    all_online: bool | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> "TargetBody":
        chosen = [self.device_ids is not None, self.group is not None, self.tag is not None, bool(self.all_online)]
        if sum(chosen) != 1:
            raise ValueError("give exactly one of device_ids, group, tag or all_online=true")
        if self.tag is not None and not TAG_RE.match(self.tag):
            raise ValueError("tag is key or key:value")
        return self

    def selector(self) -> dict[str, Any]:
        if self.device_ids is not None:
            return {"device_ids": [str(i) for i in dict.fromkeys(self.device_ids)]}
        if self.group is not None:
            return {"group": self.group}
        if self.tag is not None:
            return {"tag": self.tag}
        return {"all_online": True}


@dataclass
class Resolution:
    eligible: list[Device]  # at most MAX_RUN_DEVICES + 1, by hostname
    eligible_count: int
    skipped: list[tuple[Device, str]]  # explicit ids that cannot run ("offline" | "inactive")
    matched: int
    offline: int
    inactive: int
    unsupported: int = 0  # active devices whose current agent does not report LiveQuery support
    cidr_unsupported: int = 0  # eligible devices whose agent does not announce ip_in_cidr (liveQueryCidr)


def _cidr_capable(d: Device) -> bool:
    """The agent announces ``<capabilities schema="1" liveQueryCidr="true"/>`` (``ip_in_cidr`` in its SQL engine)."""
    caps = (d.status_snapshot or {}).get("capabilities")
    return isinstance(caps, dict) and caps.get("schema") == "1" and caps.get(livediscover.CIDR_CAPABILITY) == "true"


def _cidr_capable_sql(snapshot: Any) -> Any:
    caps = snapshot["capabilities"]
    return func.coalesce((caps["schema"].astext == "1") & (caps[livediscover.CIDR_CAPABILITY].astext == "true"), False)


def _resolve(db: Session, principal: Principal, target: TargetBody, online_only: bool) -> Resolution:
    """The tenant's devices the selector matches, split into eligible and skipped.

    Explicit ids of another tenant (or unknown or deleted ones) answer 404, like every per-device endpoint."""
    base = select(Device).where(
        Device.tenant_id == principal.tenant_id, Device.superseded_by.is_(None), Device.visible()
    )
    if target.device_ids is not None:
        ids = list(dict.fromkeys(target.device_ids))
        base = select(Device).where(Device.tenant_id == principal.tenant_id, Device.id.in_(ids), Device.visible())
        found = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
        if found != len(ids):
            raise ApiError(404, "not_found", "device not found")
    elif target.group is not None:
        base = base.where(Device.group_name == target.group)
    elif target.tag is not None:
        key, sep, value = target.tag.partition(":")
        base = base.where(Device.tags[key].astext == value) if sep else base.where(Device.tags.has_key(key))
    cutoff = utc_now() - timedelta(seconds=get_settings().presence_timeout_s)
    sub = base.subquery()
    is_active = sub.c.state == DeviceState.ACTIVE.value
    supports_query = (sub.c.os == "linux") | (
        (sub.c.os == "windows")
        & (sub.c.status_snapshot["capabilities"]["schema"].astext == "1")
        & (sub.c.status_snapshot["capabilities"]["liveQuery"].astext == "true")
    )
    supports_query = func.coalesce(supports_query, False)
    is_offline = sub.c.last_seen_at.is_(None) | (sub.c.last_seen_at < cutoff)
    runnable = is_active & supports_query
    if online_only:
        runnable = runnable & ~is_offline
    matched, inactive, offline, unsupported, cidr_unsupported = db.execute(
        select(
            func.count(),
            func.count().filter(~is_active),
            func.count().filter(is_active & supports_query & is_offline),
            func.count().filter(is_active & ~supports_query),
            func.count().filter(runnable & ~_cidr_capable_sql(sub.c.status_snapshot)),
        ).select_from(sub)
    ).one()
    if not online_only:
        offline = 0
    live_query_supported = (Device.os == "linux") | (
        (Device.os == "windows")
        & (Device.status_snapshot["capabilities"]["schema"].astext == "1")
        & (Device.status_snapshot["capabilities"]["liveQuery"].astext == "true")
    )
    wanted = (Device.state == DeviceState.ACTIVE.value) & func.coalesce(live_query_supported, False)
    if online_only:
        wanted = wanted & (Device.last_seen_at >= cutoff)
    eligible = list(
        db.execute(base.where(wanted).order_by(Device.hostname, Device.id).limit(MAX_RUN_DEVICES + 1)).scalars()
    )
    skipped: list[tuple[Device, str]] = []
    if target.device_ids is not None:
        chosen = [d.id for d in eligible]
        for d in db.execute(base.where(Device.id.notin_(chosen)).order_by(Device.hostname)).scalars():
            reason = (
                "inactive"
                if d.state != DeviceState.ACTIVE.value
                else "unsupported_on_windows"
                if d.os != "linux"
                and not (
                    isinstance(d.status_snapshot.get("capabilities"), dict)
                    and d.status_snapshot["capabilities"].get("schema") == "1"
                    and d.status_snapshot["capabilities"].get("liveQuery") == "true"
                )
                else "offline"
            )
            skipped.append((d, reason))
    return Resolution(
        eligible,
        matched - inactive - offline - unsupported,
        skipped,
        matched,
        offline,
        inactive,
        unsupported,
        cidr_unsupported,
    )


def _online(d: Device) -> bool:
    if d.last_seen_at is None or d.state != DeviceState.ACTIVE.value:
        return False
    return (utc_now() - to_utc(d.last_seen_at)).total_seconds() <= get_settings().presence_timeout_s


class PreviewBody(BaseModel):
    target: TargetBody
    online_only: bool = True


@router.post("/targets/preview")
def preview_targets(
    body: PreviewBody, principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    res = _resolve(db, principal, body.target, body.online_only)
    return {
        "matched": res.matched,
        "eligible": res.eligible_count,
        "offline": res.offline,
        "inactive": res.inactive,
        "unsupported": res.unsupported,
        # Of the eligible ones, those whose agent lacks ip_in_cidr: a CIDR range outside /8 /16 /24 is refused there.
        "cidr_unsupported": res.cidr_unsupported,
        "too_many": res.eligible_count > MAX_RUN_DEVICES,
        "max": MAX_RUN_DEVICES,
        "devices": [
            {
                "id": str(d.id),
                "hostname": d.hostname,
                "online": _online(d),
                "group": d.group_name,
                "tags": d.tags,
                "os": d.os,
                "cidr": _cidr_capable(d),
            }
            for d in res.eligible[:PREVIEW_DEVICES]
        ],
    }


@router.get("/device-facets")
def device_facets(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    scope = (Device.tenant_id == principal.tenant_id) & Device.superseded_by.is_(None) & Device.visible()
    groups = db.execute(
        select(Device.group_name, func.count()).where(scope).group_by(Device.group_name).order_by(Device.group_name)
    ).all()
    tags: dict[str, int] = {}
    for (tag_map,) in db.execute(select(Device.tags).where(scope).limit(20_000)):
        for k, v in (tag_map or {}).items():
            for key in (k, f"{k}:{v}"):
                tags[key] = tags.get(key, 0) + 1
    return {
        "groups": [{"name": g, "count": n} for g, n in groups],
        "tags": [{"tag": t, "count": n} for t, n in sorted(tags.items())][:500],
    }


# ------------------------------------------------------------------------------ runs


class RunCreate(BaseModel):
    query_ref: str | None = Field(default=None, max_length=160)
    name: str | None = Field(default=None, max_length=200)
    sql: str = Field(min_length=1, max_length=livediscover.MAX_SQL_CHARS)
    variables: dict[str, str] = Field(default_factory=dict, max_length=livediscover.MAX_VARIABLES)
    # The comparison chosen for a variable that offers several ("exact" | "contains" | "prefix").
    match: dict[str, str] = Field(default_factory=dict, max_length=livediscover.MAX_VARIABLES)
    variable_defs: list[VariableDef] = Field(default_factory=list, max_length=livediscover.MAX_VARIABLES)
    target: TargetBody
    online_only: bool = True
    reason: str = Field(min_length=4, max_length=500)
    # The agent refuses envelopes valid for more than 900 s (actions.auth_max_ttl_secs); its idle
    # poll can be as long as 300 s, so the default is the maximum.
    ttl_seconds: int = Field(default=900, ge=60, le=900)


def _reference(db: Session, principal: Principal, ref: str) -> tuple[str, str, list[VariableDef]]:
    """(name, sql, variable definitions) of a system or saved query."""
    if ref.startswith("saved:"):
        try:
            saved_id = uuid.UUID(ref.removeprefix("saved:"))
        except ValueError as exc:
            raise ApiError(404, "not_found", "query not found") from exc
        q = _tenant_saved(db, principal, saved_id)
        return q.name, q.sql, [VariableDef(**v) for v in q.variables]
    system = livediscover.system_query(ref)
    if system is None:
        raise ApiError(404, "not_found", "query not found")
    return system["title"], system["sql"], [VariableDef(**v) for v in system["variables"]]


_BUCKET = {"requested": "pending", "queued": "pending", "delivered": "pending", "accepted": "running"}


def _counts(db: Session, run_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, int]]:
    keys = ("pending", "running", "succeeded", "failed", "rejected", "expired", "cancelled")
    out = {r: dict.fromkeys(keys, 0) for r in run_ids}
    if run_ids:
        grouped = db.execute(
            select(Action.run_id, Action.state, func.count())
            .where(Action.run_id.in_(run_ids))
            .group_by(Action.run_id, Action.state)
        )
        for run_id, state, n in grouped:
            key = _BUCKET.get(state, state)
            out[run_id][key] = out[run_id].get(key, 0) + n
    return out


def _run_view(run: LiveQueryRun, counts: dict[str, int], author: str | None) -> dict[str, Any]:
    target = dict(run.target or {})
    return {
        "id": str(run.id),
        "name": run.name,
        "query_ref": run.query_ref,
        "sql": run.sql,
        "template_sql": target.get("template_sql"),
        "reason": run.reason,
        "target": target.get("selector", {}),
        "online_only": target.get("online_only", True),
        "variables": target.get("variables", {}),
        "match": target.get("match", {}),
        "sql_modified": target.get("sql_modified", False),
        "device_count": run.device_count,
        "created_by": author,
        "created_at": iso(run.created_at),
        "state": "running" if counts["pending"] or counts["running"] else "done",
        "counts": counts,
    }


@router.post("/runs", status_code=201)
def create_run(
    body: RunCreate,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    defs = list(body.variable_defs)
    name = (body.name or "").strip() or "Consulta ad hoc"
    sql_modified = False
    if body.query_ref:
        ref_name, ref_sql, ref_defs = _reference(db, principal, body.query_ref)
        declared = {d.name for d in ref_defs}
        defs = ref_defs + [d for d in body.variable_defs if d.name not in declared]  # the reference's types win
        name = (body.name or "").strip() or ref_name
        sql_modified = body.sql.strip() != ref_sql.strip()
    if len({d.name for d in defs}) != len(defs):
        raise ApiError(400, "invalid_variable", "variable names must be unique")
    final_sql, applied = livediscover.substitute(body.sql, defs, body.variables, body.match)
    match = {k: v for k, v in body.match.items() if k in applied}
    res = _resolve(db, principal, body.target, body.online_only)
    # Compile against every selected OS before queueing anything. A Windows service query must
    # never be accepted against the Linux-only schema or sent to a mixed incompatible fleet.
    platforms = {d.os for d in res.eligible} or {"linux"}
    lint = None
    for os_name in sorted(platforms):
        lint = livediscover.lint(final_sql, os_name)
    assert lint is not None
    livediscover.check_template(body.sql, defs, lint.tables)

    active_runs = db.execute(
        select(func.count(func.distinct(Action.run_id))).where(
            Action.tenant_id == principal.tenant_id,
            Action.requested_by == principal.user.id,
            Action.run_id.is_not(None),
            Action.state.notin_(_TERMINAL),
            Action.expires_at > utc_now(),
        )
    ).scalar_one()
    if active_runs >= MAX_ACTIVE_RUNS_PER_USER:
        raise ApiError(
            429, "too_many_active_runs", f"at most {MAX_ACTIVE_RUNS_PER_USER} runs in progress per user; wait for one"
        )
    if not res.eligible:
        raise ApiError(
            400,
            "no_devices",
            f"no device to run on: {res.matched} matched, {res.offline} offline, {res.inactive} inactive",
        )
    if len(res.eligible) > MAX_RUN_DEVICES:
        raise ApiError(400, "too_many_devices", f"a run is limited to {MAX_RUN_DEVICES} devices; narrow the target")
    if livediscover.CIDR_FUNCTION in lint.functions:
        # An agent without ip_in_cidr refuses the whole query: nothing is queued unless every target runs it.
        lacking = [d for d in res.eligible if not _cidr_capable(d)]
        if lacking:
            ranges = livediscover.cidr_ranges(defs, body.variables)
            what = f"a faixa {', '.join(ranges)}" if ranges else "a função ip_in_cidr"
            sample = ", ".join(d.hostname for d in lacking[:5]) + ("…" if len(lacking) > 5 else "")
            raise ApiError(
                409,
                "cidr_unsupported",
                f"{what} exige agente com suporte a ip_in_cidr; use /8, /16 ou /24 ou atualize os agentes "
                f"({len(lacking)} de {len(res.eligible)} dispositivos sem suporte: {sample})",
            )

    run_id = uuid.uuid4()
    payload, _, _ = validate_payload("LiveQuery", "LiveQuery", {"queryId": str(run_id), "sql": final_sql})
    selector = body.target.selector()
    run = LiveQueryRun(
        id=run_id,
        tenant_id=principal.tenant_id,
        name=name[:200],
        query_ref=body.query_ref,
        sql=final_sql,
        reason=body.reason,
        target={
            "selector": selector,
            "online_only": body.online_only,
            "variables": applied,
            "match": match,
            "template_sql": body.sql if applied else None,
            "sql_modified": sql_modified,
            "tables": lint.tables,
            "skipped": {"offline": res.offline, "inactive": res.inactive, "unsupported": res.unsupported},
        },
        device_count=len(res.eligible),
        created_by=principal.user.id,
    )
    db.add(run)
    db.flush()
    expires = utc_now() + timedelta(seconds=body.ttl_seconds)
    actions = [
        Action(
            id=uuid.uuid4(),
            tenant_id=principal.tenant_id,
            device_id=d.id,
            app_id="LiveQuery",
            kind="LiveQuery",
            payload=payload,
            reason=body.reason,
            requested_by=principal.user.id,
            state=ActionState.QUEUED.value,
            expires_at=expires,
            run_id=run.id,
        )
        for d in res.eligible
    ]
    db.add_all(actions)
    db.flush()
    db.add_all(
        [
            ActionEvent(
                action_id=a.id,
                tenant_id=a.tenant_id,
                from_state=None,
                to_state=a.state,
                actor=principal.actor,
                detail={"reason": body.reason, "run_id": str(run.id)},
            )
            for a in actions
        ]
    )
    notify_signer(db)
    _audit(
        db,
        principal,
        request,
        "live_discover.run",
        "live_query_run",
        str(run.id),
        {
            "name": run.name,
            "query_ref": body.query_ref,
            "sql_modified": sql_modified,
            "sql_sha256": _sha(final_sql),
            "tables": lint.tables,
            "target": selector if "device_ids" not in selector else {"device_ids": len(selector["device_ids"])},
            "online_only": body.online_only,
            "devices": len(actions),
            "skipped": {"offline": res.offline, "inactive": res.inactive, "unsupported": res.unsupported},
        },
    )
    db.commit()
    return {
        "run": _run_view(run, _counts(db, [run.id])[run.id], principal.user.username),
        "skipped": [
            {"device_id": str(d.id), "hostname": d.hostname, "why": why} for d, why in res.skipped[:PREVIEW_DEVICES]
        ],
    }


@router.get("/runs")
def list_runs(
    limit: int = 50,
    offset: int = 0,
    mine: bool = False,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    scope = LiveQueryRun.tenant_id == principal.tenant_id
    if mine:
        scope = scope & (LiveQueryRun.created_by == principal.user.id)
    total = db.execute(select(func.count()).select_from(LiveQueryRun).where(scope)).scalar_one()
    rows = db.execute(
        select(LiveQueryRun, User.username)
        .outerjoin(User, User.id == LiveQueryRun.created_by)
        .where(scope)
        .order_by(LiveQueryRun.created_at.desc(), LiveQueryRun.id)
        .limit(limit)
        .offset(offset)
    ).all()
    counts = _counts(db, [r.id for r, _ in rows])
    return {
        "items": [_run_view(r, counts[r.id], author) for r, author in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _tenant_run(db: Session, principal: Principal, run_id: uuid.UUID) -> tuple[LiveQueryRun, str | None]:
    row = db.execute(
        select(LiveQueryRun, User.username)
        .outerjoin(User, User.id == LiveQueryRun.created_by)
        .where(LiveQueryRun.id == run_id, LiveQueryRun.tenant_id == principal.tenant_id)
    ).first()
    if row is None:
        raise ApiError(404, "not_found", "run not found")
    return row[0], row[1]


def _device_view(action: Action, hostname: str) -> dict[str, Any]:
    result = action.result or {}
    outcome = livediscover.classify(action.state, result)
    message = result.get("result_message") or result.get("summary") or result.get("result_reason") or None
    if action.state == ActionState.SUCCEEDED.value and "result_status" not in result:
        # The agent acknowledged success; the action_result row with the data is still on its way.
        late = action.completed_at is not None and utc_now() - to_utc(action.completed_at) > RESULT_GRACE
        outcome = "failed" if late else "running"
        message = "o agente concluiu, mas o resultado não chegou" if late else None
    if outcome == "rejected" and result.get("result_reason"):
        message = result["result_reason"] + (f": {result['result_message']}" if result.get("result_message") else "")
    return {
        "device_id": str(action.device_id),
        "hostname": hostname,
        "action_id": str(action.id),
        "state": action.state,
        "outcome": outcome,
        "message": message,
        "rows": result.get("result_row_count") if outcome in ("ok", "empty", "truncated") else None,
        # A result the agent cut at whole rows (contract §6.7): ``rows`` of ``rows_total`` arrived; None when the
        # agent did not say (an older agent sends a cut result empty).
        "rows_total": result.get("result_rows_total") if outcome == "truncated" else None,
        "finished_at": iso(action.completed_at),
    }


def _run_actions(db: Session, run: LiveQueryRun) -> list[tuple[Action, str]]:
    rows = db.execute(
        select(Action, Device.hostname)
        .join(Device, Device.id == Action.device_id)
        .where(Action.run_id == run.id, Action.tenant_id == run.tenant_id)
        .order_by(Device.hostname, Action.device_id)
    ).all()
    return [(a, h) for a, h in rows]


def _with_rows(actions: list[tuple[Action, str]], device_id: uuid.UUID | None) -> list[tuple[Action, str]]:
    """The actions whose result carries data, in host order (a result cut at whole rows by the agent included: its
    rows are the first ones of the query, contract §6.7)."""
    out = []
    for a, h in actions:
        r = a.result or {}
        if device_id is not None and a.device_id != device_id:
            continue
        if a.state == ActionState.SUCCEEDED.value and r.get("result_data_bytes"):
            out.append((a, h))
    return out


def _columns(actions: list[tuple[Action, str]]) -> list[str]:
    cols: list[str] = []
    for a, _ in actions:
        for c in (a.result or {}).get("result_columns") or []:
            if c not in cols:
                cols.append(c)
    return cols


def _aligned(columns: list[str], own: list[str], row: list[str]) -> list[str]:
    if own == columns:
        return row
    by_name = dict(zip(own, row, strict=False))
    return [by_name.get(c, "") for c in columns]


def _fetch(
    principal: Principal, run: LiveQueryRun, chunk: list[tuple[Action, str]]
) -> dict[str, tuple[list[str], list[list[str]]]]:
    pairs = [(str(a.id), str(a.device_id)) for a, _ in chunk]
    return livediscover.fetch_results(str(principal.tenant_id), pairs, to_utc(run.created_at))


def _matching_rows(
    principal: Principal,
    run: LiveQueryRun,
    sources: list[tuple[Action, str]],
    columns: list[str],
    q: str | None,
    column: str | None,
    cap: int,
) -> Iterator[tuple[str, str, list[str]]]:
    """``(device_id, hostname, values)`` of every row matching ``q``, host by host, up to ``cap``."""
    needle = (q or "").lower()
    col_index = columns.index(column) if column and column in columns else None
    yielded = 0
    for start in range(0, len(sources), SCAN_CHUNK):
        chunk = sources[start : start + SCAN_CHUNK]
        results = _fetch(principal, run, chunk)
        for a, host in chunk:
            own_cols, rows = results.get(str(a.id), ([], []))
            for row in rows:
                values = _aligned(columns, own_cols, row)
                if needle:
                    cells = [values[col_index]] if col_index is not None else values
                    if not any(needle in v.lower() for v in cells):
                        continue
                yield str(a.device_id), host, values
                yielded += 1
                if yielded >= cap:
                    return


@router.get("/runs/{run_id}")
def get_run(
    run_id: uuid.UUID,
    offset: int = Query(default=0, ge=0, le=10_000_000),
    limit: int = Query(default=200, ge=1, le=RESULT_PAGE_MAX),
    device_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=256),
    column: str | None = Query(default=None, max_length=128),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    run, author = _tenant_run(db, principal, run_id)
    actions = _run_actions(db, run)
    devices = [_device_view(a, h) for a, h in actions]
    sources = _with_rows(actions, device_id)
    columns = _columns(sources)
    rows: list[dict[str, Any]] = []
    if q:
        matches = list(_matching_rows(principal, run, sources, columns, q, column, EXPORT_MAX_ROWS))
        total = len(matches)
        rows = [{"device_id": d, "hostname": h, "values": v} for d, h, v in matches[offset : offset + limit]]
    else:
        # Row counts arrive with each result (actions.apply_action_results): only the hosts that
        # overlap the requested page are read back from the data lake.
        window: list[tuple[Action, str, int]] = []
        total = 0
        for a, h in sources:
            n = int((a.result or {}).get("result_row_count") or 0)
            if n and total + n > offset and total < offset + limit:
                window.append((a, h, total))
            total += n
        results = _fetch(principal, run, [(a, h) for a, h, _ in window]) if window else {}
        for a, h, first in window:
            own_cols, data = results.get(str(a.id), ([], []))
            lo, hi = max(0, offset - first), min(len(data), offset + limit - first)
            rows += [
                {"device_id": str(a.device_id), "hostname": h, "values": _aligned(columns, own_cols, r)}
                for r in data[lo:hi]
            ]
    return {
        "run": _run_view(run, _counts(db, [run.id])[run.id], author),
        "devices": devices,
        "columns": columns,
        "rows": rows,
        "total_rows": total,
        "offset": offset,
        "limit": limit,
        "complete": not any(d["outcome"] in ("pending", "running") for d in devices),
    }


_CSV_RISKY = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: str) -> str:
    """Neutralise spreadsheet formulas (CSV injection): host data is attacker-controlled. Spreadsheets also evaluate
    a formula after leading spaces or tabs (``" =HYPERLINK(...)"``)."""
    return "'" + value if value.lstrip(" \t\r\n").startswith(_CSV_RISKY) or value.startswith(_CSV_RISKY) else value


@router.get("/runs/{run_id}/export.csv")
def export_run(
    run_id: uuid.UUID,
    request: Request,
    q: str | None = Query(default=None, max_length=256),
    column: str | None = Query(default=None, max_length=128),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    run, _ = _tenant_run(db, principal, run_id)
    sources = _with_rows(_run_actions(db, run), None)
    columns = _columns(sources)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["hostname", "device_id", *columns])
    count, truncated = 0, False
    for device, host, values in _matching_rows(principal, run, sources, columns, q, column, EXPORT_MAX_ROWS + 1):
        if count == EXPORT_MAX_ROWS:
            truncated = True
            break
        writer.writerow([_csv_cell(host), device, *(_csv_cell(v) for v in values)])
        count += 1
    detail = {"rows": count, "filtered": bool(q), "truncated": truncated}
    _audit(db, principal, request, "live_discover.export", "live_query_run", str(run.id), detail)
    db.commit()
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="live-discover-{str(run.id)[:8]}.csv"',
            "X-OpenEDR-Rows": str(count),
            "X-OpenEDR-Truncated": "true" if truncated else "false",
        },
    )
