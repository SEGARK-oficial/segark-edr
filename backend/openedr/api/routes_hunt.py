"""Hunting with SQL on the data lake and the unified query space (docs/features/hunting-sql.md, contract §3).

* ``GET /api/hunt/schema``: the views, their columns (type, description, example) and the limits;
* ``POST /api/hunt/validate``: the validator and ClickHouse's parser, with line/column on error;
* ``POST /api/hunt/runs`` (asynchronous), ``GET``/``DELETE /api/hunt/runs/{id}``, ``GET .../export.csv``;
* ``GET /api/hunt/library``: one catalogue of the data lake system queries, the Live Discover library and the
  tenant's saved queries of both kinds (a Live Discover query still runs through ``/api/live-discover/runs``);
* ``/api/hunt/queries``: the tenant's saved queries (``saved_query``, ``source`` = ``datalake`` | ``live``).
"""

import csv
import io
import json
import re
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import attack, audit, hunt, livediscover
from openedr.api.routes_queries import _csv_cell
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import HuntRun, LiveQueryRun, Role, SavedQuery, User
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api/hunt", tags=["hunt"])

MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
RESULT_PAGE_MAX = 5000
RECENT_MAX = 30
PLATFORMS = ("linux", "windows")


def _audit(
    db: Session, principal: Principal, request: Request, action: str, target: str, detail: dict[str, Any]
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="saved_query" if action.startswith("hunt.query") else "hunt_run",
        target_id=target,
        ip=client_ip(request),
        detail=detail,
    )


# ------------------------------------------------------------------------------ schema and validation


@router.get("/schema")
def get_schema(_: Principal = Depends(current_principal)) -> dict[str, Any]:
    return hunt.schema()


class ValidateBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sql: str = Field(min_length=1, max_length=hunt.MAX_SQL_BYTES * 2)
    variables: list[hunt.VariableValue] = Field(default_factory=list, max_length=hunt.MAX_VARIABLES)


@router.post("/validate")
def validate(body: ValidateBody, principal: Principal = Depends(require_role("analyst"))) -> dict[str, Any]:
    analysis = hunt.analyze(body.sql)
    declared = {v.name: v.type for v in body.variables}
    # While a query is being written its variables may not be declared yet: they validate as text.
    defs = [hunt.VariableDef(name=n, type=declared.get(n, "string")) for n in analysis.variables]
    bindings, params, _ = hunt.bind(analysis, defs, {}, sample=True)
    compiled = hunt.compile_query(analysis, bindings, hunt.DEFAULT_ROWS)
    hunt.explain(str(principal.tenant_id), compiled, params, analysis)
    return {"ok": True, "variables_found": analysis.variables, "views": analysis.views}


# ------------------------------------------------------------------------------ runs


class RunBody(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)
    sql: str = Field(min_length=1, max_length=hunt.MAX_SQL_BYTES * 2)
    variables: list[hunt.VariableValue] = Field(default_factory=list, max_length=hunt.MAX_VARIABLES)
    from_: str | None = Field(default=None, alias="from", max_length=64)
    to: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=hunt.DEFAULT_ROWS, ge=1, le=hunt.MAX_ROWS)
    query_ref: str | None = Field(default=None, max_length=160)
    name: str | None = Field(default=None, max_length=200)


def _visible_saved(principal: Principal) -> Any:
    return (SavedQuery.tenant_id == principal.tenant_id) & (
        (SavedQuery.visibility == "tenant") | (SavedQuery.created_by == principal.user.id)
    )


def _saved(db: Session, principal: Principal, query_id: uuid.UUID, lock: bool = False) -> SavedQuery:
    """A saved query this user may see; a change (``lock``) by an administrator reaches private ones too (contract
    §1: an administrator shares and deletes the queries of others)."""
    scope = (
        SavedQuery.tenant_id == principal.tenant_id
        if lock and principal.has_role(Role.ADMIN)
        else _visible_saved(principal)
    )
    stmt = select(SavedQuery).where(SavedQuery.id == query_id, scope)
    if lock:
        stmt = stmt.with_for_update()
    found = db.execute(stmt).scalar_one_or_none()
    if found is None:
        raise ApiError(404, "not_found", "consulta não encontrada")
    return found


def _reference(db: Session, principal: Principal, ref: str) -> tuple[str, str, list[hunt.VariableDef]]:
    """(title, SQL, variable definitions) of a data lake query of the library."""
    if ref.startswith("saved:"):
        try:
            saved_id = uuid.UUID(ref.removeprefix("saved:"))
        except ValueError as exc:
            raise ApiError(404, "not_found", "consulta não encontrada") from exc
        q = _saved(db, principal, saved_id)
        if q.source != "datalake":
            raise ApiError(422, "live_query", "consulta ao vivo: execute pelo Live Discover (/api/live-discover/runs)")
        return q.name, q.sql, [hunt.VariableDef(**v) for v in q.variables]
    system = hunt.system_query(ref)
    if system is None:
        if livediscover.system_query(ref) is not None:
            raise ApiError(422, "live_query", "consulta ao vivo: execute pelo Live Discover (/api/live-discover/runs)")
        raise ApiError(404, "not_found", "consulta não encontrada")
    return system["title"], system["sql"], [hunt.VariableDef(**v) for v in system["variables"]]


@router.post("/runs", status_code=202)
def create_run(
    body: RunBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    frm, to = hunt.parse_window(body.from_, body.to)
    sent = {v.name.strip(): v for v in body.variables}
    defs = [hunt.VariableDef(name=v.name, type=v.type) for v in sent.values()]
    name = (body.name or "").strip() or "Consulta ad hoc"
    ref_matches = None
    if body.query_ref:
        title, ref_sql, ref_defs = _reference(db, principal, body.query_ref)
        declared = {d.name for d in ref_defs}
        defs = ref_defs + [d for d in defs if d.name not in declared]  # the reference's types and defaults win
        # A changed SQL is not the referenced query: recorded as such, never shown under its title alone (B2).
        ref_matches = body.sql.strip() == ref_sql.strip()
        name = (body.name or "").strip() or (title if ref_matches else f"{title} (modificada)")
    run = hunt.start_run(
        db,
        hunt.RunRequest(
            tenant_id=principal.tenant_id,
            user_id=principal.user.id,
            ip=client_ip(request),
            name=name,
            query_ref=body.query_ref,
            template=body.sql,
            defs=defs,
            values={n: v.value for n, v in sent.items()},
            frm=frm,
            to=to,
            limit=body.limit,
            ref_matches=ref_matches,
        ),
    )
    return {"id": str(run.id), "status": run.status}


def _run(db: Session, principal: Principal, run_id: uuid.UUID) -> HuntRun:
    run = db.execute(
        select(HuntRun).where(HuntRun.id == run_id, HuntRun.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if run is None or (run.created_by != principal.user.id and not principal.has_role(Role.ADMIN)):
        raise ApiError(404, "not_found", "execução não encontrada")
    return run


def _run_view(run: HuntRun, offset: int, limit: int) -> dict[str, Any]:
    rows = run.result or []
    return {
        "id": str(run.id),
        "name": run.name,
        "query_ref": run.query_ref,
        "ref_matches": run.ref_matches,
        "status": run.status,
        "progress": hunt.progress(run),
        "columns": run.columns or [],
        "rows": rows[offset : offset + limit],
        "row_count": run.row_count or 0,
        "offset": offset,
        "limit": limit,
        "truncated": run.truncated,
        "expired": run.expired,
        "error": run.error,
        "started_at": iso(run.started_at),
        "finished_at": iso(run.finished_at),
        "sql": run.sql,
        "sql_sha256": run.sql_sha256,
        "variables": run.variables,
        "views": run.views,
        "from": iso(run.window_from),
        "to": iso(run.window_to),
        "time_column": run.time_column,
    }


@router.get("/runs/{run_id}")
def get_run(
    run_id: uuid.UUID,
    offset: int = Query(default=0, ge=0, le=hunt.MAX_ROWS),
    limit: int = Query(default=500, ge=1, le=RESULT_PAGE_MAX),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    run = _run(db, principal, run_id)
    if run.status == "running":
        hunt.reap_stale(db, principal.tenant_id)
        db.commit()
        db.refresh(run)
    return _run_view(run, offset, limit)


@router.delete("/runs/{run_id}")
def cancel_run(
    run_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    run = _run(db, principal, run_id)
    hunt.cancel(db, run, principal.user.id, client_ip(request))
    db.commit()
    db.refresh(run)
    return {"id": str(run.id), "status": run.status}


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list | dict):
        return _csv_cell(json.dumps(value, ensure_ascii=False))
    return _csv_cell(str(value))


@router.get("/runs/{run_id}/export.csv")
def export_run(
    run_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    run = _run(db, principal, run_id)
    if run.status != "done" or run.expired:
        raise ApiError(409, "not_ready", "a execução não tem resultado para exportar")
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([_csv_cell(c["name"]) for c in run.columns or []])
    for row in run.result or []:
        writer.writerow([_cell(v) for v in row])
    _audit(db, principal, request, "hunt.export", str(run.id), {"rows": run.row_count, "truncated": run.truncated})
    db.commit()
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="hunt-{str(run.id)[:8]}.csv"',
            "X-OpenEDR-Rows": str(run.row_count or 0),
            "X-OpenEDR-Truncated": "true" if run.truncated else "false",
        },
    )


# ------------------------------------------------------------------------------ library


def _can_edit(q: SavedQuery, principal: Principal) -> bool:
    return principal.has_role(Role.ADMIN) or (principal.has_role(Role.ANALYST) and q.created_by == principal.user.id)


def _saved_item(q: SavedQuery, owner: str | None, principal: Principal) -> dict[str, Any]:
    live = q.source == "live"
    return {
        "id": str(q.id),
        "ref": f"saved:{q.id}",
        "source": q.source,
        "os": list(q.os or (list(PLATFORMS) if not live else ["linux"])),
        "category": hunt.live_category(q.category) if live else q.category,
        "title": q.name,
        "description": q.description,
        "mitre": q.mitre,
        "sql": q.sql,
        "variables": q.variables,
        "default_range": q.default_range,
        "owner": owner,
        "visibility": q.visibility,
        "editable": _can_edit(q, principal),
        "created_at": iso(q.created_at),
        "updated_at": iso(q.updated_at),
    }


def _live_items() -> list[dict[str, Any]]:
    return [
        {
            "ref": q["id"],
            "source": "live",
            "os": q["os"],
            "category": hunt.live_category(q["category"], q.get("tables")),
            "live_category": q["category"],
            "title": q["title"],
            "description": q["description"],
            "mitre": q.get("mitre", []),
            "sql": q["sql"],
            "variables": q.get("variables", []),
            "default_range": None,
            "owner": None,
            "visibility": "system",
            "editable": False,
        }
        for q in livediscover.library("all")["queries"]
    ]


def _last_runs(db: Session, principal: Principal) -> dict[str, str]:
    """ref -> when this user last ran it (data lake runs kept 30 days, Live Discover runs)."""
    last: dict[str, Any] = {}
    for ref, at in db.execute(
        select(HuntRun.query_ref, func.max(HuntRun.started_at))
        .where(
            HuntRun.tenant_id == principal.tenant_id,
            HuntRun.created_by == principal.user.id,
            HuntRun.query_ref.is_not(None),
        )
        .group_by(HuntRun.query_ref)
    ):
        last[ref] = at
    for ref, at in db.execute(
        select(LiveQueryRun.query_ref, func.max(LiveQueryRun.created_at))
        .where(
            LiveQueryRun.tenant_id == principal.tenant_id,
            LiveQueryRun.created_by == principal.user.id,
            LiveQueryRun.query_ref.is_not(None),
        )
        .group_by(LiveQueryRun.query_ref)
    ):
        if ref not in last or at > last[ref]:
            last[ref] = at
    return {ref: iso(at) for ref, at in last.items() if at is not None}


@router.get("/library")
def get_library(
    source: Literal["all", "datalake", "live"] = "all",
    os_name: Literal["linux", "windows"] | None = Query(default=None, alias="os"),
    category: str | None = Query(default=None, max_length=32),
    q: str | None = Query(default=None, max_length=200),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    if source in ("all", "datalake"):
        items += [dict(i) for i in hunt.system_library()]
    if source in ("all", "live"):
        items += _live_items()
    saved = select(SavedQuery, User.username).outerjoin(User, User.id == SavedQuery.created_by)
    saved = saved.where(_visible_saved(principal)).order_by(SavedQuery.name).limit(1000)
    if source != "all":
        saved = saved.where(SavedQuery.source == source)
    items += [_saved_item(sq, owner, principal) for sq, owner in db.execute(saved).all()]
    last = _last_runs(db, principal)
    for item in items:
        item["last_run_at"] = last.get(item["ref"])
    if os_name:
        items = [i for i in items if os_name in i["os"]]
    if q:
        # an ATT&CK id finds the technique by either name (T1562.001 and T1685: openedr/attack.py)
        needles = {q.casefold(), attack.canonical(q.strip()).casefold()}
        items = [
            i
            for i in items
            if any(
                needle in " ".join([i["title"], i["description"] or "", i["ref"], *i["mitre"]]).casefold()
                or needle in " ".join(attack.canonical(m) for m in i["mitre"]).casefold()
                for needle in needles
            )
        ]
    counts = {c["id"]: {"datalake": 0, "live": 0} for c in hunt.CATEGORIES}
    for i in items:
        counts[i["category"]][i["source"]] += 1
        if i["visibility"] != "system":
            counts["custom"][i["source"]] += 1
        if i["last_run_at"]:
            counts["recent"][i["source"]] += 1
    if category == "recent":
        items = sorted((i for i in items if i["last_run_at"]), key=lambda i: i["last_run_at"], reverse=True)
        items = items[:RECENT_MAX]
    elif category == "custom":
        items = [i for i in items if i["visibility"] != "system"]
    elif category:
        items = [i for i in items if i["category"] == category]
    return {"categories": [{**c, "count": counts[c["id"]]} for c in hunt.CATEGORIES], "queries": items}


# ------------------------------------------------------------------------------ saved queries


class QueryBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    title: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    category: str = Field(default="custom", max_length=32)
    source: Literal["datalake", "live"] = "datalake"
    os: list[str] = Field(default_factory=list, max_length=2)
    sql: str = Field(min_length=1, max_length=hunt.MAX_SQL_BYTES * 2)
    variables: list[dict[str, Any]] = Field(default_factory=list, max_length=hunt.MAX_VARIABLES)
    default_range: str | None = None
    visibility: Literal["private", "tenant"] = "private"
    mitre: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("title")
    @classmethod
    def _title(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable():
            raise ValueError("printable title required")
        return value

    @field_validator("category")
    @classmethod
    def _category(cls, value: str) -> str:
        if value not in hunt.SAVABLE_CATEGORIES:
            raise ValueError("unknown category")
        return value

    @field_validator("os")
    @classmethod
    def _os(cls, value: list[str]) -> list[str]:
        if any(v not in PLATFORMS for v in value) or len(set(value)) != len(value):
            raise ValueError("os is a list of linux and/or windows")
        return [p for p in PLATFORMS if p in value]

    @field_validator("default_range")
    @classmethod
    def _range(cls, value: str | None) -> str | None:
        if value is not None and value not in hunt.RANGES:
            raise ValueError(f"default_range must be one of {', '.join(hunt.RANGES)}")
        return value

    @field_validator("mitre")
    @classmethod
    def _mitre(cls, value: list[str]) -> list[str]:
        if any(not MITRE_RE.match(t) for t in value):
            raise ValueError("MITRE ATT&CK technique ids like T1059 or T1059.004")
        return value


class QueryPatch(BaseModel):
    model_config = ConfigDict(extra="ignore")
    title: str | None = None
    description: str | None = None
    category: str | None = None
    source: Literal["datalake", "live"] | None = None
    os: list[str] | None = None
    sql: str | None = None
    variables: list[dict[str, Any]] | None = None
    default_range: str | None = None
    visibility: Literal["private", "tenant"] | None = None
    mitre: list[str] | None = None


def _checked_variables(body: QueryBody) -> list[dict[str, Any]]:
    """The variables in the shape of their engine, after the SQL itself is validated (422 on any problem)."""
    if body.source == "datalake":
        try:
            defs = [hunt.VariableDef(**v) for v in body.variables]
        except ValueError as exc:
            raise ApiError(422, "variable_invalid", f"variável inválida: {exc}") from exc
        if len({d.name for d in defs}) != len(defs):
            raise ApiError(422, "variable_invalid", "nomes de variáveis repetidos")
        analysis = hunt.analyze(body.sql)
        hunt.bind(analysis, defs, {}, sample=True)  # every $$Name$$ declared, types usable where they are
        for d in defs:
            if not hunt._empty(d.default):
                d.default = hunt.coerce(d.name, d.type, d.default)
        return [d.model_dump() for d in defs]
    if not body.os:
        raise ApiError(422, "invalid_request", "uma consulta ao vivo precisa de ao menos um sistema (os)")
    if len(body.sql) > livediscover.MAX_SQL_CHARS:
        raise ApiError(422, "sql_too_large", f"uma consulta ao vivo tem até {livediscover.MAX_SQL_CHARS} caracteres")
    try:
        live_defs = [livediscover.VariableDef(**v) for v in body.variables]
    except ValueError as exc:
        raise ApiError(422, "variable_invalid", f"variável inválida: {exc}") from exc
    if len({d.name for d in live_defs}) != len(live_defs):
        raise ApiError(422, "variable_invalid", "nomes de variáveis repetidos")
    livediscover.lint_template(body.sql, live_defs)
    return [d.model_dump(exclude_none=True) for d in live_defs]


def _store(db: Session) -> None:
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "name_taken", "já existe uma consulta salva com este nome") from exc


def _apply(q: SavedQuery, body: QueryBody, variables: list[dict[str, Any]]) -> None:
    q.name, q.description, q.category, q.source = body.title, body.description, body.category, body.source
    q.os = body.os if body.source == "live" else []
    q.sql, q.variables, q.default_range = body.sql, variables, body.default_range
    q.visibility, q.mitre = body.visibility, body.mitre


@router.post("/queries", status_code=201)
def create_query(
    body: QueryBody,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.visibility == "tenant" and not principal.has_role(Role.ADMIN):
        raise ApiError(403, "forbidden", "só um administrador compartilha uma consulta com toda a organização")
    variables = _checked_variables(body)
    q = SavedQuery(tenant_id=principal.tenant_id, created_by=principal.user.id)
    _apply(q, body, variables)
    db.add(q)
    _store(db)
    detail = {"name": q.name, "source": q.source, "visibility": q.visibility, "sql_sha256": hunt.sha256(q.sql)}
    _audit(db, principal, request, "hunt.query.create", str(q.id), detail)
    db.commit()
    return _saved_item(q, principal.user.username, principal)


def _owner(db: Session, user_id: uuid.UUID | None) -> str | None:
    return db.execute(select(User.username).where(User.id == user_id)).scalar() if user_id else None


@router.get("/queries/{query_id}")
def get_query(
    query_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    q = _saved(db, principal, query_id)
    return _saved_item(q, _owner(db, q.created_by), principal)


@router.patch("/queries/{query_id}")
def update_query(
    query_id: uuid.UUID,
    patch: QueryPatch,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = _saved(db, principal, query_id, lock=True)
    if not _can_edit(q, principal):
        raise ApiError(403, "forbidden", "só o autor ou um administrador altera esta consulta")
    current = {
        "title": q.name,
        "description": q.description,
        "category": q.category if q.category in hunt.SAVABLE_CATEGORIES else hunt.live_category(q.category),
        "source": q.source,
        "os": q.os,
        "sql": q.sql,
        "variables": q.variables,
        "default_range": q.default_range,
        "visibility": q.visibility,
        "mitre": q.mitre,
    }
    try:
        body = QueryBody(**{**current, **patch.model_dump(exclude_unset=True)})
    except ValueError as exc:
        raise ApiError(400, "invalid_request", f"invalid fields: {exc}") from exc
    # Only an administrator shares, or keeps shared, a query: an analyst's edit of a shared one must make it private
    # (audit B1: a query an analyst shared through Live Discover before this rule stays shared only until edited).
    if body.visibility == "tenant" and not principal.has_role(Role.ADMIN):
        raise ApiError(403, "forbidden", "só um administrador compartilha uma consulta com toda a organização")
    variables = _checked_variables(body)
    _apply(q, body, variables)
    q.updated_at = utc_now()
    _store(db)
    detail = {"name": q.name, "source": q.source, "visibility": q.visibility, "sql_sha256": hunt.sha256(q.sql)}
    _audit(db, principal, request, "hunt.query.update", str(q.id), detail)
    db.commit()
    return _saved_item(q, _owner(db, q.created_by), principal)


@router.delete("/queries/{query_id}", status_code=204)
def delete_query(
    query_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    q = _saved(db, principal, query_id, lock=True)
    if not _can_edit(q, principal):
        raise ApiError(403, "forbidden", "só o autor ou um administrador apaga esta consulta")
    _audit(db, principal, request, "hunt.query.delete", str(q.id), {"name": q.name, "source": q.source})
    db.delete(q)
    db.commit()
    return Response(status_code=204)
