"""Saved data lake searches and the data lake catalog (docs/features/busca-no-data-lake.md).

Who does what:

* anyone in the organisation lists and reads the searches shared with it (``visibility='tenant'``) and their own;
* an analyst saves searches and runs them (running is a data lake search: ``/search/events`` needs analyst too);
* the owner or an administrator changes or deletes one. Every change is audited (``saved_search.*``), and every
  run like any other search (``search.events`` / ``search.ioc``, with the saved search's id).

Another organisation's search, or a private search of someone else, is a 404: its existence is not disclosed.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit, datalake_library, search
from openedr import saved_searches as ss
from openedr.api.people import user_names
from openedr.api.routes_devices import tenant_device
from openedr.api.routes_search import SearchBody, _audit_query, _hostnames, _query_detail, _run_search, _ts
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import SavedSearch
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["saved-searches"])


def _strip(value: Any) -> Any:
    return (value.strip() or None) if isinstance(value, str) else value


class SavedSearchCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=3, max_length=ss.NAME_MAX)
    description: str | None = Field(default=None, max_length=ss.DESCRIPTION_MAX)
    visibility: Literal["private", "tenant"] = "private"
    definition: dict[str, Any]
    tags: list[str] = Field(default_factory=list, max_length=ss.TAGS_MAX)

    @field_validator("name", "description", mode="before")
    @classmethod
    def _clean(cls, value: Any) -> Any:
        return _strip(value)


class SavedSearchPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=3, max_length=ss.NAME_MAX)
    description: str | None = Field(default=None, max_length=ss.DESCRIPTION_MAX)
    visibility: Literal["private", "tenant"] | None = None
    definition: dict[str, Any] | None = None
    tags: list[str] | None = Field(default=None, max_length=ss.TAGS_MAX)

    @field_validator("name", "description", mode="before")
    @classmethod
    def _clean(cls, value: Any) -> Any:
        return _strip(value)


class RunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cursor: str | None = Field(default=None, max_length=512)
    limit: int | None = Field(default=None, ge=1, le=search.MAX_LIMIT)


def _visible(principal: Principal) -> Any:
    return (SavedSearch.tenant_id == principal.tenant_id) & or_(
        SavedSearch.owner_id == principal.user.id, SavedSearch.visibility == "tenant"
    )


def _can_edit(principal: Principal, row: SavedSearch) -> bool:
    return principal.has_role("analyst") and (row.owner_id == principal.user.id or principal.has_role("admin"))


def _get(db: Session, principal: Principal, search_id: uuid.UUID) -> SavedSearch:
    row = db.execute(select(SavedSearch).where(SavedSearch.id == search_id, _visible(principal))).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "saved search not found")
    return row


def _view(db: Session, principal: Principal, row: SavedSearch) -> dict[str, Any]:
    names = user_names(db, principal.tenant_id, [row.owner_id])
    return ss.view(row, owner_name=names.get(str(row.owner_id)), can_edit=_can_edit(principal, row))


def _check_device(db: Session, principal: Principal, definition: dict[str, Any]) -> None:
    if definition.get("device_id"):
        tenant_device(db, principal, uuid.UUID(definition["device_id"]))  # 404 for another tenant's device


def _audit(db: Session, principal: Principal, request: Request, action: str, row: SavedSearch, **extra: Any) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="saved_search",
        target_id=str(row.id),
        ip=client_ip(request),
        detail={**ss.audit_detail(row), **extra},
    )


def _flush(db: Session) -> None:
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "name_taken", "you already have a saved search with this name") from exc


@router.get("/saved-searches")
def list_saved_searches(
    scope: Literal["all", "mine", "tenant"] = "all",
    q: str | None = Query(default=None, max_length=120),
    tag: str | None = Query(default=None, max_length=32),
    kind: Literal["events", "ioc"] | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10_000),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """``mine``: the caller's (private and shared); ``tenant``: shared with the organisation (anyone's); ``all``:
    both. ``q`` looks in the name and the description, ``tag`` is one exact tag (any case)."""
    where = [_visible(principal)]
    if scope == "mine":
        where.append(SavedSearch.owner_id == principal.user.id)
    elif scope == "tenant":
        where.append(SavedSearch.visibility == "tenant")
    if q and q.strip():
        pattern = "%" + q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append(
            or_(SavedSearch.name.ilike(pattern, escape="\\"), SavedSearch.description.ilike(pattern, escape="\\"))
        )
    if tag and tag.strip():
        where.append(
            text(
                "EXISTS (SELECT 1 FROM jsonb_array_elements_text(saved_search.tags) AS t(tag)"
                " WHERE lower(t.tag) = :tag)"
            ).bindparams(tag=" ".join(tag.split()).lower())
        )
    if kind:
        where.append(SavedSearch.kind == kind)
    total = db.execute(select(func.count()).select_from(SavedSearch).where(*where)).scalar_one()
    rows = list(
        db.execute(
            select(SavedSearch)
            .where(*where)
            .order_by(SavedSearch.updated_at.desc(), SavedSearch.id)
            .limit(limit)
            .offset(offset)
        ).scalars()
    )
    names = user_names(db, principal.tenant_id, {r.owner_id for r in rows})
    return {
        "items": [ss.view(r, owner_name=names.get(str(r.owner_id)), can_edit=_can_edit(principal, r)) for r in rows],
        "total": total,
    }


@router.post("/saved-searches", status_code=201)
def create_saved_search(
    body: SavedSearchCreate,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    definition = ss.validate_definition(body.definition)
    _check_device(db, principal, definition)
    owned = db.execute(
        select(func.count()).select_from(SavedSearch).where(SavedSearch.owner_id == principal.user.id)
    ).scalar_one()
    if owned >= ss.MAX_PER_OWNER:
        raise ApiError(409, "too_many", f"at most {ss.MAX_PER_OWNER} saved searches per person: delete old ones")
    now = utc_now()
    row = SavedSearch(
        tenant_id=principal.tenant_id,
        owner_id=principal.user.id,
        name=body.name,
        description=body.description,
        visibility=body.visibility,
        kind=definition["kind"],
        definition=definition,
        tags=ss.clean_tags(body.tags),
        created_at=now,
        updated_at=now,
        updated_by=principal.user.id,
    )
    db.add(row)
    _flush(db)
    _audit(db, principal, request, "saved_search.create", row)
    db.commit()
    return _view(db, principal, row)


@router.get("/saved-searches/{search_id}")
def get_saved_search(
    search_id: uuid.UUID,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _view(db, principal, _get(db, principal, search_id))


@router.patch("/saved-searches/{search_id}")
def update_saved_search(
    search_id: uuid.UUID,
    body: SavedSearchPatch,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _get(db, principal, search_id)
    if not _can_edit(principal, row):
        raise ApiError(403, "forbidden", "only the owner or an administrator changes a saved search")
    changed = sorted(body.model_fields_set)
    if "name" in body.model_fields_set:
        if body.name is None:
            raise ApiError(400, "invalid_request", "name cannot be empty")
        row.name = body.name
    if "description" in body.model_fields_set:
        row.description = body.description or None
    if body.visibility is not None:
        row.visibility = body.visibility
    if body.definition is not None:
        definition = ss.validate_definition(body.definition)
        _check_device(db, principal, definition)
        row.definition, row.kind = definition, definition["kind"]
    if body.tags is not None:
        row.tags = ss.clean_tags(body.tags)
    row.updated_at, row.updated_by = utc_now(), principal.user.id
    _flush(db)
    _audit(db, principal, request, "saved_search.update", row, changed=changed, owner_id=str(row.owner_id))
    db.commit()
    return _view(db, principal, row)


@router.delete("/saved-searches/{search_id}", status_code=204)
def delete_saved_search(
    search_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    row = _get(db, principal, search_id)
    if not _can_edit(principal, row):
        raise ApiError(403, "forbidden", "only the owner or an administrator deletes a saved search")
    _audit(db, principal, request, "saved_search.delete", row, owner_id=str(row.owner_id))
    db.delete(row)
    db.commit()
    return Response(status_code=204)


@router.post("/saved-searches/{search_id}/run")
def run_saved_search(
    search_id: uuid.UUID,
    request: Request,
    body: RunBody | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Runs the stored definition (a relative window is resolved now) and records the run on the first page:
    ``{"kind": "events", "items", "next_cursor", "took_ms"}`` or ``{"kind": "ioc", "hits"}``."""
    body = body or RunBody()
    row = _get(db, principal, search_id)
    parsed = ss.parse_definition(row.definition)  # stored valid, re-checked: the search schema may have moved
    start, end = parsed.range.resolve()
    if isinstance(parsed, ss.IocDefinition):
        hits = search.ioc_hits(str(principal.tenant_id), parsed.ioc.type, parsed.ioc.value, start, end)
        hosts = _hostnames(db, principal.tenant_id, {h["device_id"] for h in hits})
        result: dict[str, Any] = {
            "kind": "ioc",
            "hits": [
                {
                    **h,
                    "hostname": hosts.get(h["device_id"]),
                    "first_seen": _ts(h["first_seen"]),
                    "last_seen": _ts(h["last_seen"]),
                }
                for h in hits
            ],
        }
        detail = {"type": parsed.ioc.type, "value": parsed.ioc.value[:256], "hits": len(hits)}
        action = "search.ioc"
    else:
        query = SearchBody.model_validate(
            {
                "feed": parsed.feed,
                "device_id": parsed.device_id,
                "from": iso(start),
                "to": iso(end),
                "filters": [f.model_dump() for f in parsed.filters],
                "text": parsed.text,
                "limit": body.limit or parsed.limit,
            }
        )
        items, next_cursor, found = _run_search(db, principal, query, body.cursor, query.limit)
        result = {"kind": "events", "items": items, "next_cursor": next_cursor, "took_ms": found["took_ms"]}
        detail = _query_detail(query, len(items))
        action = "search.events"
    if body.cursor is None:  # one run per query, not per page (like /search/events)
        db.execute(
            update(SavedSearch)
            .where(SavedSearch.id == row.id)
            .values(last_run_at=utc_now(), run_count=SavedSearch.run_count + 1)
        )
        _audit_query(db, principal, request, action, {**detail, "saved_search_id": str(row.id)})
    return result


# ------------------------------------------------------------------ catalog


class ResolveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    values: dict[str, str] = Field(default_factory=dict, max_length=16)
    range: Literal["1h", "6h", "24h", "7d", "30d"] | None = None


@router.get("/datalake/library")
def datalake_library_list(_: Principal = Depends(current_principal)) -> dict[str, Any]:
    """The curated searches of the data lake (``engine: "datalake"``), by category, with their typed parameters and
    the Live Discover query that answers the same question on the online endpoints, when there is one."""
    lib = datalake_library.library()
    return {
        "engine": lib["engine"],
        "default_range": lib["default_range"],
        "categories": lib["categories"],
        "searches": lib["searches"],
    }


@router.post("/datalake/library/{search_id}/resolve")
def datalake_library_resolve(
    search_id: str,
    body: ResolveBody,
    _: Principal = Depends(current_principal),
) -> dict[str, Any]:
    """The definition of one catalog search with these parameter values: run it with ``/search/events`` (or
    ``/search/ioc``) or keep it with ``POST /saved-searches``."""
    if not datalake_library.ID_RE.match(search_id):
        raise ApiError(404, "not_found", "catalog search not found")
    item = datalake_library.entry(search_id)
    definition = datalake_library.resolve(item, body.values, body.range)
    return {"definition": definition, "live_discover": datalake_library.live_discover_link(item, body.values)}
