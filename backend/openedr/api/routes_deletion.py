"""Delete, restore and the trash of detections, cases and devices (``openedr/deletion.py``,
docs/features/exclusao.md). Administrators only; every step needs a reason and is audited.

* ``POST /api/{alerts|cases|devices}/{id}/delete`` ``{reason}``: ``{state: "deleted", purge_at, revoked,
  case_deleted}`` at once (no second administrator, by decision). 404 ``not_found`` for an unknown or already deleted
  target.
* ``POST /api/{alerts|cases|devices}/bulk-delete`` ``{ids, reason}`` (up to 100): the same delete for each, in one
  transaction; ``{deleted, ids, not_found, revoked, cases_deleted, purge_at}``.
* ``POST /api/{alerts|cases|devices}/{id}/restore`` ``{reason}``: only a deleted target inside the retention window
  (after the purge it is gone: 404).
* ``GET /api/deleted?kind=alert|case|device&limit&offset``: the trash, newest deletion first.
* ``GET /api/deletion-settings``: ``{retention_days}`` for the console's delete dialog.
"""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import deletion
from openedr.api.people import user_names
from openedr.api.routes_admin import page
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import INCLUDE_DELETED, Device
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["deletion"])

PATH_KIND = {"alerts": "alert", "cases": "case", "devices": "device"}
NOT_FOUND = {"alert": "alert not found", "case": "case not found", "device": "device not found"}


def _reason(value: str | None, required: bool) -> str | None:
    """Delete and restore: 4 to 500 characters. A decision's comment is optional (empty = none), at most 500."""
    text = (value or "").strip()
    if not text and not required:
        return None
    least = deletion.REASON_MIN if required else 1
    if not least <= len(text) <= deletion.REASON_MAX or any(ord(c) < 0x20 and c not in "\n\t" for c in text):
        raise ValueError(f"reason: {deletion.REASON_MIN} to {deletion.REASON_MAX} characters, no control characters")
    return text


class ReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(max_length=deletion.REASON_MAX + 64)

    @field_validator("reason")
    @classmethod
    def _check(cls, value: str) -> str:
        return _reason(value, True) or ""


def _actor(principal: Principal, request: Request) -> deletion.Actor:
    return deletion.Actor(tenant_id=principal.tenant_id, user_id=principal.user.id, ip=client_ip(request))


def _delete(db: Session, principal: Principal, request: Request, kind: str, target_id: uuid.UUID, reason: str):  # type: ignore[no-untyped-def]
    row = deletion.load(db, principal.tenant_id, kind, target_id, deleted=False, lock=True)
    if row is None:
        raise ApiError(404, "not_found", NOT_FOUND[kind])
    result = deletion.apply_delete(db, _actor(principal, request), kind, row, reason, deleted_by=principal.user.id)
    db.commit()
    return result


def _restore(db: Session, principal: Principal, request: Request, kind: str, target_id: uuid.UUID, reason: str):  # type: ignore[no-untyped-def]
    row = deletion.load(db, principal.tenant_id, kind, target_id, deleted=True, lock=True)
    if row is None or not deletion.in_window(row):
        raise ApiError(404, "not_found", NOT_FOUND[kind])
    result = deletion.apply_restore(db, _actor(principal, request), kind, row, reason)
    db.commit()
    return result


def _routes(collection: str, kind: str) -> None:
    """``POST /api/<collection>/{id}/delete`` and ``…/restore`` for one kind (explicit paths: no catch-all that
    would answer for another collection)."""

    def delete_target(
        target_id: uuid.UUID,
        body: ReasonBody,
        request: Request,
        principal: Principal = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        return _delete(db, principal, request, kind, target_id, body.reason)

    def restore_target(
        target_id: uuid.UUID,
        body: ReasonBody,
        request: Request,
        principal: Principal = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        return _restore(db, principal, request, kind, target_id, body.reason)

    router.add_api_route(f"/{collection}/{{target_id}}/delete", delete_target, methods=["POST"], name=f"delete_{kind}")
    router.add_api_route(
        f"/{collection}/{{target_id}}/restore", restore_target, methods=["POST"], name=f"restore_{kind}"
    )


for _collection, _kind in PATH_KIND.items():
    _routes(_collection, _kind)


# ------------------------------------------------------------------------------ bulk

# One page of a queue (the console lists 50); the same reason and audit per item as one by one.
BULK_DELETE_MAX = 100


class BulkDeleteBody(ReasonBody):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=BULK_DELETE_MAX)


def _bulk_delete(
    db: Session, principal: Principal, request: Request, kind: str, ids: list[uuid.UUID], reason: str
) -> dict[str, Any]:
    """Delete several targets in one transaction: each is locked and deleted like ``POST …/{id}/delete`` (its own
    ``<kind>.delete`` audit, the detection leaving its case, a live device revoked). The rows are locked in id order,
    so two operators deleting overlapping selections wait for each other instead of deadlocking. An id that is
    unknown, of another tenant or already deleted is reported in ``not_found`` and the rest still goes."""
    actor = _actor(principal, request)
    deleted: list[str] = []
    not_found: list[str] = []
    revoked = cases_deleted = 0
    for target_id in sorted(set(ids)):
        row = deletion.load(db, principal.tenant_id, kind, target_id, deleted=False, lock=True)
        if row is None:
            not_found.append(str(target_id))
            continue
        result = deletion.apply_delete(db, actor, kind, row, reason, deleted_by=principal.user.id)
        db.flush()  # the next detection of the same case sees this one gone (the last one takes the case)
        deleted.append(result["id"])
        revoked += int(result["revoked"])
        cases_deleted += int(result["case_deleted"])
    db.commit()
    return {
        "deleted": len(deleted),
        "ids": deleted,
        "not_found": not_found,
        "revoked": revoked,
        "cases_deleted": cases_deleted,
        "purge_at": iso(deletion.purge_at(utc_now())),
    }


def _bulk_route(collection: str, kind: str) -> None:
    def bulk_delete(
        body: BulkDeleteBody,
        request: Request,
        principal: Principal = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        return _bulk_delete(db, principal, request, kind, body.ids, body.reason)

    router.add_api_route(f"/{collection}/bulk-delete", bulk_delete, methods=["POST"], name=f"bulk_delete_{kind}")


for _collection, _kind in PATH_KIND.items():
    _bulk_route(_collection, _kind)


# ------------------------------------------------------------------------------ trash


@router.get("/deletion-settings")
def deletion_settings(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """What the console's delete dialog tells before confirming: how long an item stays restorable (and a deleted
    device keeps its tamper token)."""
    return {"retention_days": deletion.retention().days}


def _deleted_item(kind: str, row: Any, names: dict[str, str], extra: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": kind,
        "id": str(row.id),
        "label": deletion.label_of(kind, row),
        "deleted_at": iso(row.deleted_at),
        "deleted_by": str(row.deleted_by) if row.deleted_by else None,
        "deleted_by_name": names.get(str(row.deleted_by)),
        "reason": row.delete_reason,
        "purge_at": iso(deletion.purge_at(row.deleted_at)),
        **extra,
    }


@router.get("/deleted")
def list_deleted(
    kind: Literal["alert", "case", "device"] = "alert",
    limit: int = 50,
    offset: int = 0,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    model = deletion.MODELS[kind]
    where = (model.tenant_id == principal.tenant_id, model.deleted_at.is_not(None))
    total = db.execute(
        select(func.count()).select_from(model).where(*where).execution_options(**INCLUDE_DELETED)
    ).scalar_one()
    rows = (
        db.execute(
            select(model)
            .where(*where)
            .order_by(model.deleted_at.desc(), model.id)
            .limit(limit)
            .offset(offset)
            .execution_options(**INCLUDE_DELETED)
        )
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, [r.deleted_by for r in rows])
    hosts: dict[uuid.UUID, str] = {}
    if kind == "alert" and rows:
        hosts = dict(
            db.execute(select(Device.id, Device.hostname).where(Device.id.in_({r.device_id for r in rows}))).all()
        )
    now = utc_now()
    items = []
    for r in rows:
        if kind == "alert":
            extra = {"severity": r.severity, "status": r.status, "hostname": hosts.get(r.device_id)}
        elif kind == "case":
            extra = {"status": r.status, "priority": r.priority}
        else:
            # Inside the window a deleted device can still get a maintenance token (routes_maintenance).
            extra = {"state": r.state, "os": r.os, "maintenance_token_available": deletion.in_window(r, now)}
        items.append(_deleted_item(kind, r, names, extra))
    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "retention_days": deletion.retention().days,
    }
