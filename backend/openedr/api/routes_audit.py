"""Audit trail queries (tenant administrators) and chain verification (platform administrators)."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.api.paging import parse_time
from openedr.api.people import user_names
from openedr.api.security import Principal, require_platform_admin, require_role
from openedr.audit import verify_chain
from openedr.db import get_db
from openedr.http import ApiError
from openedr.models import AuditEvent
from openedr.timeutil import iso

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def list_audit(
    limit: int = 100,
    before_id: int | None = None,
    action: str | None = None,
    actor_id: str | None = Query(default=None, max_length=128),
    target_id: str | None = Query(default=None, max_length=128),
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not 1 <= limit <= 500:
        raise ApiError(400, "invalid_request", "limit must be 1..500")
    query = select(AuditEvent).where(AuditEvent.tenant_id == principal.tenant_id)
    if before_id is not None:
        query = query.where(AuditEvent.id < before_id)
    if action:
        query = query.where(AuditEvent.action == action[:64])
    if actor_id:
        query = query.where(AuditEvent.actor_id == actor_id)
    if target_id:
        query = query.where(AuditEvent.target_id == target_id)
    start, end = parse_time(from_, "from"), parse_time(to, "to")
    if start and end and start >= end:
        raise ApiError(400, "invalid_range", "the end must be after the start")
    if start:
        query = query.where(AuditEvent.at >= start)
    if end:
        query = query.where(AuditEvent.at < end)
    rows = db.execute(query.order_by(AuditEvent.id.desc()).limit(limit)).scalars().all()
    names = user_names(db, principal.tenant_id, [r.actor_id for r in rows if r.actor_type == "user"])
    return {
        "items": [
            {
                "id": r.id,
                "at": iso(r.at),
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "actor_name": names.get(r.actor_id) if r.actor_type == "user" else None,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "outcome": r.outcome,
                "ip": r.ip,
                "detail": r.detail,
                "hash": r.hash,
            }
            for r in rows
        ]
    }


@router.get("/verify")
def verify(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    ok, checked, first_bad = verify_chain(db)
    return {"ok": ok, "checked": checked, "first_bad_id": first_bad}
