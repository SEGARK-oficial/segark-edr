"""AV content operations (K3, docs/features/content-rings.md): the kill-switch (``av_suppress``) and the content rings.

* ``/api/content/suppressions``: tenant administrators list, add and remove their tenant's entries only (the
  platform-wide list is not theirs to read, security review); a platform administrator also lists, adds and removes
  platform-wide entries (``scope: global``), including those a confirmed content rollback created. Every change
  recompiles the affected devices (the ``av_suppress`` chunk reaches agents that announce it at their next policy
  check) and is audited.
* ``/api/content/rings``: platform administrators see every (ring, slot) with its gate, promote a ring (the gate
  must pass unless ``force``), step it back to the pack below (pinned) or release the pin. Audited.
* ``/api/content/rollbacks``: the rollback requests of the content job (a paused slot track); a platform
  administrator confirms one (the pack is withdrawn and its offending rules suppressed platform-wide) or dismisses
  it (the track resumes). Audited.
"""

import contextlib
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import agent_updates, audit, av_content, content_rings, release_rings
from openedr.api.security import Principal, require_platform_admin, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import AvSuppression
from openedr.policy.compiler import compile_tenant
from openedr.policy.schemas import SHA256_RE, no_control, valid_suppress_rule
from openedr.timeutil import utc_now

router = APIRouter(prefix="/api/content", tags=["content"])


class SuppressionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["rule", "hash"]
    value: str = Field(min_length=1, max_length=160)
    reason: str = Field(default="", max_length=256)
    scope: Literal["tenant", "global"] = "tenant"

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        if not no_control(value):
            raise ValueError("reason must not contain control characters")
        return value


def _recompile(db: Session, row: AvSuppression) -> int:
    if row.tenant_id is None:
        release_rings._recompile_all(db)
        return -1  # every tenant (not counted)
    return compile_tenant(db, row.tenant_id)


def _audit(db: Session, principal: Principal, request: Request, action: str, row: AvSuppression, changed: int) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="av_suppression",
        target_id=str(row.id),
        ip=client_ip(request),
        detail={
            "scope": "global" if row.tenant_id is None else "tenant",
            "kind": row.kind,
            "value": row.value,
            "reason": row.reason,
            "source": row.source,
            "devices_changed": changed,
        },
    )


@router.get("/suppressions")
def list_suppressions(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    mine = AvSuppression.tenant_id == principal.tenant_id
    # The platform-wide entries are listed to a platform administrator only; a tenant administrator sees his own.
    scope = (AvSuppression.tenant_id.is_(None) | mine) if principal.user.is_platform_admin else mine
    rows = db.execute(
        select(AvSuppression).where(AvSuppression.removed_at.is_(None), scope).order_by(AvSuppression.created_at.desc())
    ).scalars()
    return {"items": [content_rings.suppression_view(r) for r in rows]}


@router.post("/suppressions", status_code=201)
def create_suppression(
    body: SuppressionCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    value = body.value.strip()
    if body.kind == "hash":
        value = value.lower()
        if not SHA256_RE.match(value):
            raise ApiError(400, "invalid_request", "a hash entry is a SHA-256 (64 hex digits)")
    elif not valid_suppress_rule(value):
        raise ApiError(
            400, "invalid_request", "a rule id is [A-Za-z0-9_.:-]{1,160} (namespace:identifier or identifier)"
        )
    if body.scope == "global" and not principal.user.is_platform_admin:
        raise ApiError(403, "forbidden", "platform-wide entries need a platform administrator")
    tenant_id = None if body.scope == "global" else principal.tenant_id
    row, created = content_rings.add_suppression(
        db, tenant_id=tenant_id, kind=body.kind, value=value, reason=body.reason, user_id=principal.user.id
    )
    if not created:
        raise ApiError(409, "conflict", "this entry is already suppressed")
    changed = _recompile(db, row)
    _audit(db, principal, request, "av_suppression.add", row, changed)
    db.commit()
    return {**content_rings.suppression_view(row), "devices_changed": changed}


@router.delete("/suppressions/{entry_id}")
def remove_suppression(
    entry_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.get(AvSuppression, entry_id, with_for_update=True)
    if row is None or (row.tenant_id is not None and row.tenant_id != principal.tenant_id):
        raise ApiError(404, "not_found", "entry not found")
    if row.tenant_id is None and not principal.user.is_platform_admin:
        raise ApiError(403, "forbidden", "platform-wide entries need a platform administrator")
    if row.removed_at is not None:
        raise ApiError(409, "invalid_state", "entry already removed")
    row.removed_at, row.removed_by = utc_now(), principal.user.id
    db.flush()
    changed = _recompile(db, row)
    _audit(db, principal, request, "av_suppression.remove", row, changed)
    db.commit()
    return {**content_rings.suppression_view(row), "devices_changed": changed}


# ------------------------------------------------------------------------------ content rings


class RingAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    force: bool = False


def _slot(slot: str) -> str:
    if slot not in av_content.CHANNELS:
        raise ApiError(404, "not_found", "unknown content slot")
    return av_content.slot(slot)


def _refresh(db: Session, principal: Principal, request: Request, reason: str) -> None:
    agent_updates.refresh_catalogs(
        db,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        reason=reason,
        ip=client_ip(request),
    )


@router.get("/rings")
def rings(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return content_rings.status(db)


@router.post("/rings/{ring}/{slot}/promote")
def promote(
    ring: str,
    slot: str,
    body: RingAction,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rc = content_rings.promote(
        db, ring, _slot(slot), force=body.force, user_id=principal.user.id, ip=client_ip(request)
    )
    _refresh(db, principal, request, "content_ring.promote")
    db.commit()
    return {"gate": rc.gate.view() if rc.gate else None, **content_rings.status(db)}


@router.post("/rings/{ring}/{slot}/step-back")
def step_back(
    ring: str,
    slot: str,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    content_rings.step_back(db, ring, _slot(slot), user_id=principal.user.id, ip=client_ip(request))
    _refresh(db, principal, request, "content_ring.step_back")
    db.commit()
    return content_rings.status(db)


@router.post("/rings/{ring}/{slot}/unpin")
def unpin(
    ring: str,
    slot: str,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    content_rings.unpin(db, ring, _slot(slot), user_id=principal.user.id, ip=client_ip(request))
    _refresh(db, principal, request, "content_ring.unpin")
    db.commit()
    return content_rings.status(db)


# ------------------------------------------------------------------------------ rollback requests


class RollbackDecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="", max_length=256)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        if not no_control(value):
            raise ValueError("reason must not contain control characters")
        return value.strip()


@router.get("/rollbacks")
def rollbacks(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"items": content_rings.rollback_requests(db)}


@router.post("/rollbacks/{request_id}/confirm")
def confirm_rollback(
    request_id: uuid.UUID,
    body: RollbackDecisionBody,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row, withdrawn = content_rings.confirm_rollback(
        db, request_id, user_id=principal.user.id, ip=client_ip(request), reason=body.reason
    )
    view = content_rings.request_view(row, withdrawn)
    sha = withdrawn.sha256 if withdrawn is not None else None
    db.commit()
    if sha is not None:  # as the manual withdrawal: the file goes once the withdrawal committed
        with contextlib.suppress(FileNotFoundError):
            av_content.content_file(sha).unlink()
    return view


@router.post("/rollbacks/{request_id}/dismiss")
def dismiss_rollback(
    request_id: uuid.UUID,
    body: RollbackDecisionBody,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not body.reason:
        raise ApiError(400, "invalid_request", "say why the rollback request is dismissed")
    row = content_rings.dismiss_rollback(
        db, request_id, user_id=principal.user.id, ip=client_ip(request), reason=body.reason
    )
    db.commit()
    return content_rings.request_view(row)
