"""Detection exceptions API (``openedr.detection_exceptions``, docs/features/detection-exceptions.md).

Analysts read them (they explain why a detection arrived closed); administrators create and remove them, each
change audited. Removing keeps the row (``removed_at``) for the audit trail and the alerts that point at it.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit
from openedr import detection_exceptions as dx
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import Alert, DetectionException, Device
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["detection-exceptions"])


class ExceptionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=3, max_length=dx.NAME_MAX)
    reason: str = Field(min_length=10, max_length=dx.REASON_MAX)
    policy_id: str = Field(min_length=1, max_length=160)
    process_path: str | None = Field(default=None, max_length=dx.PATH_MAX)
    file_path: str | None = Field(default=None, max_length=dx.PATH_MAX)
    parent_path: str | None = Field(default=None, max_length=dx.PATH_MAX)
    ancestor_path: str | None = Field(default=None, max_length=dx.PATH_MAX)
    cmdline_pattern: str | None = Field(default=None, max_length=dx.CMDLINE_PATTERN_MAX)
    device_id: uuid.UUID | None = None
    group_name: str | None = Field(default=None, min_length=1, max_length=128)
    expires_at: datetime
    source_alert_id: uuid.UUID | None = None

    @field_validator(
        "name",
        "reason",
        "policy_id",
        "process_path",
        "file_path",
        "parent_path",
        "ancestor_path",
        "cmdline_pattern",
        "group_name",
        mode="before",
    )
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return (value.strip() or None) if isinstance(value, str) else value


def _validate(body: ExceptionCreate, now: datetime) -> None:
    if not dx.RULE_RE.fullmatch(body.policy_id):
        raise ApiError(400, "invalid_request", "policy_id must be a rule id")
    if dx.protected_rule(body.policy_id):
        raise ApiError(400, "protected_rule", "the agent's self-protection alerts (SENSOR-*) always reach an analyst")
    for field, value in (("process_path", body.process_path), ("file_path", body.file_path)):
        if value is not None and not dx.valid_path_pattern(value):
            raise ApiError(400, "invalid_request", f"{field} must be an exact path or a prefix ending in *")
    for field, value in (("parent_path", body.parent_path), ("ancestor_path", body.ancestor_path)):
        if value is not None and not dx.valid_lineage_pattern(value):
            raise ApiError(
                400,
                "invalid_request",
                f"{field} must be an exact path or a prefix ending in * with at least {dx.MIN_PREFIX} characters",
            )
    if body.cmdline_pattern is not None and not dx.valid_cmdline_pattern(body.cmdline_pattern):
        raise ApiError(
            400,
            "invalid_request",
            f"cmdline_pattern is one line where * is the only wildcard, with at least {dx.MIN_LITERAL} other "
            "characters",
        )
    if body.device_id and body.group_name:
        raise ApiError(400, "invalid_request", "an exception is for one device or one group, not both")
    if not (
        body.process_path
        or body.file_path
        or body.parent_path
        or body.ancestor_path
        or body.cmdline_pattern
        or body.device_id
        or body.group_name
    ):
        raise ApiError(
            400,
            "too_broad",
            "narrow the exception: a process, a file, a parent, an ancestor, a command line, a device or a group "
            "(never a whole rule)",
        )
    expires = to_utc(body.expires_at)
    if expires <= now:
        raise ApiError(400, "invalid_request", "expires_at must be in the future")
    if expires - now > dx.MAX_VALIDITY:
        raise ApiError(400, "invalid_request", "an exception lasts at most 365 days")


def _hostnames(db: Session, rows: list[DetectionException]) -> dict[uuid.UUID, str | None]:
    ids = {r.device_id for r in rows if r.device_id}
    if not ids:
        return {}
    return dict(db.execute(select(Device.id, Device.hostname).where(Device.id.in_(ids))).all())


@router.get("/detection-exceptions")
def list_exceptions(
    include_removed: bool = False,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    query = select(DetectionException).where(DetectionException.tenant_id == principal.tenant_id)
    if not include_removed:
        query = query.where(DetectionException.removed_at.is_(None))
    rows = list(db.execute(query.order_by(DetectionException.created_at.desc()).limit(500)).scalars())
    hosts = _hostnames(db, rows)
    now = utc_now()
    items = []
    for r in rows:
        item = dx.view(r, hosts.get(r.device_id) if r.device_id else None)
        item["state"] = "removed" if r.removed_at else "expired" if r.expires_at <= now else "active"
        items.append(item)
    return {"items": items}


@router.post("/detection-exceptions", status_code=201)
def create_exception(
    body: ExceptionCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = utc_now()
    _validate(body, now)
    hostname = None
    if body.device_id:
        hostname = tenant_device(db, principal, body.device_id).hostname
    if body.source_alert_id:
        alert = db.get(Alert, body.source_alert_id)
        if alert is None or alert.tenant_id != principal.tenant_id:
            raise ApiError(404, "not_found", "alert not found")
        if dx.protected_rule(alert.policy_id):
            raise ApiError(400, "protected_rule", "the agent's self-protection alerts always reach an analyst")
    row = DetectionException(
        tenant_id=principal.tenant_id,
        name=body.name,
        reason=body.reason,
        policy_id=body.policy_id,
        process_path=body.process_path,
        file_path=body.file_path,
        parent_path=body.parent_path,
        ancestor_path=body.ancestor_path,
        cmdline_pattern=body.cmdline_pattern,
        device_id=body.device_id,
        group_name=body.group_name,
        source_alert_id=body.source_alert_id,
        expires_at=to_utc(body.expires_at),
        created_by=principal.user.id,
        created_at=now,
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        action="detection_exception.create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="detection_exception",
        target_id=str(row.id),
        ip=client_ip(request),
        detail={
            "name": row.name,
            "reason": row.reason,
            "policy_id": row.policy_id,
            "process_path": row.process_path,
            "file_path": row.file_path,
            "parent_path": row.parent_path,
            "ancestor_path": row.ancestor_path,
            "cmdline_pattern": row.cmdline_pattern,
            "device_id": str(row.device_id) if row.device_id else None,
            "group_name": row.group_name,
            "expires_at": iso(row.expires_at),
        },
    )
    db.commit()
    return {**dx.view(row, hostname), "state": "active"}


@router.delete("/detection-exceptions/{exception_id}")
def remove_exception(
    exception_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.get(DetectionException, exception_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "exception not found")
    if row.removed_at is None:
        row.removed_at, row.removed_by = utc_now(), principal.user.id
        audit.record(
            db,
            action="detection_exception.remove",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="detection_exception",
            target_id=str(row.id),
            ip=client_ip(request),
            detail={"name": row.name, "policy_id": row.policy_id, "hits": row.hits},
        )
        db.commit()
    return {**dx.view(row), "state": "removed"}
