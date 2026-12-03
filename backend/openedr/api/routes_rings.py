"""Release rings (Onda 4 round 2, contract §16, docs/features/release-rings.md).

* Platform administrators define the rings (order, default, gate, automatic progression), promote a release
  from one ring to the next, pin a ring to a release and, with a pin, authorise a short downgrade.
* Tenant administrators read the rings and assign their own devices and groups to them.

Every change refreshes the catalogs in the same transaction (``agent_updates.refresh_catalogs``) and is
audited (``release_ring.*``).
"""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import agent_updates, audit, release_rings
from openedr.api.routes_maintenance import check_fresh_code, require_mfa_account
from openedr.api.security import Principal, require_platform_admin, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import Device
from openedr.policy.compiler import compile_device, compile_tenant

router = APIRouter(prefix="/api/updates/rings", tags=["updates"])

RING_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,31}$"
MAX_BULK_DEVICES = 1000


def _error(exc: release_rings.RingError) -> ApiError:
    status = {"not_found": 404, "conflict": 409, "gate_blocked": 409, "withdrawn": 409}.get(exc.code, 400)
    return ApiError(status, exc.code, str(exc))


def _refresh(db: Session, principal: Principal, request: Request, reason: str) -> None:
    agent_updates.refresh_catalogs(
        db,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        reason=reason,
        ip=client_ip(request),
    )


@router.get("")
def list_rings(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    """The rings in order, with per architecture the release each one lists, since when, its pin and
    downgrade authorisation, and the gate that holds the next release back; device counts and group
    assignments are the caller's tenant's."""
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class RingCreate(BaseModel):
    name: str = Field(pattern=RING_PATTERN)
    position: int | None = Field(default=None, ge=0, le=release_rings.MAX_RINGS)
    soak_hours: int = Field(default=24, ge=0, le=8760)
    min_healthy_pct: int = Field(default=95, ge=0, le=100)
    # Audit M2: fewer hosts than this in the ring holds the next ring (0 = an empty ring passes on time alone).
    min_hosts: int = Field(default=1, ge=0, le=100_000)
    auto_progress: bool = False
    description: str | None = Field(default=None, max_length=256)


@router.post("", status_code=201)
def create_ring(
    body: RingCreate,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        release_rings.create_ring(
            db,
            name=body.name,
            position=body.position,
            soak_hours=body.soak_hours,
            min_healthy_pct=body.min_healthy_pct,
            min_hosts=body.min_hosts,
            auto_progress=body.auto_progress,
            description=body.description,
            user_id=principal.user.id,
            tenant_id=principal.tenant_id,
            ip=client_ip(request),
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.create")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class RingUpdate(BaseModel):
    position: int | None = Field(default=None, ge=0, le=release_rings.MAX_RINGS)
    is_default: bool | None = None
    soak_hours: int | None = Field(default=None, ge=0, le=8760)
    min_healthy_pct: int | None = Field(default=None, ge=0, le=100)
    min_hosts: int | None = Field(default=None, ge=0, le=100_000)
    auto_progress: bool | None = None
    description: str | None = Field(default=None, max_length=256)


@router.patch("/{name}")
def update_ring(
    name: str,
    body: RingUpdate,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        release_rings.update_ring(
            db, name, body.model_dump(), user_id=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.update")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


@router.delete("/{name}")
def delete_ring(
    name: str,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Devices and groups of the ring go back to the default ring; its catalogs stop being served."""
    try:
        release_rings.delete_ring(
            db, name, user_id=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.delete")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class Promote(BaseModel):
    force: bool = False
    # Audit M1: forcing past the gate needs a reason and a fresh TOTP code (as the maintenance tokens).
    reason: str | None = Field(default=None, max_length=500)
    mfa_code: str | None = Field(default=None, pattern=r"^[0-9]{6}$")


def _reason(value: str | None) -> str:
    text = (value or "").strip()
    if len(text) < 8 or any(ord(c) < 0x20 and c not in "\n\t" for c in text):
        raise ApiError(400, "invalid_request", "reason: 8 to 500 characters, no control characters")
    return text


def _step_up(db: Session, principal: Principal, request: Request, reason: str | None, code: str | None) -> str:
    """Reason + fresh second factor of a risky ring operation (audit M1). Checked before anything changes."""
    text = _reason(reason)
    require_mfa_account(principal, "downgrades and forced promotions")
    if not code:
        raise ApiError(400, "invalid_request", "mfa_code: a fresh 6-digit code from the authenticator")
    check_fresh_code(db, principal, code, request, action="release_ring.mfa")
    return text


@router.post("/{name}/{arch}/promote")
def promote(
    name: str,
    arch: Literal["x86_64", "aarch64", "windows-x86_64"],
    body: Promote,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Move the previous ring's release into ``name`` (409 ``gate_blocked`` with the gate unless ``force``;
    ``force`` needs ``reason`` and ``mfa_code``)."""
    reason = _step_up(db, principal, request, body.reason, body.mfa_code) if body.force else None
    try:
        release_rings.promote(
            db,
            name,
            arch,
            force=body.force,
            user_id=principal.user.id,
            tenant_id=principal.tenant_id,
            ip=client_ip(request),
            reason=reason,
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.promote")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class Pin(BaseModel):
    release_id: uuid.UUID
    # Contract §8.8: hosts of the ring above this release may install it until then (1 to 72 h), once another
    # platform administrator approves the request (audit M1: four eyes, reason and fresh TOTP code).
    downgrade_hours: int | None = Field(default=None, ge=1, le=release_rings.MAX_DOWNGRADE_HOURS)
    reason: str | None = Field(default=None, max_length=500)
    mfa_code: str | None = Field(default=None, pattern=r"^[0-9]{6}$")


@router.put("/{name}/{arch}/pin")
def pin(
    name: str,
    arch: Literal["x86_64", "aarch64", "windows-x86_64"],
    body: Pin,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Pin; with ``downgrade_hours`` (plus ``reason`` and ``mfa_code``) also request the downgrade
    authorisation, which waits for ``POST …/downgrade/approve`` by another platform administrator."""
    reason = _step_up(db, principal, request, body.reason, body.mfa_code) if body.downgrade_hours else None
    try:
        release_rings.pin(
            db,
            name,
            arch,
            body.release_id,
            downgrade_hours=body.downgrade_hours,
            user_id=principal.user.id,
            tenant_id=principal.tenant_id,
            ip=client_ip(request),
            reason=reason,
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.pin")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class Approve(BaseModel):
    mfa_code: str = Field(pattern=r"^[0-9]{6}$")


@router.post("/{name}/{arch}/downgrade/approve")
def approve_downgrade(
    name: str,
    arch: Literal["x86_64", "aarch64", "windows-x86_64"],
    body: Approve,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Second administrator of a downgrade (audit M1): independent of the requester
    (``require_independent_approver``, 403 ``four_eyes``), with a fresh TOTP code."""
    require_mfa_account(principal, "downgrade approvals")
    check_fresh_code(db, principal, body.mfa_code, request, action="release_ring.mfa")
    try:
        release_rings.approve_downgrade(
            db, name, arch, approver=principal.user, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.downgrade_approve")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


@router.delete("/{name}/{arch}/downgrade")
def cancel_downgrade(
    name: str,
    arch: Literal["x86_64", "aarch64", "windows-x86_64"],
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Reject a pending downgrade request or revoke an approved one (the pin stays)."""
    try:
        release_rings.cancel_downgrade(
            db, name, arch, user_id=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.downgrade_cancel")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


@router.delete("/{name}/{arch}/pin")
def unpin(
    name: str,
    arch: Literal["x86_64", "aarch64", "windows-x86_64"],
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        release_rings.unpin(
            db, name, arch, user_id=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    _refresh(db, principal, request, "release_ring.unpin")
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class GroupRing(BaseModel):
    group: str = Field(min_length=1, max_length=128)
    ring: str | None = Field(default=None, pattern=RING_PATTERN)


@router.put("/groups")
def set_group_ring(
    body: GroupRing,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Assign one of the caller's tenant's groups to a ring (``null``: back to the default ring)."""
    try:
        release_rings.set_group_ring(db, principal.tenant_id, body.group, body.ring)
    except release_rings.RingError as exc:
        raise _error(exc) from exc
    audit.record(
        db,
        action="release_ring.assign_group",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device_group",
        target_id=body.group,
        ip=client_ip(request),
        detail={"ring": body.ring},
    )
    compile_tenant(db, principal.tenant_id)
    db.commit()
    return release_rings.status(db, principal.tenant_id, platform=principal.user.is_platform_admin)


class DeviceRings(BaseModel):
    device_ids: list[uuid.UUID] = Field(min_length=1, max_length=MAX_BULK_DEVICES)
    ring: str | None = Field(default=None, pattern=RING_PATTERN)


@router.put("/devices")
def set_device_rings(
    body: DeviceRings,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Assign the caller's tenant's devices to a ring (``null``: their group's ring, else the default)."""
    devices = list(
        db.execute(
            select(Device)
            .where(Device.id.in_(body.device_ids), Device.tenant_id == principal.tenant_id, Device.visible())
            .with_for_update()
        ).scalars()
    )
    if len(devices) != len(set(body.device_ids)):
        raise ApiError(404, "not_found", "device not found")
    rings = release_rings.ring_context(db, principal.tenant_id)
    for device in devices:
        try:
            release_rings.set_device_ring(db, device, body.ring)
        except release_rings.RingError as exc:
            raise _error(exc) from exc
        if device.state == "active":
            compile_device(db, device, rings=rings)
    audit.record(
        db,
        action="release_ring.assign_devices",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(devices[0].id) if len(devices) == 1 else f"{len(devices)} devices",
        ip=client_ip(request),
        detail={"ring": body.ring, "devices": [str(d.id) for d in devices][:100], "count": len(devices)},
    )
    db.commit()
    return {"ring": body.ring, "updated": len(devices)}
