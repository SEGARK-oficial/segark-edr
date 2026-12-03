"""Maintenance authorization tokens (agent contract §15, docs/features/self-protection.md).

With the threat protection policy's ``self_protection.uninstall_requires_token`` on, ``sensor-installer
uninstall`` on a host only removes the agent with a token from here, verified offline on the host:

* ``POST /api/devices/{id}/maintenance-tokens`` (admin, MFA active AND a fresh TOTP code in the request,
  a reason, 1 to 24 h): queues the token; the signer signs it with the action key (``MAINTENANCE`` /
  ``MaintenanceAuthorization``, never an action, never delivered to the agent). Audited.
* ``GET /api/devices/{id}/maintenance-tokens`` and ``GET /api/maintenance-tokens/{id}`` (admin): state only,
  never the envelope.
* ``GET /api/maintenance-tokens/{id}/download`` (the admin who asked for it, MFA active, while it is valid):
  the signed envelope as a file, **once** (audit B2): the same request erases the envelope from the table and
  records ``downloaded_at``; a second download is ``410 already_downloaded`` (ask for a new token). A database
  leak after the download exposes nothing usable, and a stolen session cannot take a token already delivered.
  Every download is audited.

Purpose ``maintenance`` (agent contract §18.2): on Linux, ``sensor-installer maintenance start --token <file>``
opens a window up to the token's ``expiresAt`` in which ``systemctl stop sensor-*`` is allowed and every component
reports ``autorizado=true base=token``; ``maintenance end`` closes it. The signed token's window is also what the
platform matches (openedr/alerts.py ``confirm_authorization``: such a stop is informational) and what exempts the
device from SENSOR-SILENCED (openedr/silence.py). On Windows it is the capability-gated tamper password reset.

The platform cannot know whether a token was used: the device's ``deregistered`` state is the proof
(``uninstall --token`` always deregisters).

Deleted devices (openedr/deletion.py, docs/features/exclusao.md): a token is minted only for an ``active`` device, or
for a DELETED one while it is inside the retention window (``deleted_retention_days``, default 90; the deletion
revoked it): an agent cut off from the platform keeps its tamper protection, and the operator who still has to remove
it can ask for the uninstall token. After the window (or the purge) the device answers 404. Nothing static is kept
for this: each token is signed on request (the signer accepts a deleted device too), bound to the device id and valid
at most 24 h. A revoked device that was not deleted still gets none (409 ``invalid_state``).
"""

import uuid
from datetime import timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit, deletion, mfa
from openedr.actions import notify_signer
from openedr.api.routes_auth import _blocked, _register_failure, _throttle_key
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import Device, DeviceState, MaintenanceToken
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["maintenance"])

MAX_VALIDITY_HOURS = 24  # the agent refuses a longer window (contract §15.2)
MAX_LIST = 50


class TokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # ``maintenance`` is accepted only by a capability-gated Windows password reset command.
    purpose: Literal["uninstall", "maintenance"] = "uninstall"
    reason: str = Field(min_length=8, max_length=500)
    validity_hours: int = Field(default=4, ge=1, le=MAX_VALIDITY_HOURS)
    # A fresh second factor for this request (the session's MFA at login is not enough to mint a token that
    # removes the agent from a server).
    mfa_code: str = Field(pattern=r"^[0-9]{6}$")

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        text = value.strip()
        if len(text) < 8 or any(ord(c) < 0x20 and c not in "\n\t" for c in text):
            raise ValueError("reason: 8 to 500 characters, no control characters")
        return text


def token_view(t: MaintenanceToken, device: Device | None = None) -> dict[str, Any]:
    """Everything but the envelope (a bearer authorization: only the download returns it)."""
    now = utc_now()
    expired = to_utc(t.not_after) <= now
    return {
        "id": str(t.id),
        "device_id": str(t.device_id),
        "device_hostname": device.hostname if device is not None else None,
        "purpose": t.purpose,
        "reason": t.reason,
        "state": "expired"
        if expired and t.state != "failed"
        else ("downloaded" if t.state == "signed" and t.downloaded_at is not None else t.state),
        "error": t.error,
        "not_before": iso(t.not_before),
        "not_after": iso(t.not_after),
        "requested_by": str(t.requested_by) if t.requested_by else None,
        "created_at": iso(t.created_at),
        "signed_at": iso(t.signed_at),
        "downloaded_at": iso(t.downloaded_at),
        "key_id": t.key_id,
    }


def require_mfa_account(principal: Principal, what: str = "maintenance tokens") -> None:
    if principal.user.mfa_enabled_at is None:
        raise ApiError(403, "mfa_required", f"{what} need an account with MFA active")


def check_fresh_code(
    db: Session,
    principal: Principal,
    code: str,
    request: Request,
    action: str = "device.maintenance_token.mfa",
) -> None:
    """The TOTP code of this request (replay-protected by the user's last accepted step, throttled like the
    login's second factor). Recovery codes are not accepted here. Also the step-up of the release rings'
    downgrade and forced promotion (audit M1), audited as ``action`` when it fails."""
    user = principal.user
    now = utc_now()
    key = _throttle_key("mfa-stepup", str(user.id))
    ok = False
    if not _blocked(db, key, now) and user.mfa_secret_enc:
        step = mfa.verify(mfa.unseal(user.mfa_secret_enc, user.id), code, user.mfa_last_step)
        if step is not None:
            user.mfa_last_step, ok = step, True
    if not ok:
        _register_failure(db, key, get_settings().login_max_failures, now)
        audit.record(
            db,
            action=action,
            actor_type="user",
            actor_id=str(user.id),
            tenant_id=principal.tenant_id,
            outcome="failure",
            ip=client_ip(request),
        )
        db.commit()
        raise ApiError(403, "mfa_invalid", "invalid or expired second factor code")


def token_device(db: Session, principal: Principal, device_id: uuid.UUID) -> Device:
    """The device a token is for: a visible one of the caller's tenant, or one DELETED and still inside the retention
    window (openedr/deletion.py: the agent may be out of reach, the tamper-protected uninstall still needs its
    token). After the window, or the purge, 404 like an unknown id."""
    device = db.execute(
        select(Device).where(Device.id == device_id, Device.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if device is None or (device.deleted_at is not None and not deletion.in_window(device)):
        raise ApiError(404, "not_found", "device not found")
    return device


def _tenant_token(db: Session, principal: Principal, token_id: uuid.UUID) -> MaintenanceToken:
    t = db.execute(
        select(MaintenanceToken).where(
            MaintenanceToken.id == token_id, MaintenanceToken.tenant_id == principal.tenant_id
        )
    ).scalar_one_or_none()
    if t is None:
        raise ApiError(404, "not_found", "maintenance token not found")
    return t


@router.post("/devices/{device_id}/maintenance-tokens", status_code=201)
def issue_token(
    device_id: uuid.UUID,
    body: TokenCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    require_mfa_account(principal)
    device = token_device(db, principal, device_id)
    # A deleted device (revoked by the deletion) keeps its tamper token inside the window; otherwise only an active
    # device gets one, as before.
    if device.deleted_at is None and device.state != DeviceState.ACTIVE.value:
        raise ApiError(409, "invalid_state", f"device is {device.state}")
    if device.os == "windows" and body.purpose == "uninstall":
        raise ApiError(400, "unsupported_maintenance_operation", "Windows does not consume uninstall tokens yet")
    if body.purpose == "maintenance" and device.os == "windows":
        capabilities = device.status_snapshot.get("capabilities") or {}
        if capabilities.get("schema") != "1" or capabilities.get("tamperPasswordReset") != "true":
            raise ApiError(
                400, "unsupported_maintenance_operation", "device does not support maintenance password reset"
            )
    check_fresh_code(db, principal, body.mfa_code, request)
    now = utc_now()
    token = MaintenanceToken(
        tenant_id=principal.tenant_id,
        device_id=device.id,
        purpose=body.purpose,
        reason=body.reason,
        not_before=now,
        not_after=now + timedelta(hours=body.validity_hours),
        state="queued",
        requested_by=principal.user.id,
        created_at=now,
    )
    db.add(token)
    db.flush()
    audit.record(
        db,
        action="device.maintenance_token.issue",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=client_ip(request),
        detail={
            "token_id": str(token.id),
            "hostname": device.hostname,
            "purpose": body.purpose,
            "reason": body.reason,
            "validity_hours": body.validity_hours,
            "not_after": iso(token.not_after),
            **({"device_deleted": True, "device_state": device.state} if device.deleted_at is not None else {}),
        },
    )
    notify_signer(db)
    db.commit()
    return token_view(token, device)


@router.get("/devices/{device_id}/maintenance-tokens")
def list_tokens(
    device_id: uuid.UUID,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = token_device(db, principal, device_id)
    rows = db.execute(
        select(MaintenanceToken)
        .where(MaintenanceToken.device_id == device.id, MaintenanceToken.tenant_id == principal.tenant_id)
        .order_by(MaintenanceToken.created_at.desc())
        .limit(MAX_LIST)
    ).scalars()
    return {"items": [token_view(t, device) for t in rows]}


@router.get("/maintenance-tokens/{token_id}")
def get_token(
    token_id: uuid.UUID,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    t = _tenant_token(db, principal, token_id)
    return token_view(t, db.get(Device, t.device_id))


@router.get("/maintenance-tokens/{token_id}/download")
def download_token(
    token_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Response:
    require_mfa_account(principal)
    t = _tenant_token(db, principal, token_id)
    if t.requested_by != principal.user.id:
        raise ApiError(403, "forbidden", "only the administrator who asked for the token can download it")
    if to_utc(t.not_after) <= utc_now():
        raise ApiError(410, "expired", "the maintenance token expired: ask for a new one")
    if t.downloaded_at is not None:
        raise ApiError(410, "already_downloaded", "the maintenance token was already downloaded: ask for a new one")
    if t.state != "signed" or not t.envelope:
        raise ApiError(409, "not_signed", f"the maintenance token is {t.state}")
    # Once (B2): the row locked, re-read, the envelope taken and erased in this transaction, so two concurrent
    # downloads cannot both get it.
    t = db.execute(
        select(MaintenanceToken)
        .where(MaintenanceToken.id == t.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()
    envelope = t.envelope
    if t.downloaded_at is not None or not envelope:
        raise ApiError(410, "already_downloaded", "the maintenance token was already downloaded: ask for a new one")
    t.envelope, t.downloaded_at = None, utc_now()
    device = db.get(Device, t.device_id)
    audit.record(
        db,
        action="device.maintenance_token.download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(t.device_id),
        ip=client_ip(request),
        detail={"token_id": str(t.id), "hostname": device.hostname if device else None, "purpose": t.purpose},
    )
    db.commit()
    name = f"maintenance-{(device.hostname if device else 'device')[:48]}-{str(t.id)[:8]}.json"
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
    return Response(
        content=envelope.encode(),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{safe}"', "Cache-Control": "no-store"},
    )
