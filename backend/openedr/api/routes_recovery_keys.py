"""Senhas de recuperação do BitLocker na console (docs/features/politicas-de-controle.md §5, openedr/recovery_keys.py).

* ``GET /api/devices/{id}/recovery-keys`` (responder): a lista JSON (sem envelope) das senhas guardadas do
  dispositivo, **sem o segredo**; ``?key_id=`` filtra pela ID de 8 caracteres da tela de recuperação do Windows.
* ``GET /api/recovery-keys?key_id=`` (responder): a mesma busca no tenant inteiro, com o dispositivo de cada uma
  (quem está na tela de recuperação sabe a ID da chave, nem sempre o dispositivo).
* ``POST /api/devices/{id}/recovery-keys/{key_id}/reveal`` (admin), corpo ``{reason, code}``: conta com MFA e código
  TOTP novo (o mesmo passo das fichas de manutenção, routes_maintenance: 403 ``mfa_required``/``mfa_invalid``; 429
  enquanto o passo está bloqueado por falhas), motivo obrigatório. Responde ``{recovery_password}`` com
  ``Cache-Control: no-store``, audita (quem, dispositivo, volume, protetor, motivo; nunca o segredo) e marca a
  senha ``revealed``. Com ``recovery.rotate_after_use`` (padrão) num dispositivo Windows ativo, enfileira a ação
  assinada ``RotateRecoveryKey {volumeId}`` pelo caminho normal das ações (ela chega ao assinador como qualquer
  outra; com a aprovação de dois operadores ligada no tenant e o kind marcado para ela, esperaria o segundo).

Dispositivo excluído: lista e revelação valem dentro da janela de retenção (o disco de uma máquina desativada ainda
pode precisar da senha); depois da purga, 404 como um id desconhecido (a purga leva as senhas junto).
"""

import uuid
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit, recovery_keys, second_approval
from openedr.actions import notify_signer, on_created, require_supported, validate_payload
from openedr.api.people import user_names
from openedr.api.routes_auth import _blocked, _throttle_key
from openedr.api.routes_maintenance import check_fresh_code, require_mfa_account, token_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import Action, ActionEvent, ActionState, Device, DeviceState, LoginThrottle, RecoveryKey
from openedr.policy import compiler
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["recovery-keys"])

MAX_LIST = 500
ROTATE = ("CORE", "RotateRecoveryKey")
ROTATION_TTL_S = 900  # o teto das ações da console


class RevealBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=8, max_length=500)
    code: str = Field(pattern=r"^[0-9]{6}$")

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        text = value.strip()
        if len(text) < 8 or any(ord(c) < 0x20 and c not in "\n\t" for c in text):
            raise ValueError("reason: 8 to 500 characters, no control characters")
        return text


def key_view(k: RecoveryKey, names: dict[str, str], device: Device | None = None) -> dict[str, Any]:
    view: dict[str, Any] = {
        "id": str(k.id),
        "volume_id": k.volume_id,
        "mount": k.mount or None,
        "protector_id": k.protector_id,
        "key_id": k.key_id,
        "created_at": iso(k.created_at or k.escrowed_at),
        "escrowed_at": iso(k.escrowed_at),
        "state": k.state,
        "superseded_at": iso(k.superseded_at),
        "revealed_at": iso(k.revealed_at),
        "revealed_by": (
            {"id": str(k.revealed_by), "username": names.get(str(k.revealed_by))} if k.revealed_by else None
        ),
    }
    if device is not None:
        view["device_id"] = str(device.id)
        view["device_hostname"] = device.hostname
    return view


def _key_id(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().strip("{}").replace("-", "")[:8]
    if not recovery_keys.valid_key_id(cleaned):
        raise ApiError(400, "invalid_key_id", "key_id: the 8 hexadecimal characters of the recovery key ID")
    return cleaned.upper()


@router.get("/devices/{device_id}/recovery-keys")
def list_keys(
    device_id: uuid.UUID,
    key_id: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> JSONResponse:
    device = token_device(db, principal, device_id)
    query = select(RecoveryKey).where(RecoveryKey.device_id == device.id, RecoveryKey.tenant_id == principal.tenant_id)
    if (wanted := _key_id(key_id)) is not None:
        query = query.where(RecoveryKey.key_id == wanted)
    rows = list(db.execute(query.order_by(RecoveryKey.escrowed_at.desc()).limit(MAX_LIST)).scalars())
    names = user_names(db, principal.tenant_id, (k.revealed_by for k in rows))
    return JSONResponse([key_view(k, names) for k in rows], headers={"Cache-Control": "no-store"})


@router.get("/recovery-keys")
def search_keys(
    key_id: str = Query(max_length=64),
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> JSONResponse:
    wanted = _key_id(key_id)
    rows = db.execute(
        select(RecoveryKey, Device)
        .join(Device, Device.id == RecoveryKey.device_id)
        .where(RecoveryKey.tenant_id == principal.tenant_id, RecoveryKey.key_id == wanted)
        .order_by(RecoveryKey.escrowed_at.desc())
        .limit(MAX_LIST)
    ).all()
    names = user_names(db, principal.tenant_id, (k.revealed_by for k, _ in rows))
    return JSONResponse([key_view(k, names, d) for k, d in rows], headers={"Cache-Control": "no-store"})


def rotate_after_use(db: Session, device: Device) -> bool:
    """``recovery.rotate_after_use`` da política de criptografia de disco efetiva do dispositivo (padrão: sim)."""
    resolved = compiler.resolve(db, device).get("disk_encryption")
    content = resolved.content if resolved is not None else None
    recovery = content.get("recovery") if isinstance(content, dict) else None
    value = recovery.get("rotate_after_use") if isinstance(recovery, dict) else None
    return value is not False


def _throttled(db: Session, principal: Principal) -> None:
    """429 enquanto o passo de MFA do usuário está bloqueado (as falhas do check_fresh_code contam para ele)."""
    key = _throttle_key("mfa-stepup", str(principal.user.id))
    now = utc_now()
    if _blocked(db, key, now):
        row = db.get(LoginThrottle, key)
        wait = max(1, int((to_utc(row.blocked_until) - now).total_seconds())) if row and row.blocked_until else 60
        raise ApiError(429, "too_many_attempts", "too many invalid codes; wait", headers={"Retry-After": str(wait)})


def _queue_rotation(db: Session, principal: Principal, device: Device, key: RecoveryKey) -> Action | None:
    """``RotateRecoveryKey {volumeId}`` pelo mesmo caminho do POST de ações (catálogo, plataforma, aprovação)."""
    if device.deleted_at is not None or device.state != DeviceState.ACTIVE.value or device.os != "windows":
        return None
    if not rotate_after_use(db, device):
        return None
    payload, _, needs_approval = validate_payload(*ROTATE, {"volumeId": key.volume_id})
    try:
        require_supported(device.os, *ROTATE, device.status_snapshot.get("capabilities") or {})
    except ApiError:
        return None
    needs_approval = needs_approval and second_approval.required(db, principal.tenant_id)
    reason = f"Rotação após revelar a senha de recuperação {key.key_id} (volume {key.mount or key.volume_id})"
    action = Action(
        tenant_id=principal.tenant_id,
        device_id=device.id,
        app_id=ROTATE[0],
        kind=ROTATE[1],
        payload=payload,
        reason=reason,
        requested_by=principal.user.id,
        state=(ActionState.REQUESTED if needs_approval else ActionState.QUEUED).value,
        expires_at=utc_now() + timedelta(seconds=ROTATION_TTL_S),
    )
    db.add(action)
    db.flush()
    db.add(
        ActionEvent(
            action_id=action.id,
            tenant_id=action.tenant_id,
            from_state=None,
            to_state=action.state,
            actor=principal.actor,
            detail={"reason": reason},
        )
    )
    on_created(db, action, device)
    if action.state == ActionState.QUEUED.value:
        notify_signer(db)
    return action


@router.post("/devices/{device_id}/recovery-keys/{key_id}/reveal")
def reveal_key(
    device_id: uuid.UUID,
    key_id: uuid.UUID,
    body: RevealBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> JSONResponse:
    require_mfa_account(principal, "revealing a recovery key")
    device = token_device(db, principal, device_id)
    key = db.execute(
        select(RecoveryKey)
        .where(
            RecoveryKey.id == key_id,
            RecoveryKey.device_id == device.id,
            RecoveryKey.tenant_id == principal.tenant_id,
        )
        .with_for_update()
    ).scalar_one_or_none()
    if key is None:
        raise ApiError(404, "not_found", "recovery key not found")
    kek = recovery_keys.require_kek()
    _throttled(db, principal)
    check_fresh_code(db, principal, body.code, request, action="device.recovery_key.reveal.mfa")
    secret = recovery_keys.open_secret(db, key, kek)
    now = utc_now()
    key.revealed_at, key.revealed_by, key.updated_at = now, principal.user.id, now
    if key.state == "active":
        key.state = "revealed"
    rotation = _queue_rotation(db, principal, device, key)
    audit.record(
        db,
        action="device.recovery_key.reveal",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=client_ip(request),
        detail={
            "hostname": device.hostname,
            "recovery_key_id": str(key.id),
            "volume_id": key.volume_id,
            "mount": key.mount,
            "protector_id": key.protector_id,
            "key_id": key.key_id,
            "reason": body.reason,
            "rotation_action_id": str(rotation.id) if rotation is not None else None,
        },
    )
    db.commit()
    return JSONResponse(
        {"recovery_password": secret, "rotation_action_id": str(rotation.id) if rotation is not None else None},
        headers={"Cache-Control": "no-store"},
    )
