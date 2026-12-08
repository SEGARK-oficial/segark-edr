"""Guarda das senhas de recuperação do BitLocker, lado do agente (contrato do agente §26, openedr/recovery_keys.py).

* ``POST /devices/{id}/recovery-keys``: um protetor por pedido; 2xx só depois do commit, com o eco
  ``{"protector_id": ...}`` (o agente só cifra o volume ou apaga a senha antiga com esse eco). 503 sem a KEK.
* ``GET /devices/{id}/recovery-keys/ids``: ``{"protector_ids": [...]}``, todos os protetores guardados.

O corpo do POST traz a senha: nunca vai a log, métrica, trilha de auditoria nem mensagem de erro (os erros citam só o
nome do campo). As duas respostas levam ``Cache-Control: no-store``.
"""

import json
import uuid
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from openedr import audit, recovery_keys
from openedr.db import _session_factory
from openedr.gateway.identity import authenticate
from openedr.http import ApiError, client_ip, read_body_limited

router = APIRouter()

MAX_BODY = 4096  # um pedido tem ~300 bytes (ids de 38, senha de 55)
NO_STORE = {"Cache-Control": "no-store"}


def _db() -> Session:
    return _session_factory()()


def _check_headers(headers: dict[str, str], device_id: uuid.UUID, tenant_id: uuid.UUID) -> None:
    hdr_device = headers.get("x-device-id")
    if hdr_device is not None and hdr_device != str(device_id):
        raise ApiError(400, "invalid_request", "X-Device-Id does not match the path")
    hdr_tenant = headers.get("x-tenant-id")
    if hdr_tenant is not None and hdr_tenant != str(tenant_id):
        raise ApiError(403, "tenant_mismatch", "X-Tenant-Id does not match the credential")


def _escrow(device_id: str, headers: dict[str, str], body: bytes, ip: str | None) -> dict[str, Any]:
    with _db() as db:
        device = authenticate(db, headers.get("authorization"), device_id).device
        _check_headers(headers, device.id, device.tenant_id)
        key = recovery_keys.require_kek()
        try:
            parsed = json.loads(body or b"null")
        except ValueError:
            raise ApiError(400, "invalid_json", "body is not valid JSON") from None
        fields = recovery_keys.parse_escrow(parsed)
        row, created = recovery_keys.escrow(db, device, fields, key)
        if created:
            audit.record(
                db,
                action="device.recovery_key.escrow",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                target_type="device",
                target_id=str(device.id),
                ip=ip,
                detail={
                    "hostname": device.hostname,
                    "volume_id": row.volume_id,
                    "mount": row.mount,
                    "protector_id": row.protector_id,
                    "key_id": row.key_id,
                },
            )
        db.commit()  # o eco só depois do commit durável (§26.1)
    return {"protector_id": fields["protector_id"]}


def _ids(device_id: str, headers: dict[str, str]) -> dict[str, Any]:
    with _db() as db:
        device = authenticate(db, headers.get("authorization"), device_id).device
        _check_headers(headers, device.id, device.tenant_id)
        ids = recovery_keys.escrowed_ids(db, device)
        db.commit()
    return {"protector_ids": ids}


@router.post("/devices/{device_id}/recovery-keys")
async def escrow_recovery_key(device_id: str, request: Request) -> JSONResponse:
    headers = {k.lower(): v for k, v in request.headers.items()}
    body = await read_body_limited(request, MAX_BODY)
    payload = await run_in_threadpool(_escrow, device_id, headers, body, client_ip(request))
    return JSONResponse(payload, headers=NO_STORE)


@router.get("/devices/{device_id}/recovery-keys/ids")
async def recovery_key_ids(device_id: str, request: Request) -> JSONResponse:
    headers = {k.lower(): v for k, v in request.headers.items()}
    payload = await run_in_threadpool(_ids, device_id, headers)
    return JSONResponse(payload, headers=NO_STORE)
