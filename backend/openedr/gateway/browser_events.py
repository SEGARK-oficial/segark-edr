"""Ingestão da extensão de navegador gerenciada (fase 4A; contrato do agente ``docs/contratos/navegador-rede-dados.md``
§7): ``POST /api/ext/browser/events``.

No gateway, não na API: é o gateway que tem a credencial de escrita do data lake (a API só lê) e que já recebe
tráfego dos endpoints. Autenticação pelo token de ingestão da organização (``Authorization: Bearer``), nunca por
sessão; o lote passa pelo esquema estrito de :func:`openedr.browser_data.parse_batch` (campo desconhecido ou texto
livre: 400) e o corpo tem teto de 256 KiB.

O service worker da extensão relata da origem ``chrome-extension://<id>``; o pré-voo CORS (``Authorization`` e JSON
o disparam) só responde à origem do id configurado (``browser_extension_id`` e ``browser_extension_allowed_ids``).
Qualquer outra origem fica sem os cabeçalhos e o navegador recusa.
"""

import json
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from openedr import browser_data as bd
from openedr.db import _session_factory
from openedr.http import ApiError, read_body_limited
from openedr.settings import get_settings

router = APIRouter()
PATH = "/api/ext/browser/events"


def cors_headers(origin: str | None) -> dict[str, str]:
    s = get_settings()
    allowed = {s.browser_extension_id, *(i for i in s.browser_extension_allowed_ids if bd.EXTENSION_ID.fullmatch(i))}
    if origin and origin.startswith("chrome-extension://") and origin.removeprefix("chrome-extension://") in allowed:
        return {
            "access-control-allow-origin": origin,
            "access-control-allow-methods": "POST",
            "access-control-allow-headers": "authorization, content-type",
            "access-control-max-age": "600",
            "vary": "origin",
        }
    return {}


@router.options(PATH, include_in_schema=False)
def preflight(request: Request) -> Response:
    return Response(status_code=204, headers=cors_headers(request.headers.get("origin")))


def _store(authorization: str | None, raw: bytes) -> dict[str, Any]:
    with _session_factory()() as db:
        token = bd.authenticate(db, authorization)
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise ApiError(400, "invalid_json", "corpo não é JSON") from exc
        try:
            batch = bd.parse_batch(data)
        except bd.BatchError as exc:
            raise ApiError(400, "invalid_batch", f"{exc.path}: {exc.message}") from exc
        result = bd.ingest(db, token, batch)
        db.commit()
        return result


@router.post(PATH, status_code=202)
async def browser_events(request: Request) -> JSONResponse:
    headers = cors_headers(request.headers.get("origin"))
    try:
        raw = await read_body_limited(request, bd.MAX_BODY)
        result = await run_in_threadpool(_store, request.headers.get("authorization"), raw)
    except ApiError as exc:
        # a extensão precisa ler o motivo da recusa (400, 401, 403, 413): o cabeçalho CORS vai também no erro
        exc.headers = {**(exc.headers or {}), **headers}
        raise
    return JSONResponse(
        {**result, "received_at": datetime.now(UTC).isoformat()},
        status_code=202,
        headers={**headers, "cache-control": "no-store"},
    )
