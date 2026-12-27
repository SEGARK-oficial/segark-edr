"""Navegador, rede e dados da governança de IA (fase 4A; ``openedr/browser_data.py``; contrato do agente
``docs/contratos/navegador-rede-dados.md``).

Política do navegador (leitura, validação e simulação: analista; salvar: administrador):

* ``GET /api/ai/browser/policy``: a revisão vigente e as anteriores;
* ``POST /api/ai/browser/policy/validate``: o esquema estrito da extensão, com o campo que recusou;
* ``POST /api/ai/browser/policy``: salvar uma nova revisão (``rev`` nova a cada mudança);
* ``POST /api/ai/browser/simulate``: uma ação fictícia pelo mesmo decisor da extensão.

Distribuição (administrador): ``GET|POST /api/ai/browser/tokens``, ``POST /api/ai/browser/tokens/{id}/revoke`` e
``POST /api/ai/browser/artifact`` (JSON do Linux, ``.reg`` do Chrome e do Edge, ``.mobileconfig``).

Leitura (analista): ``GET /api/ai/browser/coverage``, ``/decisions`` e ``/network``. Data lake fora do ar:
``available: false``, nunca erro.

A ingestão da extensão (``POST /api/ext/browser/events``) fica no gateway (``openedr/gateway/browser_events.py``): é
ele que tem a credencial de escrita do data lake; a API só lê.
"""

import json
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import ai_conversation_policy as acp
from openedr import browser_data as bd
from openedr import browser_data_policy as bp
from openedr.api.people import user_names
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import BrowserDataPolicy
from openedr.policy.compiler import current_app_control
from openedr.settings import get_settings
from openedr.timeutil import iso

router = APIRouter(prefix="/api/ai/browser", tags=["ai-browser"])


def _unavailable(exc: ApiError) -> bool:
    return exc.status == 503


# ----------------------------------------------------------------------------- política


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    document: dict[str, Any]


class PolicySave(PolicyDocument):
    comment: str | None = Field(default=None, max_length=500)


class SimAction(BaseModel):
    """A ação fictícia: o que a extensão sabe no momento da decisão (§3). Nunca o conteúdo: só as contagens."""

    model_config = ConfigDict(extra="forbid")
    app: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    account: Literal["corporate", "personal", "unknown"] = "unknown"
    direction: Literal["input", "output"]
    action: Literal["type", "paste", "submit", "attach", "response_stream", "navigate"]
    detections: dict[str, int] = Field(default_factory=dict, max_length=64)
    unsupported: Literal["format", "size", "language"] | None = None
    file_ext: str | None = Field(default=None, pattern=r"^[a-z0-9]{1,16}$")


class Simulate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    document: dict[str, Any] | None = None
    action: SimAction


def _versions(db: Session, principal: Principal) -> list[dict[str, Any]]:
    rows = (
        db.execute(
            select(BrowserDataPolicy)
            .where(BrowserDataPolicy.tenant_id == principal.tenant_id)
            .order_by(BrowserDataPolicy.created_at.desc(), BrowserDataPolicy.id.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, [r.created_by for r in rows])
    return [
        {
            "id": str(r.id),
            "rev": r.rev,
            "comment": r.comment,
            "created_at": iso(r.created_at),
            "created_by": {"id": str(r.created_by), "name": names.get(str(r.created_by))} if r.created_by else None,
        }
        for r in rows
    ]


@router.get("/policy")
def get_policy(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    row = bd.current_policy(db, principal.tenant_id)
    names = user_names(db, principal.tenant_id, [row.created_by] if row else [])
    s = get_settings()
    return {
        "current": bd.policy_view(row, names),
        "versions": _versions(db, principal),
        "extension": {"id": s.browser_extension_id, "schema": bp.SCHEMA, "event_schema": bp.EVENT_SCHEMA},
    }


@router.post("/policy/validate")
def validate_policy(body: PolicyDocument, principal: Principal = Depends(require_role("analyst"))) -> dict[str, Any]:
    try:
        policy = bp.validate(body.document)
    except bp.PolicyError as exc:
        return {"valid": False, "error": {"path": exc.path, "message": exc.message}}
    size = len(json.dumps(body.document, ensure_ascii=False).encode())
    if size > bp.MAX_POLICY_BYTES:
        return {"valid": False, "error": {"path": "$", "message": f"documento acima de {bp.MAX_POLICY_BYTES} bytes"}}
    return {"valid": True, "error": None, "summary": bd.policy_summary(policy), "bytes": size}


@router.post("/policy", status_code=201)
def save_policy(
    body: PolicySave,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = bd.save_policy(db, principal, body.document, body.comment, client_ip(request))
    db.commit()
    names = user_names(db, principal.tenant_id, [row.created_by])
    return bd.policy_view(row, names) or {}


@router.post("/simulate")
def simulate(
    body: Simulate, principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if body.document is not None:
        policy = bd.check_document(body.document)
    else:
        row = bd.current_policy(db, principal.tenant_id)
        if row is None:
            raise ApiError(409, "no_policy", "nenhuma política do navegador salva")
        policy = bd.check_document(row.document)
    a = body.action
    ctx = {
        "app": a.app,
        "account": a.account,
        "direction": a.direction,
        "action": a.action,
        "detections": {k: v for k, v in a.detections.items() if v > 0},
        "unsupported": a.unsupported,
        "fileExt": a.file_ext,
    }
    return {**bp.decide(policy, ctx), "policy": {"rev": policy.rev, "mode": policy.mode}}


# ----------------------------------------------------------------------------- distribuição


class Artifact(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["linux_json", "chrome_reg", "edge_reg", "mobileconfig"]
    token: str | None = Field(default=None, max_length=128)
    heartbeat_s: int = Field(default=bp.DEFAULT_HEARTBEAT_S, ge=bp.HEARTBEAT_S[0], le=bp.HEARTBEAT_S[1])
    # Investigação de conversas (§5): o grupo de dispositivos para resolver a captura (sem: a organização)
    group: str | None = Field(default=None, min_length=1, max_length=128)
    # O ExtensionSettings que a empresa já distribui: entra no artefato junto com a extensão (não é guardado)
    existing_settings: dict[str, Any] | None = None
    # Desliga a janela anônima e o modo convidado, onde a extensão não roda
    close_private: bool = False


def _report_url(request: Request) -> str:
    """Onde a extensão relata: o gateway (que recebe ``/api/ext/browser/events``), pela URL pública configurada."""
    s = get_settings()
    return (s.browser_events_url or s.public_gateway_url or str(request.base_url)).rstrip("/")


@router.get("/tokens")
def list_tokens(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"items": bd.tokens(db, principal.tenant_id)}


@router.post("/tokens", status_code=201)
def issue_token(
    request: Request, principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    row, raw = bd.issue_token(db, principal, client_ip(request))
    db.commit()
    return {**bd.token_view(row), "token": raw}


@router.post("/tokens/{token_id}/revoke")
def revoke_token(
    token_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = bd.revoke_token(db, principal, token_id, client_ip(request))
    db.commit()
    return bd.token_view(row)


@router.post("/artifact")
def download_artifact(
    body: Artifact,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Response:
    row = bd.current_policy(db, principal.tenant_id)
    if row is None:
        raise ApiError(409, "no_policy", "salve uma política do navegador antes de distribuir")
    bd.check_document(row.document)
    if body.token:
        bd.check_token_text(db, principal.tenant_id, body.token)
    document = dict(row.document)
    # conversationCapture (canal próprio da extensão) vem de governance.conversation_capture da política app_control
    # (a mesma seção do agente, os mesmos modos), resolvida para o grupo
    ac = current_app_control(db, principal.tenant_id)
    try:
        section, groups, _ = acp.section_of(ac.document if ac is not None else None)
    except acp.CaptureError as exc:
        raise ApiError(409, "invalid_policy", f"{exc.path}: {exc.message}") from exc
    custom = document.get("apps", {}).get("custom", [])
    document["conversationCapture"] = acp.for_extension(
        section,
        groups,
        {body.group} if body.group else set(),
        str(ac.rev) if ac is not None else "padrao",
        identifies=any(bp.custom_app_reach(a)["account"] for a in custom),
    )
    bd.check_document(document)
    name, media, content = bd.artifact(
        principal.tenant_id,
        document,
        body.format,
        _report_url(request),
        body.token,
        body.heartbeat_s,
        body.existing_settings,
        body.close_private,
    )
    return Response(
        content=content.encode(),
        media_type=media,
        headers={"content-disposition": f'attachment; filename="{name}"', "x-policy-rev": row.rev},
    )


# ----------------------------------------------------------------------------- leituras


@router.get("/coverage")
def get_coverage(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return bd.coverage(db, principal.tenant_id)


@router.get("/decisions")
def list_decisions(
    days: int = Query(default=7, ge=1, le=90),
    account: Literal["corporate", "personal", "unknown"] | None = None,
    direction: Literal["input", "output"] | None = None,
    action: str | None = Query(default=None, pattern=r"^[a-z_]{1,32}$"),
    effective: str | None = Query(default=None, pattern=r"^[a-z_]{1,32}$"),
    app: str | None = Query(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,64}$"),
    limit: int = Query(default=100, ge=1, le=bd.PAGE_MAX),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return bd.decisions(
            db,
            principal.tenant_id,
            days=days,
            account=account,
            direction=direction,
            action=action,
            effective=effective,
            app=app,
            limit=limit,
            offset=offset,
        )
    except ApiError as exc:
        if _unavailable(exc):
            return {"available": False, "items": [], "total": 0}
        raise


@router.get("/network")
def list_network(
    days: int = Query(default=1, ge=1, le=30),
    device_id: uuid.UUID | None = None,
    instance: str | None = Query(default=None, max_length=64),
    confidence: Literal["high", "medium", "low", "none"] | None = None,
    limit: int = Query(default=100, ge=1, le=bd.PAGE_MAX),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return bd.network(
            db,
            principal.tenant_id,
            days=days,
            device_id=str(device_id) if device_id else None,
            instance=instance,
            confidence=confidence,
            limit=limit,
            offset=offset,
        )
    except ApiError as exc:
        if _unavailable(exc):
            return {"available": False, "items": [], "total": 0}
        raise
