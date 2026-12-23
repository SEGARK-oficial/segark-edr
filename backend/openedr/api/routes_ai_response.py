"""Resposta coordenada de IA na console (fase 3C): a ordem central e as camadas (``openedr/ai_response.py``).

Leitura: analista. As etapas: responder (a escalada para o host inteiro é autorizada por um administrador).

* ``POST /api/ai/response-orders``: preparar, a partir de uma detecção (instância ou alerta) ou de uma identidade. O
  ``order_id`` (``rco-…``) é do cliente: repetir o mesmo pedido devolve a ordem (200); conteúdo diferente,
  ``order_id`` de outra organização ou alvo já sob outra ordem aberta: 409;
* ``POST /api/ai/response-orders/{id}/approve``: autorizar (quatro olhos), com a revisão e o resumo vistos;
* ``POST /api/ai/response-orders/{id}/execute``: executar por camada, em paralelo;
* ``POST /api/ai/response-orders/{id}/layers/{layer}/retry``: repetir uma camada que falhou, enquanto a autorização
  vale; ``POST …/reconcile``: reler o provedor de identidade;
* ``POST /api/ai/response-orders/{id}/release``: a nova ordem que libera as restrições ainda aplicadas;
* ``POST /api/ai/response-orders/{id}/cancel``: cancelar antes de executar;
* ``GET /api/ai/response-orders``, ``GET …/{id}``, ``GET …/metrics`` (latência da ordem ao efeito, §14) e
  ``GET …/targets`` (as identidades ligadas a um host, para sugerir a camada de identidade).
"""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_containment, ai_response
from openedr.api.people import user_names
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import AiAgent, AiEndpointLink, AiGrant, AiPrincipal, AiResponseOrder

router = APIRouter(prefix="/api/ai/response-orders", tags=["ai-governance"])

OrderId = Field(pattern=r"^rco-[a-z0-9]{8,40}$")


class SourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID | None = None
    detection_id: str | None = Field(default=None, min_length=20, max_length=20)
    principal_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None


class GatewayIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["ai_instance", "ai_session", "host"] = "ai_instance"
    session: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


class IdentityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_id: uuid.UUID
    action: Literal["disable_identity", "revoke_delegated_grant", "remove_app_role_assignment"]
    grant_id: uuid.UUID | None = None


class LayersIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    gateway: GatewayIn | None = None
    endpoint: bool = False
    identity: IdentityIn | None = None


class EscalationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recovery_plan: str = Field(min_length=10, max_length=1000)


class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: str = OrderId
    source: SourceIn
    reason: str = Field(min_length=4, max_length=500)
    layers: LayersIn
    escalation: EscalationIn | None = None


class OrderApprove(BaseModel):
    """A revisão e o resumo que o aprovador viu; outra revisão ou outro resumo é recusado."""

    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    digest: str = Field(min_length=64, max_length=64)
    ack_shared_impact: bool = False


class OrderRelease(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order_id: str = OrderId
    reason: str = Field(min_length=4, max_length=500)


def _order(db: Session, principal: Principal, order_pk: uuid.UUID, lock: bool = False) -> AiResponseOrder:
    query = select(AiResponseOrder).where(
        AiResponseOrder.id == order_pk, AiResponseOrder.tenant_id == principal.tenant_id
    )
    if lock:
        query = query.with_for_update()
    order = db.execute(query).scalar_one_or_none()
    if order is None:
        raise ApiError(404, "not_found", "response order not found")
    return order


def _view(db: Session, principal: Principal, order: AiResponseOrder) -> dict[str, Any]:
    names = user_names(
        db,
        principal.tenant_id,
        [order.requested_by, order.approved_by, order.executed_by, order.cancelled_by],
    )
    return ai_response.order_view(db, order, principal, names)


def _schedule(background: BackgroundTasks, layer_ids: list[uuid.UUID]) -> None:
    for layer_id in layer_ids:
        background.add_task(ai_response.run_identity, layer_id)


def _source_principal(db: Session, principal: Principal, source: SourceIn) -> uuid.UUID | None:
    """A identidade de partida: ela mesma, ou a identidade de execução confirmada do agente."""
    if source.principal_id is not None:
        return source.principal_id
    if source.agent_id is None:
        return None
    agent = db.execute(
        select(AiAgent).where(AiAgent.id == source.agent_id, AiAgent.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if agent is None:
        raise ApiError(404, "identity_not_found", "no such agent in this organization")
    confirmed = [r.get("principal_id") for r in agent.run_as_confirmed or [] if r.get("principal_id")]
    return uuid.UUID(str(confirmed[0])) if confirmed else None


@router.post("", status_code=201)
def create_order(
    body: OrderCreate,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = detection = None
    if body.source.device_id is not None:
        device = tenant_device(db, principal, body.source.device_id, lock=True)
        if body.source.detection_id is None:
            raise ApiError(400, "invalid_request", "a device source names the detection (detection_id)")
        detection = ai_containment.find_detection(db, principal.tenant_id, device, body.source.detection_id)
        detection["detection_id"] = body.source.detection_id
    payload = body.model_dump(mode="json", exclude_none=False)
    start = _source_principal(db, principal, body.source)
    payload["source"]["principal_id"] = str(start) if start is not None else None
    order, created = ai_response.prepare(
        db,
        principal,
        order_id=body.order_id,
        body=payload,
        device=device,
        detection=detection,
        ip=client_ip(request),
    )
    db.commit()
    if not created:
        response.status_code = 200
    return {**_view(db, principal, order), "created": created}


@router.get("")
def list_orders(
    open: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """``open=true``: só as que ainda não terminaram (``pending.responses_open`` da visão geral); ``total`` é do
    conjunto filtrado."""
    rows: Any
    if open:
        found = ai_response.open_orders(db, principal.tenant_id)
        total, rows = len(found), found[offset : offset + limit]
    else:
        base = select(AiResponseOrder).where(AiResponseOrder.tenant_id == principal.tenant_id)
        total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
        page = base.order_by(AiResponseOrder.created_at.desc(), AiResponseOrder.id.desc()).limit(limit).offset(offset)
        rows = db.execute(page).scalars().all()
    names = user_names(db, principal.tenant_id, [u for o in rows for u in (o.requested_by, o.approved_by)])
    return {
        "items": [ai_response.summary_view(db, o, names) for o in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "automation": ai_response.AUTOMATION,
    }


@router.get("/metrics")
def order_metrics(
    days: int = Query(default=30, ge=1, le=365),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return ai_response.metrics(db, principal.tenant_id, days)


@router.get("/targets")
def identity_targets(
    device_id: uuid.UUID | None = None,
    principal_id: uuid.UUID | None = None,
    agent_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """As identidades candidatas à camada de identidade, com as concessões: as ligadas a um host por vínculo
    verificável (3B: o sujeito do vínculo, ou a identidade de execução confirmada do agente vinculado), a própria
    identidade, ou a identidade de execução confirmada de um agente. Nunca por nome parecido."""
    ids: dict[uuid.UUID, str] = {}
    if device_id is not None:
        device = tenant_device(db, principal, device_id)
        links = db.execute(
            select(AiEndpointLink).where(
                AiEndpointLink.tenant_id == principal.tenant_id, AiEndpointLink.device_id == device.id
            )
        ).scalars()
        for link in links:
            if link.subject_kind == "principal":
                ids[link.subject_id] = "vínculo com o inventário do host"
                continue
            agent = db.get(AiAgent, link.subject_id)
            if agent is None or agent.tenant_id != principal.tenant_id:
                continue
            for r in agent.run_as_confirmed or []:
                if r.get("principal_id"):
                    ids[uuid.UUID(str(r["principal_id"]))] = f"identidade de execução de {agent.name}"
    if principal_id is not None:
        ids.setdefault(principal_id, "a identidade escolhida")
    if agent_id is not None:
        start = _source_principal(db, principal, SourceIn(agent_id=agent_id))
        if start is not None:
            ids.setdefault(start, "identidade de execução confirmada do agente")
    items = []
    for pid, why in ids.items():
        row = db.execute(
            select(AiPrincipal).where(
                AiPrincipal.id == pid, AiPrincipal.tenant_id == principal.tenant_id, AiPrincipal.removed_at.is_(None)
            )
        ).scalar_one_or_none()
        if row is None:
            continue
        grants = db.execute(
            select(AiGrant).where(
                AiGrant.tenant_id == principal.tenant_id,
                AiGrant.connector_id == row.connector_id,
                AiGrant.subject_external_id == row.external_id,
                AiGrant.removed_at.is_(None),
            )
        ).scalars()
        items.append(
            {
                "principal_id": str(row.id),
                "display_name": row.display_name,
                "external_id": row.external_id,
                "account_enabled": row.account_enabled,
                "why": why,
                "grants": [
                    {"id": str(g.id), "kind": g.kind, "permission": g.permission, "resource": g.resource_name}
                    for g in grants
                    if g.kind in ("app_role", "delegated")
                ],
            }
        )
    return {"items": sorted(items, key=lambda i: i["display_name"] or "")}


@router.get("/{order_pk}")
def get_order(
    order_pk: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _view(db, principal, _order(db, principal, order_pk))


@router.post("/{order_pk}/approve")
def approve_order(
    order_pk: uuid.UUID,
    body: OrderApprove,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_pk, lock=True)
    ai_response.approve(
        db,
        principal,
        order,
        revision=body.revision,
        digest=body.digest,
        ack_shared_impact=body.ack_shared_impact,
        ip=client_ip(request),
    )
    db.commit()
    return _view(db, principal, order)


@router.post("/{order_pk}/execute")
def execute_order(
    order_pk: uuid.UUID,
    request: Request,
    background: BackgroundTasks,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_pk, lock=True)
    later = ai_response.execute(db, principal, order, client_ip(request))
    db.commit()  # as ações do agente saem agora; a identidade corre depois da resposta, em paralelo
    _schedule(background, later)
    return _view(db, principal, order)


@router.post("/{order_pk}/layers/{layer}/retry")
def retry_layer(
    order_pk: uuid.UUID,
    layer: Literal["gateway", "endpoint", "identity"],
    request: Request,
    background: BackgroundTasks,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_pk, lock=True)
    later = ai_response.retry(db, principal, order, layer, client_ip(request))
    db.commit()
    _schedule(background, later)
    return _view(db, principal, order)


@router.post("/{order_pk}/reconcile")
def reconcile_order(
    order_pk: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_pk, lock=True)
    changed = ai_response.reconcile(db, principal, order, client_ip(request))
    db.commit()
    return {**_view(db, principal, order), "reconciled": changed}


@router.post("/{order_pk}/release", status_code=201)
def release_order(
    order_pk: uuid.UUID,
    body: OrderRelease,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_pk, lock=True)
    rel, created = ai_response.release(
        db, principal, order, order_id=body.order_id, reason=body.reason, ip=client_ip(request)
    )
    db.commit()
    if not created:
        response.status_code = 200
    return {**_view(db, principal, rel), "created": created}


@router.post("/{order_pk}/cancel")
def cancel_order(
    order_pk: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_pk, lock=True)
    ai_response.cancel(db, principal, order, client_ip(request))
    db.commit()
    return _view(db, principal, order)
