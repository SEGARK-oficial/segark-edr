"""Governança de IA na console: inventário contínuo (fase 2A) e contenção da instância de agente de IA (fase 2B).

Inventário (analista; contrato do agente controle-aplicativos.md §8: dados de hábitos de trabalho, só para quem
investiga):

* ``GET /api/ai/assets``: os ativos de IA atuais (MCP, instruções e skills, modelos) por host, com o risco, o cliente,
  o usuário, o escopo e a saúde da fonte agora (``openedr/ai_inventory.py``);
* ``GET /api/ai/changes``: a linha do tempo das mudanças reconciliadas no agente, com a impressão digital anterior;
* ``GET /api/ai/health``: as fontes da varredura incompletas agora (truncada, ilegível, formato não reconhecido);
* ``GET /api/ai/instances``: as instâncias de agente de IA que o motor comportamental viu agir (detecções
  ``mark_origin``), o ponto de partida da contenção;
* ``GET /api/devices/{id}/ai``: o que o host anuncia (inventário, contenção) e por quê não, quando não.

Contenção (``openedr/ai_containment.py``; leitura: analista; as etapas: responder):

* ``POST /api/ai/containments``: preparar (a ordem e a simulação), a partir de uma detecção do host; repetir o pedido
  para a mesma instância devolve a ordem existente (200 em vez de 201);
* ``POST /api/ai/containments/{id}/approve``: autorizar, por um segundo operador, o alvo e o plano que ele viu;
* ``POST /api/ai/containments/{id}/execute``: executar e, depois de parcial ou falha, repetir enquanto a autorização
  vale;
* ``POST /api/ai/containments/{id}/cancel``: cancelar antes de a ação chegar ao host;
* ``GET /api/ai/containments`` e ``GET /api/ai/containments/{id}``.

Data lake fora do ar: as leituras do inventário respondem ``available: false``, nunca erro.
"""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_containment, ai_inventory, ai_overview
from openedr.actions import supported_on
from openedr.api.people import user_names
from openedr.api.routes_devices import _online, tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import AiContainmentOrder, Device
from openedr.policy import pack

router = APIRouter(prefix="/api", tags=["ai-governance"])

AssetType = Literal["mcp_server", "instruction", "model"]
Risk = Literal["high", "medium", "low", "none"]
Change = Literal["added", "changed", "removed"]
AssetSort = Literal["risk", "name", "host", "last_change"]
Order = Literal["asc", "desc"]
ContainmentState = Literal[ai_containment.STATES]
HostCoverage = Literal["governed", "observed_only", "not_reporting"]


def _unavailable(exc: ApiError) -> bool:
    return exc.status == 503


def _device_filter(db: Session, principal: Principal, device_id: uuid.UUID | None) -> str | None:
    if device_id is None:
        return None
    return str(tenant_device(db, principal, device_id).id)


@router.get("/ai/overview")
def overview(
    days: int = 7,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The first screen of the AI governance (``openedr/ai_overview.py``): what waits for a person, the agents by risk
    and why, the coverage and what changed. ``null`` is "not measured", never zero."""
    out = ai_overview.overview(db, principal.tenant_id, days)
    db.commit()  # the supply chain assessments opened by the read, as in their own list
    return out


@router.get("/ai/overview/hosts")
def overview_hosts(
    days: int = 7,
    state: HostCoverage | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The hosts behind ``coverage`` of the overview, one state each."""
    try:
        return ai_overview.hosts_page(db, principal.tenant_id, days, state, limit, offset)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0, "limit": limit, "offset": offset}


@router.get("/ai/assets")
def ai_assets(
    device_id: uuid.UUID | None = None,
    type: AssetType | None = None,
    risk: Risk | None = None,
    client: str | None = Query(default=None, max_length=128),
    q: str | None = Query(default=None, max_length=200),
    removed: bool = False,
    sort: AssetSort = "last_change",
    order: Order | None = None,
    limit: int = Query(default=ai_inventory.PAGE_MAX, ge=1, le=ai_inventory.PAGE_MAX),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return ai_inventory.assets(
            db,
            principal.tenant_id,
            device_id=device,
            asset_type=type,
            risk=risk,
            client=client,
            q=q,
            removed=removed,
            limit=limit,
            offset=offset,
            sort=sort,
            order=order,
        )
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {
            "available": False,
            "items": [],
            "total": 0,
            "limit": limit,
            "offset": offset,
            "counts": None,
            "truncated": False,
        }


@router.get("/ai/changes")
def ai_changes(
    days: int = 30,
    device_id: uuid.UUID | None = None,
    change: Change | None = None,
    type: AssetType | None = None,
    asset_id: str | None = Query(default=None, max_length=512),
    risk: Risk | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return ai_inventory.changes(
            db,
            principal.tenant_id,
            days=days,
            device_id=device,
            change=change,
            asset_type=type,
            asset_id=asset_id,
            risk=risk,
            limit=limit,
            offset=offset,
        )
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0, "days": days, "limit": limit, "offset": offset}


@router.get("/ai/health")
def ai_health(
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        items = ai_inventory.health(str(principal.tenant_id), device)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": []}
    names = ai_inventory.hostnames(db, principal.tenant_id, {i["device_id"] for i in items})
    visible = [{**i, "hostname": names[i["device_id"]]} for i in items if i["device_id"] in names]
    return {"available": True, "items": visible}


@router.get("/ai/instances")
def ai_instances(
    days: int = 7,
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        items = ai_inventory.instances(db, principal.tenant_id, days, device)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "days": days}
    # the open order of each instance, so the queue says what is already under way
    orders = (
        db.execute(
            select(AiContainmentOrder)
            .where(
                AiContainmentOrder.tenant_id == principal.tenant_id,
                AiContainmentOrder.instance.in_([i["instance"] for i in items] or [""]),
            )
            .order_by(AiContainmentOrder.created_at.desc())
        )
        .scalars()
        .all()
    )
    latest: dict[tuple[str, str], AiContainmentOrder] = {}
    for o in orders:
        latest.setdefault((str(o.device_id), o.instance), o)
    # whether each host can take the containment now (the queue only offers it where it would work)
    hosts = {
        str(d.id): d
        for d in db.execute(
            select(Device).where(
                Device.tenant_id == principal.tenant_id,
                Device.id.in_({uuid.UUID(i["device_id"]) for i in items} or {uuid.uuid4()}),
            )
        ).scalars()
    }
    for item in items:
        host = hosts.get(item["device_id"])
        item["containment"] = (
            ai_containment.capability(host)
            if host is not None
            else {"supported": False, "code": "inactive", "text": "O dispositivo não existe mais."}
        )
        o = latest.get((item["device_id"], item["instance"]))
        if o is not None:
            plan, execution = ai_containment.load_actions(db, o)
            item["order"] = {"id": str(o.id), "state": ai_containment.order_state(o, plan, execution)}
        else:
            item["order"] = None
    return {"available": True, "items": items, "days": days}


def _inventory_mode(device: Device) -> str | None:
    """How this host reports its AI assets, by what its agent announces: ``continuous`` (the reconciled changes of the
    scheduled queries, ``pack.GATE_AI_INVENTORY``), ``on_demand`` (the Windows agent has the tables but not the
    changes: only a live query shows them) or None (an agent before the inventory)."""
    snap = device.status_snapshot or {}
    if device.os == "windows":
        return (
            "on_demand" if supported_on("windows", "LiveQuery", "LiveQuery", snap.get("capabilities") or {}) else None
        )
    return "continuous" if pack.GATE_AI_INVENTORY in pack.pack_gates(snap) else None


@router.get("/devices/{device_id}/ai")
def device_ai(
    device_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id)
    snap = device.status_snapshot or {}
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    inventory = _inventory_mode(device)
    return {
        "os": device.os or "linux",
        "app_control_versions": str(policy.get("appControlPolicyVersions") or "") or None,
        "inventory_supported": inventory is not None,
        "inventory_mode": inventory,
        "containment": ai_containment.capability(device),
    }


# ----------------------------------------------------------------------------- containment


class ContainmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    detection_id: str = Field(min_length=20, max_length=20)
    reason: str = Field(min_length=4, max_length=500)


class ContainmentApprove(BaseModel):
    """The target and the plan the approver saw: another device, instance or plan is refused."""

    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    instance: str = Field(min_length=5, max_length=64)
    plan_digest: str = Field(min_length=64, max_length=64)


def _order(db: Session, principal: Principal, order_id: uuid.UUID, lock: bool = False) -> AiContainmentOrder:
    query = select(AiContainmentOrder).where(
        AiContainmentOrder.id == order_id, AiContainmentOrder.tenant_id == principal.tenant_id
    )
    if lock:
        query = query.with_for_update()
    order = db.execute(query).scalar_one_or_none()
    if order is None:
        raise ApiError(404, "not_found", "containment order not found")
    return order


def _view(db: Session, principal: Principal, order: AiContainmentOrder) -> dict[str, Any]:
    device = db.get(Device, order.device_id)
    names = user_names(db, principal.tenant_id, [order.requested_by, order.approved_by, order.cancelled_by])
    view = ai_containment.order_view(db, order, device, names, principal, _online(device) if device else None)
    view["history"] = ai_containment.history(db, order)
    return view


@router.post("/ai/containments", status_code=201)
def create_containment(
    body: ContainmentCreate,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, body.device_id, lock=True)
    ai_containment.require_capability(device)
    detection = ai_containment.find_detection(db, principal.tenant_id, device, body.detection_id)
    detection["detection_id"] = body.detection_id
    order, created = ai_containment.create(db, principal, device, detection, body.reason.strip(), client_ip(request))
    db.commit()
    if not created:
        response.status_code = 200
    return {**_view(db, principal, order), "created": created}


@router.get("/ai/containments")
def list_containments(
    device_id: uuid.UUID | None = None,
    state: ContainmentState | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """``state``: one state at a time (``awaiting_approval`` is ``pending.containments_to_authorize`` of the
    overview); ``total`` is of the filtered set."""
    if state is not None:
        found = ai_containment.in_state(db, principal.tenant_id, state, device_id)
        total, rows = len(found), found[offset : offset + limit]
        names = user_names(db, principal.tenant_id, [u for o, _ in rows for u in (o.requested_by, o.approved_by)])
        return {
            "items": [ai_containment.summary_view(db, o, host, names) for o, host in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
    base = (
        select(AiContainmentOrder, Device.hostname)
        .join(Device, Device.id == AiContainmentOrder.device_id)
        .where(AiContainmentOrder.tenant_id == principal.tenant_id, Device.visible())
    )
    if device_id is not None:
        base = base.where(AiContainmentOrder.device_id == device_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(AiContainmentOrder.created_at.desc()).limit(limit).offset(offset)).all()
    names = user_names(db, principal.tenant_id, [u for o, _ in rows for u in (o.requested_by, o.approved_by)])
    return {
        "items": [ai_containment.summary_view(db, o, host, names) for o, host in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/ai/containments/{order_id}")
def get_containment(
    order_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _view(db, principal, _order(db, principal, order_id))


@router.post("/ai/containments/{order_id}/approve")
def approve_containment(
    order_id: uuid.UUID,
    body: ContainmentApprove,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_id, lock=True)
    ai_containment.approve(
        db,
        principal,
        order,
        device_id=body.device_id,
        instance=body.instance,
        digest=body.plan_digest,
        ip=client_ip(request),
    )
    db.commit()
    return _view(db, principal, order)


@router.post("/ai/containments/{order_id}/execute")
def execute_containment(
    order_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_id, lock=True)
    device = tenant_device(db, principal, order.device_id, lock=True)
    ai_containment.execute(db, principal, order, device, client_ip(request))
    db.commit()
    return _view(db, principal, order)


@router.post("/ai/containments/{order_id}/cancel")
def cancel_containment(
    order_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    order = _order(db, principal, order_id, lock=True)
    ai_containment.cancel(db, principal, order, client_ip(request))
    db.commit()
    return _view(db, principal, order)
