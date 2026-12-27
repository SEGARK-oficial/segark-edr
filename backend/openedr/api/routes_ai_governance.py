"""Governança ativa de IA na console (fase 3A; ``openedr/ai_governance.py``; contrato do agente
``docs/contratos/governanca-ativa.md``).

Política ``app_control`` v2 (leitura e simulação: analista; salvar: administrador):

* ``GET /api/ai/governance/policy``: a revisão vigente, as anteriores e, por host, o que ele receberia (v2, projeção
  v1 com a governança não aplicável, ou nada);
* ``POST /api/ai/governance/policy/validate``: o esquema estrito do agente, com o campo que recusou;
* ``POST /api/ai/governance/policy``: salvar uma nova revisão (``rev`` nova a cada mudança);
* ``POST /api/ai/governance/simulate``: uma chamada fictícia pelo mesmo decisor do broker (``risk``: o que supor da
  janela de injeção e da ferramenta alterada).

Aprovações (leitura: analista; decidir: responder):

* ``GET /api/ai/governance/approvals/pending``: as chamadas retidas (``ask``) à espera de decisão;
* ``GET /api/ai/governance/approvals``: as decisões, com o estado (enviada, guardada no host, consumida, expirada);
* ``POST /api/ai/governance/approvals``: aprovar ou recusar uma pendência pelo ``bindingHash`` que o operador viu;
  com quatro olhos, a primeira aprovação espera um segundo operador independente;
* ``GET|POST /api/ai/governance/changed-tools``: as ferramentas que mudaram e a política recusa ou observa, e a
  aprovação da identidade nova.

Trava da camada gateway (leitura: analista; travar e liberar: responder; liberar exige dois operadores):

* ``GET|POST /api/ai/governance/locks``, ``GET /api/ai/governance/locks/{id}``,
  ``POST /api/ai/governance/locks/{id}/unlock-request|unlock-approve|unlock-cancel``;
* ``GET /api/ai/governance/auto-locks``: as travas que o próprio agente aplicou e ainda valem;
  ``POST /api/ai/governance/auto-locks/unlock-request`` pede a liberação, e o segundo operador confirma como nas outras.

Registro e cobertura (analista): ``GET /api/ai/governance/calls``, ``/coverage`` e ``/hosts``. Data lake fora do ar:
``available: false``, nunca erro.
"""

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_governance as gov
from openedr import ai_governance_policy as gp
from openedr.ai_governance_risk import AUTO_LOCK_ID, Exposure
from openedr.api.people import user_names
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import AiGatewayLock, AiGovernancePolicy, Device
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api/ai/governance", tags=["ai-governance"])

_IDENT = r"^[A-Za-z0-9_.:-]{1,128}$"


def _unavailable(exc: ApiError) -> bool:
    return exc.status == 503


def _device_filter(db: Session, principal: Principal, device_id: uuid.UUID | None) -> str | None:
    if device_id is None:
        return None
    return str(tenant_device(db, principal, device_id).id)


# ----------------------------------------------------------------------------- política


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    document: dict[str, Any]


class PolicySave(PolicyDocument):
    comment: str | None = Field(default=None, max_length=500)


class SimCall(BaseModel):
    """A chamada fictícia: os mesmos campos que o broker monta (§3). Campo omitido = desconhecido."""

    model_config = ConfigDict(extra="forbid")
    channel: Literal["hook", "mcp_gateway"]
    client: str = Field(pattern=_IDENT)
    server: str = Field(pattern=_IDENT)
    tool: str = Field(pattern=_IDENT)
    args: Any = None
    server_version: str | None = Field(default=None, min_length=1, max_length=64)
    tool_identity: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    instance: str | None = Field(default=None, max_length=64)
    session: str | None = Field(default=None, max_length=128)
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None


class SimLock(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lock_id: str = Field(default="simulada", pattern=_IDENT)
    scope: Literal["ai_instance", "ai_session", "host"]
    target: str | None = Field(default=None, max_length=128)


class SimRisk(BaseModel):
    """O que supor do risco da chamada (§15): no host, quem sabe é o broker."""

    model_config = ConfigDict(extra="forbid")
    injection: bool = False
    tool_changed: bool = False


class Simulate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    document: dict[str, Any] | None = None
    call: SimCall
    locks: list[SimLock] = Field(default_factory=list, max_length=16)
    risk: SimRisk = Field(default_factory=SimRisk)
    at: datetime | None = None


def _versions(db: Session, principal: Principal) -> list[dict[str, Any]]:
    rows = (
        db.execute(
            select(AiGovernancePolicy)
            .where(AiGovernancePolicy.tenant_id == principal.tenant_id)
            .order_by(AiGovernancePolicy.created_at.desc(), AiGovernancePolicy.id.desc())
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
    row = gov.current_policy(db, principal.tenant_id)
    names = user_names(db, principal.tenant_id, [row.created_by] if row else [])
    return {
        "current": gov.policy_view(row, names),
        "versions": _versions(db, principal),
        "delivery": gov.delivery_view(db, principal.tenant_id, row.document if row else None),
    }


@router.post("/policy/validate")
def validate_policy(body: PolicyDocument, principal: Principal = Depends(require_role("analyst"))) -> dict[str, Any]:
    try:
        policy = gp.validate(body.document)
    except gp.PolicyError as exc:
        return {"valid": False, "error": {"path": exc.path, "message": exc.message}}
    g = policy.governance
    return {
        "valid": True,
        "error": None,
        "version": policy.version,
        "rev": policy.rev,
        "governance": None
        if g is None
        else {"mode": g["mode"], "rules": len(g["rules"]), "servers": len(g["servers"]), "tools": len(g["tools"])},
        "bytes": gov.json_size(body.document),
    }


@router.post("/policy", status_code=201)
def save_policy(
    body: PolicySave,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = gov.save_policy(db, principal, body.document, body.comment, client_ip(request))
    db.commit()
    names = user_names(db, principal.tenant_id, [row.created_by])
    return gov.policy_view(row, names) or {}


@router.post("/simulate")
def simulate(
    body: Simulate, principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if body.document is not None:
        policy = gov.check_document(body.document)
    else:
        row = gov.current_policy(db, principal.tenant_id)
        policy = gov.check_document(row.document) if row else None
    now = int((body.at or utc_now()).astimezone(UTC).timestamp())
    result = gov.simulate(
        policy, body.call.model_dump(), [x.model_dump() for x in body.locks], now, Exposure(**body.risk.model_dump())
    )
    return {**result, "at": now, "policy": None if policy is None else {"rev": policy.rev, "version": policy.version}}


# ----------------------------------------------------------------------------- aprovações


class ApprovalDecision(BaseModel):
    """O que o operador viu: o host, a pendência e o vínculo. Outro vínculo é recusado."""

    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    pending_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    verdict: Literal["approve", "deny"]
    binding_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    note: str | None = Field(default=None, max_length=500)


@router.get("/approvals/pending")
def pending_approvals(
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return gov.inbox(db, principal, device)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0}


@router.get("/approvals")
def list_approvals(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return gov.history(db, principal, limit=limit, offset=offset)


@router.post("/approvals")
def decide_approval(
    body: ApprovalDecision,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, body.device_id, lock=True)
    approval = gov.decide_pending(
        db,
        principal,
        device,
        body.pending_id,
        verdict=body.verdict,
        binding_hash=body.binding_hash,
        note=body.note,
        ip=client_ip(request),
    )
    db.commit()
    names = user_names(db, principal.tenant_id, [approval.first_by, approval.second_by])
    return gov.approval_view(db, approval, names, principal.user.id)


class ToolApproval(BaseModel):
    """O que o operador viu: o host, a ferramenta com a identidade nova e o vínculo da chamada."""

    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    tool_key: str = Field(pattern=r"^tool-[0-9a-f]{24}-$")
    binding_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    note: str | None = Field(default=None, max_length=500)


@router.get("/changed-tools")
def list_changed_tools(
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return gov.changed_tools(db, principal, device)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0}


@router.post("/changed-tools")
def approve_changed_tool(
    body: ToolApproval,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, body.device_id, lock=True)
    approval = gov.approve_tool(
        db, principal, device, body.tool_key, binding_hash=body.binding_hash, note=body.note, ip=client_ip(request)
    )
    db.commit()
    names = user_names(db, principal.tenant_id, [approval.first_by, approval.second_by])
    return gov.approval_view(db, approval, names, principal.user.id)


# ----------------------------------------------------------------------------- trava


class LockCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    scope: Literal["ai_instance", "ai_session", "host"]
    target: str | None = Field(default=None, max_length=64)
    order_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,64}$")
    reason: str = Field(min_length=4, max_length=256)


class UnlockRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=4, max_length=256)


class AutoUnlockRequest(UnlockRequest):
    device_id: uuid.UUID
    lock_id: str = Field(pattern=f"^{AUTO_LOCK_ID.pattern}$")


def _lock(db: Session, principal: Principal, lock_id: uuid.UUID, for_update: bool = False) -> AiGatewayLock:
    query = select(AiGatewayLock).where(AiGatewayLock.id == lock_id, AiGatewayLock.tenant_id == principal.tenant_id)
    if for_update:
        query = query.with_for_update()
    lock = db.execute(query).scalar_one_or_none()
    if lock is None:
        raise ApiError(404, "not_found", "gateway lock not found")
    return lock


def _lock_view(db: Session, principal: Principal, lock: AiGatewayLock) -> dict[str, Any]:
    names = user_names(
        db,
        principal.tenant_id,
        [lock.requested_by, lock.unlock_requested_by, lock.unlock_approved_by],
    )
    view = gov.lock_view(db, lock, names, principal.user.id)
    device = db.get(Device, lock.device_id)
    view["hostname"] = device.hostname if device else None
    return view


def _control_text(value: str) -> str:
    if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in value):
        raise ApiError(400, "invalid_reason", "the reason has control characters")
    return value.strip()


@router.get("/locks")
def list_locks(
    device_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    base = (
        select(AiGatewayLock)
        .join(Device, Device.id == AiGatewayLock.device_id)
        .where(AiGatewayLock.tenant_id == principal.tenant_id, Device.visible())
    )
    if device_id is not None:
        base = base.where(AiGatewayLock.device_id == device_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(AiGatewayLock.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    return {"items": [_lock_view(db, principal, r) for r in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/auto-locks")
def list_auto_locks(
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return gov.auto_locks(db, principal.tenant_id, device)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0}


@router.post("/auto-locks/unlock-request")
def request_auto_unlock(
    body: AutoUnlockRequest,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, body.device_id, lock=True)
    lock = gov.request_auto_unlock(db, principal, device, body.lock_id, _control_text(body.reason), client_ip(request))
    db.commit()
    return _lock_view(db, principal, lock)


@router.post("/locks", status_code=201)
def create_lock(
    body: LockCreate,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, body.device_id, lock=True)
    lock, created = gov.create_lock(
        db,
        principal,
        device,
        scope=body.scope,
        target=body.target,
        order_id=body.order_id,
        reason=_control_text(body.reason),
        ip=client_ip(request),
    )
    db.commit()
    if not created:
        response.status_code = 200
    return {**_lock_view(db, principal, lock), "created": created}


@router.get("/locks/{lock_id}")
def get_lock(
    lock_id: uuid.UUID, principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return _lock_view(db, principal, _lock(db, principal, lock_id))


@router.post("/locks/{lock_id}/unlock-request")
def request_unlock(
    lock_id: uuid.UUID,
    body: UnlockRequest,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    lock = _lock(db, principal, lock_id, for_update=True)
    gov.request_unlock(db, principal, lock, _control_text(body.reason), client_ip(request))
    db.commit()
    return _lock_view(db, principal, lock)


@router.post("/locks/{lock_id}/unlock-approve")
def approve_unlock(
    lock_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    lock = _lock(db, principal, lock_id, for_update=True)
    device = tenant_device(db, principal, lock.device_id, lock=True)
    gov.approve_unlock(db, principal, lock, device, client_ip(request))
    db.commit()
    return _lock_view(db, principal, lock)


@router.post("/locks/{lock_id}/unlock-cancel")
def cancel_unlock(
    lock_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    lock = _lock(db, principal, lock_id, for_update=True)
    gov.cancel_unlock(db, principal, lock, client_ip(request))
    db.commit()
    return _lock_view(db, principal, lock)


# ----------------------------------------------------------------------------- registro, cobertura, hosts


@router.get("/calls")
def list_calls(
    days: int = Query(default=7, ge=1, le=90),
    device_id: uuid.UUID | None = None,
    effective: Literal["allow", "audit", "ask", "deny", "would_ask", "would_deny", "invalidated"] | None = None,
    reason: str | None = Query(default=None, pattern=r"^[a-z_]{1,32}$"),
    forward_state: Literal[
        "refused", "pending", "released", "forwarded", "completed", "failed", "unknown", "audited", "invalidated"
    ]
    | None = None,
    channel: Literal["hook", "mcp_gateway"] | None = None,
    tool: str | None = Query(default=None, pattern=_IDENT),
    limit: int = Query(default=100, ge=1, le=gov.PAGE_MAX),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return gov.calls(
            db,
            principal.tenant_id,
            days=days,
            device_id=device,
            effective=effective,
            reason=reason,
            forward_state=forward_state,
            channel=channel,
            tool=tool,
            limit=limit,
            offset=offset,
        )
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0, "counts": None, "days": days, "limit": limit}


@router.get("/coverage")
def get_coverage(
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)
    try:
        return gov.coverage(db, principal.tenant_id, device)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "total": 0, "hosts": [], "totals": None}


@router.get("/hosts")
def list_hosts(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return {"items": gov.hosts_view(db, principal.tenant_id)}
