"""Identidade e SaaS dos agentes de IA na console (governança de IA, fase 3B; contrato
``docs/features/identidade-agentes-ia.md`` §9). Somente leitura nos provedores.

* Leitura (analista): ``GET /api/ai/identities``, ``GET /api/ai/identities/{kind}/{id}``, ``GET /api/ai/connectors`` e
  ``GET /api/ai/connectors/kinds``.
* Governança (admin): ``PUT /api/ai/identities/{kind}/{id}/approval``.
* Vínculos verificáveis (responder): ``POST``/``DELETE /api/ai/identities/{kind}/{id}/links`` (ativo do inventário de
  IA do endpoint) e ``POST``/``DELETE /api/ai/identities/agent/{id}/run-as`` (identidade de execução).
* Conectores (admin): ``POST /api/ai/connectors``, ``PATCH /api/ai/connectors/{id}``,
  ``PUT /api/ai/connectors/{id}/credential`` (o segredo nunca volta) e ``POST /api/ai/connectors/{id}/sync``.
"""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit
from openedr.ai_identity import copilot_studio, entra, sealed, sync, views
from openedr.api.people import user_names
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import AiAgent, AiApproval, AiConnector, AiEndpointLink
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["ai-identity"])

Kind = Literal["agent", "principal"]
State = Literal["unapproved", "orphan", "dormant", "coverage_insufficient", "excessive", "removed"]
ConnectorKind = Literal["entra_id", "copilot_studio"]


def _audit(
    db: Session, principal: Principal, request: Request, action: str, target: str, tid: str, **detail: Any
) -> None:
    audit.record(
        db,
        action=f"ai_identity.{action}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type=target,
        target_id=tid,
        ip=client_ip(request),
        detail=detail,
    )


# ----------------------------------------------------------------------------- identidades e agentes


@router.get("/ai/identities")
def list_identities(
    kind: Kind | None = None,
    state: State | None = None,
    q: str | None = Query(default=None, max_length=200),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return views.listing(db, principal.tenant_id, utc_now(), kind=kind, state=state, q=q)


def _subject(db: Session, principal: Principal, kind: str, sid: uuid.UUID) -> Any:
    row = views.find(db, principal.tenant_id, kind, sid)
    if row is None:
        raise ApiError(404, "not_found", "identity or agent not found")
    return row


def _detail(db: Session, principal: Principal, kind: str, row: Any) -> dict[str, Any]:
    approvals = db.execute(
        select(AiApproval.decided_by).where(
            AiApproval.tenant_id == principal.tenant_id,
            AiApproval.subject_kind == kind,
            AiApproval.subject_id == row.id,
        )
    ).scalars()
    links = db.execute(
        select(AiEndpointLink.created_by).where(
            AiEndpointLink.tenant_id == principal.tenant_id,
            AiEndpointLink.subject_kind == kind,
            AiEndpointLink.subject_id == row.id,
        )
    ).scalars()
    names = user_names(db, principal.tenant_id, [*approvals, *links])
    permissions = {"approve": principal.has_role("admin"), "link": principal.has_role("responder")}
    return views.detail(db, principal.tenant_id, utc_now(), kind, row, names, permissions)


@router.get("/ai/identities/{kind}/{sid}")
def get_identity(
    kind: Kind,
    sid: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _detail(db, principal, kind, _subject(db, principal, kind, sid))


class ApprovalBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["in_review", "approved", "prohibited"]
    allowed: list[str] = Field(default_factory=list, max_length=200)
    note: str = Field(default="", max_length=1000)


@router.put("/ai/identities/{kind}/{sid}/approval")
def set_approval(
    kind: Kind,
    sid: uuid.UUID,
    body: ApprovalBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _subject(db, principal, kind, sid)
    allowed = sorted({a.strip() for a in body.allowed if a.strip()})
    if any(len(a) > 300 for a in allowed):
        raise ApiError(400, "invalid_request", "each allowed permission must have at most 300 characters")
    if body.status != "approved" and allowed:
        raise ApiError(400, "invalid_request", "allowed permissions only make sense for an approved subject")
    current = db.execute(
        select(AiApproval)
        .where(
            AiApproval.tenant_id == principal.tenant_id,
            AiApproval.subject_kind == kind,
            AiApproval.subject_id == row.id,
        )
        .with_for_update()
    ).scalar_one_or_none()
    if current is None:
        current = AiApproval(tenant_id=principal.tenant_id, subject_kind=kind, subject_id=row.id)
        db.add(current)
    previous = current.status
    current.status, current.allowed, current.note = body.status, allowed, body.note.strip()
    current.decided_by, current.decided_at = principal.user.id, utc_now()
    _audit(
        db,
        principal,
        request,
        "approval",
        f"ai_{kind}",
        str(row.id),
        status=body.status,
        previous=previous,
        allowed=allowed,
    )
    db.commit()
    return _detail(db, principal, kind, row)


class LinkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    asset_id: str = Field(min_length=1, max_length=512)
    evidence: str = Field(min_length=8, max_length=1000)


def _asset_seen(tenant_id: uuid.UUID, device_id: str, asset_id: str) -> bool:
    """O ativo está no inventário de IA do endpoint (feed reconciliado da 2A) dentro da janela."""
    from openedr import ai_inventory
    from openedr.search import Query as LakeQuery
    from openedr.search import clickhouse_db

    q = LakeQuery(str(tenant_id))
    q.where += [
        f"feed = '{ai_inventory.CHANGES_FEED}'",
        f"device_id = {q.bind(device_id, 'String')}",
        f"columns['asset_id'] = {q.bind(asset_id, 'String')}",
        f"observed_at >= {q.bind(ai_inventory._since(ai_inventory.WINDOW_DAYS), 'DateTime')}",
    ]
    sql = f"SELECT count() FROM {clickhouse_db()}.events WHERE {' AND '.join(q.where)}"  # noqa: S608
    return int(ai_inventory._lake(str(tenant_id), sql, q.params)[0][0]) > 0


@router.post("/ai/identities/{kind}/{sid}/links", status_code=201)
def add_link(
    kind: Kind,
    sid: uuid.UUID,
    body: LinkBody,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _subject(db, principal, kind, sid)
    device = tenant_device(db, principal, body.device_id)
    try:
        seen = _asset_seen(principal.tenant_id, str(device.id), body.asset_id)
    except ApiError as exc:
        if exc.status != 503:
            raise
        raise ApiError(503, "inventory_unavailable", "the endpoint AI inventory cannot be read now") from exc
    if not seen:
        raise ApiError(422, "asset_not_found", "this asset is not in the host's AI inventory (2A)")
    existing = db.execute(
        select(AiEndpointLink).where(
            AiEndpointLink.subject_kind == kind,
            AiEndpointLink.subject_id == row.id,
            AiEndpointLink.device_id == device.id,
            AiEndpointLink.asset_id == body.asset_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        response.status_code = 200
        return _detail(db, principal, kind, row)
    link = AiEndpointLink(
        tenant_id=principal.tenant_id,
        subject_kind=kind,
        subject_id=row.id,
        device_id=device.id,
        asset_id=body.asset_id,
        basis="analyst_confirmed",
        evidence=body.evidence.strip(),
        created_by=principal.user.id,
    )
    db.add(link)
    try:
        db.flush()
    except IntegrityError:  # o mesmo vínculo por outro pedido simultâneo
        db.rollback()
        response.status_code = 200
        return _detail(db, principal, kind, row)
    _audit(
        db, principal, request, "link_endpoint", f"ai_{kind}", str(row.id), device=str(device.id), asset=body.asset_id
    )
    db.commit()
    return _detail(db, principal, kind, row)


@router.delete("/ai/identities/{kind}/{sid}/links/{link_id}")
def remove_link(
    kind: Kind,
    sid: uuid.UUID,
    link_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _subject(db, principal, kind, sid)
    link = db.execute(
        select(AiEndpointLink).where(
            AiEndpointLink.id == link_id,
            AiEndpointLink.tenant_id == principal.tenant_id,
            AiEndpointLink.subject_kind == kind,
            AiEndpointLink.subject_id == row.id,
        )
    ).scalar_one_or_none()
    if link is None:
        raise ApiError(404, "not_found", "link not found")
    _audit(
        db,
        principal,
        request,
        "unlink_endpoint",
        f"ai_{kind}",
        str(row.id),
        device=str(link.device_id),
        asset=link.asset_id,
    )
    db.delete(link)
    db.commit()
    return _detail(db, principal, kind, row)


class RunAsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    principal_id: uuid.UUID
    evidence: str = Field(min_length=8, max_length=1000)


def _agent(db: Session, principal: Principal, sid: uuid.UUID, lock: bool = False) -> AiAgent:
    query = select(AiAgent).where(AiAgent.id == sid, AiAgent.tenant_id == principal.tenant_id)
    if lock:
        query = query.with_for_update()
    row = db.execute(query).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "agent not found")
    return row


@router.post("/ai/identities/agent/{sid}/run-as")
def add_run_as(
    sid: uuid.UUID,
    body: RunAsBody,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = _agent(db, principal, sid, lock=True)
    target = views.find(db, principal.tenant_id, "principal", body.principal_id)
    if target is None:
        raise ApiError(404, "not_found", "identity not found")
    current = [r for r in agent.run_as_confirmed or [] if r.get("principal_id") != str(target.id)]
    current.append(
        {
            "principal_id": str(target.id),
            "evidence": body.evidence.strip(),
            "by": str(principal.user.id),
            "at": iso(utc_now()),
        }
    )
    agent.run_as_confirmed = current
    _audit(db, principal, request, "run_as", "ai_agent", str(agent.id), run_as=str(target.id))
    db.commit()
    return _detail(db, principal, "agent", agent)


@router.delete("/ai/identities/agent/{sid}/run-as/{principal_id}")
def remove_run_as(
    sid: uuid.UUID,
    principal_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = _agent(db, principal, sid, lock=True)
    before = agent.run_as_confirmed or []
    after = [r for r in before if r.get("principal_id") != str(principal_id)]
    if len(after) == len(before):
        raise ApiError(404, "not_found", "run-as link not found")
    agent.run_as_confirmed = after
    _audit(db, principal, request, "run_as_removed", "ai_agent", str(agent.id), run_as=str(principal_id))
    db.commit()
    return _detail(db, principal, "agent", agent)


# ----------------------------------------------------------------------------- conectores


@router.get("/ai/connectors/kinds")
def connector_kinds(principal: Principal = Depends(require_role("analyst"))) -> dict[str, Any]:
    return {"items": [sync.spec(k).view() for k in sync.REGISTRY]}


@router.get("/ai/connectors")
def list_connectors(
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    admin = principal.has_role("admin")
    now = utc_now()
    rows = db.execute(
        select(AiConnector).where(AiConnector.tenant_id == principal.tenant_id).order_by(AiConnector.created_at)
    ).scalars()
    return {"items": [views.connector_view(db, c, now, admin) for c in rows], "can_manage": admin}


def _config(kind: str, mode: str, config: dict[str, Any]) -> dict[str, Any]:
    if mode == "live" and "scenario" in config:
        raise ApiError(400, "invalid_config", "scenario is only for simulated connectors")
    try:
        if kind == "entra_id":
            return entra.validate_config(config)
        return copilot_studio.validate_config(config, simulated=mode == "simulated")
    except ValueError as exc:
        raise ApiError(400, "invalid_config", str(exc)) from exc


class ConnectorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: ConnectorKind
    name: str = Field(min_length=2, max_length=128)
    mode: Literal["live", "simulated"] = "live"
    config: dict[str, Any] = Field(default_factory=dict)
    sync_interval_min: int = Field(default=60, ge=15, le=10080)
    max_lag_min: int = Field(default=1440, ge=30, le=43200)
    dormancy_days: int = Field(default=30, ge=7, le=365)


class ConnectorPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=128)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    sync_interval_min: int | None = Field(default=None, ge=15, le=10080)
    max_lag_min: int | None = Field(default=None, ge=30, le=43200)
    dormancy_days: int | None = Field(default=None, ge=7, le=365)


def _connector(db: Session, principal: Principal, cid: uuid.UUID, lock: bool = False) -> AiConnector:
    query = select(AiConnector).where(AiConnector.id == cid, AiConnector.tenant_id == principal.tenant_id)
    if lock:
        query = query.with_for_update()
    conn = db.execute(query).scalar_one_or_none()
    if conn is None:
        raise ApiError(404, "not_found", "connector not found")
    return conn


@router.post("/ai/connectors", status_code=201)
def create_connector(
    body: ConnectorCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.mode == "simulated" and get_settings().environment == "production":
        raise ApiError(409, "simulated_not_allowed", "simulated connectors are refused in production")
    config = _config(body.kind, body.mode, body.config)
    conn = AiConnector(
        tenant_id=principal.tenant_id,
        kind=body.kind,
        name=body.name.strip(),
        mode=body.mode,
        config=config,
        sync_interval_min=body.sync_interval_min,
        max_lag_min=body.max_lag_min,
        dormancy_days=body.dormancy_days,
        created_by=principal.user.id,
    )
    db.add(conn)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "name_taken", "a connector with this name already exists") from exc
    _audit(db, principal, request, "connector_created", "ai_connector", str(conn.id), kind=conn.kind, mode=conn.mode)
    db.commit()
    return views.connector_view(db, conn, utc_now(), True)


@router.patch("/ai/connectors/{cid}")
def update_connector(
    cid: uuid.UUID,
    body: ConnectorPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conn = _connector(db, principal, cid, lock=True)
    changed = body.model_dump(exclude_none=True)
    if "config" in changed:
        conn.config = _config(conn.kind, conn.mode, changed["config"])
    for key in ("name", "enabled", "sync_interval_min", "max_lag_min", "dormancy_days"):
        if key in changed:
            setattr(conn, key, changed[key].strip() if key == "name" else changed[key])
    conn.updated_at = utc_now()
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "name_taken", "a connector with this name already exists") from exc
    _audit(db, principal, request, "connector_updated", "ai_connector", str(conn.id), fields=sorted(changed))
    db.commit()
    return views.connector_view(db, conn, utc_now(), True)


class CredentialBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    secret: str = Field(min_length=1, max_length=sealed.MAX_SECRET, repr=False)
    purpose: Literal["read", "response"] = "read"


@router.put("/ai/connectors/{cid}/credential")
def set_credential(
    cid: uuid.UUID,
    body: CredentialBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conn = _connector(db, principal, cid, lock=True)
    if conn.mode == "simulated":
        raise ApiError(409, "simulated_connector", "a simulated connector has no credential")
    sealed.store(db, conn, body.purpose, body.secret, user_id=principal.user.id)
    _audit(db, principal, request, "credential_set", "ai_connector", str(conn.id), purpose=body.purpose)
    db.commit()
    return views.connector_view(db, conn, utc_now(), True)


@router.post("/ai/connectors/{cid}/sync")
def sync_connector(
    cid: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conn = sync.lock(db, principal.tenant_id, cid)
    result = sync.run(db, conn)
    _audit(db, principal, request, "sync", "ai_connector", str(conn.id), status=result["status"])
    db.commit()
    return {"connector": views.connector_view(db, conn, utc_now(), True), "result": result}
