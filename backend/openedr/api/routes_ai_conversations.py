"""Investigação de conversas com IA (``openedr/ai_conversations.py``; contrato
``docs/features/investigacao-conversas-ia.md`` §4.3).

Metadados (lista, sessão, árvore, pivôs, juntar a caso): analista. Conteúdo: a permissão ``ai_content:view`` e uma
justificativa (``POST /access`` para a sessão, ``POST /search`` e ``POST /sessions/{key}/export`` com
``include_content``); sem ela, ``content`` nunca sai da API. Concessões, acessos, retenção e exclusão por titular:
administrador. Data lake fora do ar: ``available: false``.
"""

import re
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import ai_capture_rollout, audit
from openedr import ai_conversation_policy as acp
from openedr import ai_conversations as conv
from openedr.api.people import user_names
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import (
    AiContentAccess,
    AiContentGrant,
    AiContentJob,
    AiConversationSettings,
    AiEndpointLink,
    Alert,
    DeviceGroup,
    InvestigationCase,
    User,
)
from openedr.policy.compiler import current_app_control
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api/ai/conversations", tags=["ai-conversations"])

KEY = r"^[0-9a-f]{32}$"


def _unavailable(exc: ApiError) -> bool:
    return exc.status == 503


def _person(names: dict[str, str], uid: Any) -> dict[str, Any] | None:
    if uid is None:
        return None
    return {"id": str(uid), "name": names.get(str(uid))}


# ----------------------------------------------------------------------------- sessões (metadados)


@router.get("/sessions")
def list_sessions(
    days: int = Query(default=7, ge=1, le=conv.WINDOW_DAYS),
    user: str | None = Query(default=None, max_length=254),
    host: str | None = Query(default=None, max_length=253),
    device_id: str | None = Query(default=None, max_length=80),
    client: str | None = Query(default=None, max_length=64),
    project: str | None = Query(default=None, max_length=256),
    tool: str | None = Query(default=None, max_length=128),
    source: Literal["transcript", "hook", "gateway", "extension"] | None = None,
    risk: Literal["sensitive", "destructive", "denied", "injection_signals", "late_mask", "loss"] | None = None,
    limit: int = Query(default=50, ge=1, le=conv.SESSION_PAGE_MAX),
    cursor: str | None = Query(default=None, max_length=256),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    f = conv.SessionFilter(
        days=days, user=user, host=host, device_id=device_id, client=client, project=project, tool=tool,
        source=source, risk=risk,
    )  # fmt: skip
    try:
        page = conv.sessions(db, principal.tenant_id, f, limit, cursor)
        counts = conv.session_counts(principal.tenant_id, f)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "next": None, "total": None, "counts": None, "days": days}
    total = counts.pop("total")
    return {"available": True, **page, "total": total, "counts": counts, "days": days}


@router.get("/sessions/{key}")
def get_session(
    key: str,
    request: Request,
    access: str | None = Query(default=None, max_length=64),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not re.fullmatch(KEY, key):
        raise ApiError(404, "not_found", "sessão não encontrada")
    granted = conv.has_grant(db, principal)
    ticket = conv.valid_access(db, principal, access, key) if access else None
    if access and ticket is None:
        raise ApiError(403, "ai_content_access_invalid", "acesso ao conteúdo vencido, de outra sessão ou sem permissão")
    try:
        detail = conv.session_detail(db, principal.tenant_id, key, with_content=ticket is not None)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False}
    pending = ticket or (conv.current_access(db, principal, key) if granted else None)
    if ticket is not None:
        shown = sum(1 for e in detail["events"] if e["content_state"] == "shown")
        conv.record_view(db, principal, ticket, key, shown, client_ip(request))
        db.commit()
    return {
        "available": True,
        **detail,
        "content": {
            "granted": granted,
            "access": (
                {"id": str(pending.id), "expires_at": iso(pending.expires_at), "justification": pending.justification}
                if pending is not None
                else None
            ),
        },
    }


@router.get("/sessions/{key}/tree")
def get_tree(
    key: str, principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if not re.fullmatch(KEY, key):
        raise ApiError(404, "not_found", "sessão não encontrada")
    try:
        return {"available": True, **conv.tree(db, principal.tenant_id, key)}
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "root": None, "gaps": [], "processes": None}


# ----------------------------------------------------------------------------- conteúdo (permissão + justificativa)


class OpenAccess(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_key: str = Field(pattern=KEY)
    justification: str = Field(max_length=conv.JUSTIFICATION_MAX)


@router.post("/access", status_code=201)
def open_access(
    body: OpenAccess,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = conv.open_access(db, principal, "session", body.justification, client_ip(request), body.session_key)
    db.commit()
    return {"id": str(row.id), "expires_at": iso(row.expires_at), "justification": row.justification}


class Search(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str = Field(min_length=3, max_length=200)
    justification: str = Field(max_length=conv.JUSTIFICATION_MAX)
    days: int = Field(default=30, ge=1, le=conv.WINDOW_DAYS)
    user: str | None = Field(default=None, max_length=254)
    client: str | None = Field(default=None, max_length=64)


@router.post("/search")
def search(
    body: Search,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = conv.open_access(db, principal, "search", body.justification, client_ip(request), query=body.q)
    db.commit()
    try:
        items = conv.search_content(db, principal.tenant_id, body.q, body.days, body.user, body.client)
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "items": [], "access_id": str(row.id)}
    return {"available": True, "items": items, "access_id": str(row.id)}


# ----------------------------------------------------------------------------- pivôs


@router.get("/pivot")
def pivot(
    alert_id: uuid.UUID | None = None,
    device_id: uuid.UUID | None = None,
    instance: str | None = Query(default=None, max_length=64),
    process_guid: str | None = Query(default=None, max_length=64),
    identity_kind: Literal["agent", "principal"] | None = None,
    identity_id: uuid.UUID | None = None,
    days: int = Query(default=30, ge=1, le=conv.WINDOW_DAYS),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        if alert_id is not None:
            alert = db.get(Alert, alert_id)
            if alert is None or alert.tenant_id != principal.tenant_id:
                raise ApiError(404, "not_found", "detecção não encontrada")
            guids, instances = conv.alert_keys(alert)
            if not guids and not instances:
                return {"available": True, "basis": "a detecção não traz processo nem instância", "items": []}
            out = conv.pivot(
                db, principal.tenant_id, device_id=str(alert.device_id), guids=guids, instances=instances, days=days,
                basis="processo, ascendência ou instância da detecção",
            )  # fmt: skip
        elif identity_kind is not None and identity_id is not None:
            links = db.execute(
                select(AiEndpointLink).where(
                    AiEndpointLink.tenant_id == principal.tenant_id,
                    AiEndpointLink.subject_kind == identity_kind,
                    AiEndpointLink.subject_id == identity_id,
                )
            ).scalars()
            items: list[dict[str, Any]] = []
            for link in links:
                page = conv.pivot(
                    db, principal.tenant_id, device_id=str(link.device_id), guids=set(), instances=set(), days=days,
                    basis=f"dispositivo vinculado à identidade ({link.basis})",
                )  # fmt: skip
                items.extend(page["items"])
            out = {"basis": "dispositivos vinculados à identidade (fase 3B)", "items": items}
        elif device_id is not None and (instance or process_guid):
            out = conv.pivot(
                db, principal.tenant_id, device_id=str(device_id), guids={process_guid} if process_guid else set(),
                instances={instance} if instance else set(), days=days,
                basis="instância do agente de IA" if instance else "processo",
            )  # fmt: skip
        else:
            raise ApiError(
                400,
                "invalid_request",
                "use alert_id, device_id com instance ou process_guid, ou identity_kind e identity_id",
            )
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "basis": "", "items": []}
    return {"available": True, **out}


# ----------------------------------------------------------------------------- caso e exportação


class ToCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: uuid.UUID
    note: str | None = Field(default=None, max_length=1000)


@router.post("/sessions/{key}/case", status_code=201)
def to_case(
    key: str,
    body: ToCase,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Junta a sessão a um caso: metadados e hashes (cadeia de custódia), nunca o conteúdo. Quem abre o caso e tem a
    permissão chega ao conteúdo pela própria sessão, com justificativa."""
    from openedr.api.routes_cases import record_event

    if not re.fullmatch(KEY, key):
        raise ApiError(404, "not_found", "sessão não encontrada")
    case = db.get(InvestigationCase, body.case_id)
    if case is None or case.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "caso não encontrado")
    detail = conv.session_detail(db, principal.tenant_id, key, with_content=False)
    s = detail["session"]
    event = record_event(
        db,
        principal,
        request,
        case,
        "ai_session",
        {
            "session_key": key,
            "session_id": s["session_id"],
            "device_id": s["device_id"],
            "hostname": s["hostname"],
            "client": s["client"],
            "user": s["user"],
            "started_at": s["started_at"],
            "last_at": s["last_at"],
            "events": s["events"],
            "tool_calls": s["tool_calls"],
            "signals": s["signals"],
            "hashes": [
                {"event_id": e["event_id"], "role": e["role"], "content_sha256": e["content_sha256"]}
                for e in detail["events"][:500]
            ],
            "note": body.note,
        },
    )
    db.commit()
    return {"case_id": str(case.id), "event_id": event.id}


class Export(BaseModel):
    model_config = ConfigDict(extra="forbid")
    include_content: bool = False
    justification: str | None = Field(default=None, max_length=conv.JUSTIFICATION_MAX)


@router.post("/sessions/{key}/export")
def export_session(
    key: str,
    body: Export,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not re.fullmatch(KEY, key):
        raise ApiError(404, "not_found", "sessão não encontrada")
    access = None
    if body.include_content:
        access = conv.open_access(db, principal, "export", body.justification or "", client_ip(request), key)
    detail = conv.session_detail(db, principal.tenant_id, key, with_content=access is not None)
    audit.record(
        db,
        action="ai_content.export_session",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_session",
        target_id=key,
        ip=client_ip(request),
        detail={"include_content": access is not None, "events": len(detail["events"])},
    )
    db.commit()
    return {
        "schema": "openedr.ai-session-export/v1",
        "exported_at": iso(utc_now()),
        "exported_by": str(principal.user.id),
        "content_included": access is not None,
        **detail,
    }


# ----------------------------------------------------------------------------- concessões e trilha (administrador)


def _grant_view(g: AiContentGrant, names: dict[str, str], users: dict[str, User]) -> dict[str, Any]:
    u = users.get(str(g.user_id))
    return {
        "id": str(g.id),
        "user": {"id": str(g.user_id), "name": names.get(str(g.user_id)), "username": u.username if u else ""},
        "reason": g.reason,
        "granted_by": _person(names, g.granted_by),
        "granted_at": iso(g.granted_at),
        "expires_at": iso(g.expires_at) if g.expires_at else None,
        "revoked_at": iso(g.revoked_at) if g.revoked_at else None,
        "state": conv.grant_state(g),
    }


def _grants_payload(db: Session, rows: list[AiContentGrant]) -> list[dict[str, Any]]:
    ids = {r.user_id for r in rows} | {r.granted_by for r in rows if r.granted_by}
    names = user_names(db, rows[0].tenant_id, ids) if rows else {}
    users = {str(u.id): u for u in db.execute(select(User).where(User.id.in_(ids or {uuid.uuid4()}))).scalars()}
    return [_grant_view(r, names, users) for r in rows]


@router.get("/grants")
def list_grants(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = (
        db.execute(
            select(AiContentGrant)
            .where(AiContentGrant.tenant_id == principal.tenant_id)
            .order_by(AiContentGrant.granted_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    )
    return {"items": _grants_payload(db, list(rows))}


class NewGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: uuid.UUID
    reason: str = Field(min_length=8, max_length=500)
    days: int | None = Field(default=None, ge=1, le=365)


@router.post("/grants", status_code=201)
def create_grant(
    body: NewGrant,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from datetime import timedelta

    user = db.get(User, body.user_id)
    if user is None or user.tenant_id != principal.tenant_id or user.is_service or user.disabled:
        raise ApiError(404, "not_found", "usuário não encontrado")
    now = utc_now()
    row = AiContentGrant(
        tenant_id=principal.tenant_id,
        user_id=user.id,
        reason=body.reason.strip(),
        granted_by=principal.user.id,
        granted_at=now,
        expires_at=now + timedelta(days=body.days) if body.days else None,
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        action="ai_content.grant",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="user",
        target_id=str(user.id),
        ip=client_ip(request),
        detail={"grant_id": str(row.id), "reason": row.reason, "days": body.days, "self": user.id == principal.user.id},
    )
    db.commit()
    return _grants_payload(db, [row])[0]


@router.post("/grants/{grant_id}/revoke")
def revoke_grant(
    grant_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = db.get(AiContentGrant, grant_id)
    if row is None or row.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "concessão não encontrada")
    if row.revoked_at is None:
        row.revoked_at, row.revoked_by = utc_now(), principal.user.id
        audit.record(
            db,
            action="ai_content.revoke",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="user",
            target_id=str(row.user_id),
            ip=client_ip(request),
            detail={"grant_id": str(row.id)},
        )
        db.commit()
    return _grants_payload(db, [row])[0]


@router.get("/accesses")
def list_accesses(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(AiContentAccess)
            .where(AiContentAccess.tenant_id == principal.tenant_id)
            .order_by(AiContentAccess.created_at.desc())
            .limit(500)
        )
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, {r.user_id for r in rows if r.user_id})
    return {
        "items": [
            {
                "id": str(r.id),
                "user": _person(names, r.user_id),
                "scope": r.scope,
                "session_key": r.session_key,
                "query": r.query,
                "justification": r.justification,
                "created_at": iso(r.created_at),
                "expires_at": iso(r.expires_at),
            }
            for r in rows
        ]
    }


# ----------------------------------------------------------------------------- retenção, titular, política


def _settings_view(db: Session, principal: Principal) -> dict[str, Any]:
    row = db.get(AiConversationSettings, principal.tenant_id)
    return {
        "retention_days": int(row.retention_days) if row else conv.RETENTION_DEFAULT,
        "min_days": conv.RETENTION_MIN,
        "max_days": conv.RETENTION_MAX,
        "updated_at": iso(row.updated_at) if row else None,
        "can_view_content": conv.has_grant(db, principal),
    }


@router.get("/settings")
def get_settings_(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return _settings_view(db, principal)


class SettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    retention_days: int = Field(ge=conv.RETENTION_MIN, le=conv.RETENTION_MAX)


@router.patch("/settings")
def patch_settings(
    body: SettingsPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conv.set_retention(db, principal, body.retention_days, client_ip(request))
    db.commit()
    return _settings_view(db, principal)


def _job_view(j: AiContentJob, names: dict[str, str]) -> dict[str, Any]:
    return {
        "id": str(j.id),
        "kind": j.kind,
        "subject": j.subject or "",
        "retention_days": j.retention_days,
        "reason": j.reason,
        "state": j.state,
        "requested_by": _person(names, j.requested_by),
        "requested_at": iso(j.requested_at),
        "executed_at": iso(j.executed_at) if j.executed_at else None,
    }


@router.get("/erasures")
def list_erasures(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(AiContentJob)
            .where(AiContentJob.tenant_id == principal.tenant_id)
            .order_by(AiContentJob.requested_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, {r.requested_by for r in rows if r.requested_by})
    return {"items": [_job_view(r, names) for r in rows]}


class Erasure(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=254)
    reason: str = Field(min_length=8, max_length=500)


@router.post("/erasures", status_code=201)
def create_erasure(
    body: Erasure,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    job = conv.request_erasure(db, principal, body.subject, body.reason, client_ip(request))
    db.commit()
    return _job_view(job, user_names(db, principal.tenant_id, {principal.user.id}))


@router.get("/capture")
def get_capture(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """``governance.conversation_capture`` da política vigente (a seção do agente) e as reduções por grupo
    (``conversation_capture_groups``), com o modo efetivo de cada grupo de dispositivos."""
    row = current_app_control(db, principal.tenant_id)
    try:
        section, groups, is_default = acp.section_of(row.document if row is not None else None)
    except acp.CaptureError as exc:
        raise ApiError(409, "invalid_policy", f"{exc.path}: {exc.message}") from exc
    names = [g for (g,) in db.execute(select(DeviceGroup.name).where(DeviceGroup.tenant_id == principal.tenant_id))]
    return {
        "rev": row.rev if row is not None else None,
        "section": section,
        "group_overrides": groups,
        "is_default": is_default,
        "groups": [{"group": g, "mode": acp.group_mode(section, groups, {g})} for g in sorted(names)],
        # em quantos hosts esta escolha vale de fato (o agente antigo do Windows captura no padrão)
        **ai_capture_rollout.rollout(db, principal.tenant_id, row),
    }
