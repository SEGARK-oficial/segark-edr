"""Confiança no exec na console (fase 4B; ``openedr/exec_trust.py``; contrato do agente ``confianca-exec.md``).

Leitura: analista. Propor o perfil estrito e pedir exceção: analista. Aprovar (publica uma nova revisão assinada),
recusar e revogar: administrador. Quem pede nunca aprova (quatro olhos, ``require_independent_approver``).

* ``GET /api/ai/exec-trust/overview``: a política vigente (perfil e exceções), a entrega por host (quem recebe a v3 e
  quem fica com a cobertura reduzida) e as contagens de pendências;
* ``GET /api/ai/exec-trust/learned``: o conjunto aprendido dobrado por sujeito, com a proposta e a divergência;
* ``GET|POST /api/ai/exec-trust/proposals``, ``GET /proposals/{id}``, ``POST /proposals/{id}/approve|reject``;
* ``GET|POST /api/ai/exec-trust/exceptions``, ``POST /exceptions/{id}/approve|reject|cancel|revoke``;
* ``GET /api/ai/exec-trust/enforcement``: contenção × prevenção por host.

Data lake fora do ar: ``available: false``, nunca erro.
"""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import ai_governance as gov
from openedr import exec_trust as et
from openedr.api.people import user_names
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import ExecTrustException, ExecTrustProposal
from openedr.timeutil import utc_now

router = APIRouter(prefix="/api/ai/exec-trust", tags=["exec-trust"])


def _device_filter(db: Session, principal: Principal, device_id: uuid.UUID | None) -> str | None:
    if device_id is None:
        return None
    return str(tenant_device(db, principal, device_id).id)


def _lake_or(default: dict[str, Any], fn: Any) -> dict[str, Any]:
    try:
        return fn()
    except ApiError as exc:
        if exc.status != 503:
            raise
        return default


# ----------------------------------------------------------------------------- visão geral


@router.get("/overview")
def overview(principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)) -> dict[str, Any]:
    row = gov.current_policy(db, principal.tenant_id)
    names = user_names(db, principal.tenant_id, [row.created_by] if row else [])
    view = gov.policy_view(row, names)
    delivery = gov.delivery_view(db, principal.tenant_id, row.document if row else None)
    hosts = [
        {
            "device_id": d["device_id"],
            "hostname": d["hostname"],
            "os": d["os"],
            "versions": d["announcement"]["app_control_versions"],
            "delivers": d["delivers"],
            "exec_trust": d["exec_trust"],
            "dropped_rules": d["dropped_rules"],
            "state": d["state"],
            "app_control_native": d["app_control_native"],
        }
        for d in delivery
    ]
    pending_exceptions = db.execute(
        select(ExecTrustException.id).where(
            ExecTrustException.tenant_id == principal.tenant_id, ExecTrustException.status == "pending"
        )
    ).all()
    pending_proposals = db.execute(
        select(ExecTrustProposal.id).where(
            ExecTrustProposal.tenant_id == principal.tenant_id, ExecTrustProposal.status == "pending"
        )
    ).all()
    return {
        "policy": None
        if view is None
        else {
            "rev": view["rev"],
            "version": view["version"],
            "valid": view["valid"],
            "created_at": view["created_at"],
            "created_by": view["created_by"],
            "exec_trust": view["exec_trust"],
        },
        "hosts": hosts,
        "coverage": {
            "v3": sum(1 for h in hosts if h["exec_trust"] == "applies"),
            "reduced": sum(1 for h in hosts if h["exec_trust"] == "not_applicable"),
            "total": len(hosts),
        },
        "pending": {"exceptions": len(pending_exceptions), "proposals": len(pending_proposals)},
        "limits": {"default_days": et.DEFAULT_EXCEPTION_DAYS, "max_days": et.MAX_EXCEPTION_DAYS},
    }


# ----------------------------------------------------------------------------- aprendizado


@router.get("/learned")
def learned(
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)

    def run() -> dict[str, Any]:
        rows, truncated = et.learned_rows(str(principal.tenant_id), device)
        subjects = et.aggregate(rows)
        hosts = et.hostnames(db, principal.tenant_id, {r["device_id"] for r in rows})
        return {
            "available": True,
            "truncated": truncated,
            "items": subjects,
            "devices": [{"device_id": k, "hostname": v} for k, v in sorted(hosts.items(), key=lambda kv: kv[1])],
            "divergent": sum(1 for s in subjects if s["divergent"]),
        }

    return _lake_or({"available": False, "truncated": False, "items": [], "devices": [], "divergent": 0}, run)


class ProposalCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)
    include_weak: bool = True
    comment: str | None = Field(default=None, max_length=500)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str | None = Field(default=None, max_length=500)


class ProposalApprove(Decision):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


def _proposal(db: Session, principal: Principal, pid: uuid.UUID) -> ExecTrustProposal:
    row = db.get(ExecTrustProposal, pid)
    if row is None or row.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "proposal not found")
    return row


def _current_rev(db: Session, principal: Principal) -> str | None:
    row = gov.current_policy(db, principal.tenant_id)
    return row.rev if row else None


@router.get("/proposals")
def list_proposals(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(ExecTrustProposal)
            .where(ExecTrustProposal.tenant_id == principal.tenant_id)
            .order_by(ExecTrustProposal.sequence.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, [u for r in rows for u in (r.created_by, r.decided_by)])
    rev = _current_rev(db, principal)
    return {"items": [et.proposal_view(r, names, rev) for r in rows], "current_rev": rev}


@router.post("/proposals", status_code=201)
def create_proposal(
    body: ProposalCreate,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    wanted = {str(tenant_device(db, principal, d).id) for d in body.device_ids} if body.device_ids else None
    try:
        rows, truncated = et.learned_rows(str(principal.tenant_id))
    except ApiError as exc:
        if exc.status == 503:
            raise ApiError(503, "datalake_unavailable", "the learned set is in the data lake, which is down") from exc
        raise
    if wanted is not None:
        rows = [r for r in rows if r["device_id"] in wanted]
    if not rows:
        raise ApiError(409, "nothing_learned", "no learned subject on the selected hosts")
    subjects = et.aggregate(rows)
    source = {
        "devices": sorted({r["device_id"] for r in rows}),
        "subjects": len(subjects),
        "truncated": truncated,
        "include_weak": body.include_weak,
        "divergent": sum(1 for s in subjects if s["divergent"]),
    }
    row = et.create_proposal(
        db,
        principal,
        subjects,
        include_weak=body.include_weak,
        comment=body.comment,
        source=source,
        ip=client_ip(request),
    )
    db.commit()
    names = user_names(db, principal.tenant_id, [row.created_by])
    return et.proposal_view(row, names, _current_rev(db, principal), full=True)


@router.get("/proposals/{pid}")
def get_proposal(
    pid: uuid.UUID, principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    row = _proposal(db, principal, pid)
    names = user_names(db, principal.tenant_id, [row.created_by, row.decided_by])
    out = et.proposal_view(row, names, _current_rev(db, principal), full=True)
    out["can_approve"] = principal.has_role("admin") and row.status == "pending" and row.created_by != principal.user.id
    return out


@router.post("/proposals/{pid}/approve")
def approve_proposal(
    pid: uuid.UUID,
    body: ProposalApprove,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _proposal(db, principal, pid)
    policy_row = et.approve_proposal(db, principal, row, body.digest, body.note, client_ip(request))
    db.commit()
    names = user_names(db, principal.tenant_id, [row.created_by, row.decided_by])
    return {**et.proposal_view(row, names, policy_row.rev, full=True), "published_rev": policy_row.rev}


@router.post("/proposals/{pid}/reject")
def reject_proposal(
    pid: uuid.UUID,
    body: Decision,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _proposal(db, principal, pid)
    if not principal.has_role("admin") and row.created_by != principal.user.id:
        raise ApiError(403, "forbidden", "only an administrator or the proposer rejects a proposal")
    et.reject_proposal(db, principal, row, body.note, client_ip(request))
    db.commit()
    names = user_names(db, principal.tenant_id, [row.created_by, row.decided_by])
    return et.proposal_view(row, names, _current_rev(db, principal))


# ----------------------------------------------------------------------------- exceções


_SHA = r"^[0-9a-f]{64}$"


class ExceptionMatch(BaseModel):
    """Os seletores de uma exceção (§5): pelo menos um; o esquema estrito do agente confere o resto."""

    model_config = ConfigDict(extra="forbid")
    sha256: str | None = Field(default=None, pattern=_SHA)
    script_sha256: str | None = Field(default=None, pattern=_SHA)
    path: str | None = Field(default=None, max_length=4096)
    path_prefix: str | None = Field(default=None, max_length=4096)
    app_id: str | None = Field(default=None, max_length=256)
    package: str | None = Field(default=None, max_length=256)
    category: str | None = Field(default=None, max_length=64)
    provenance: str | None = Field(default=None, max_length=32)


class ExceptionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    match: ExceptionMatch
    uids: list[int] | None = Field(default=None, max_length=64)
    reason: str = Field(min_length=1, max_length=256)
    ticket: str | None = Field(default=None, max_length=64)
    valid_days: int = Field(default=et.DEFAULT_EXCEPTION_DAYS, ge=1, le=et.MAX_EXCEPTION_DAYS)


def _exception(db: Session, principal: Principal, xid: uuid.UUID) -> ExecTrustException:
    row = db.get(ExecTrustException, xid)
    if row is None or row.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "exception not found")
    return row


def _exception_out(db: Session, principal: Principal, row: ExecTrustException) -> dict[str, Any]:
    names = user_names(db, principal.tenant_id, [row.requested_by, row.decided_by, row.revoked_by])
    return et.exception_view(row, names)


@router.get("/exceptions")
def list_exceptions(
    state: str | None = Query(default=None, pattern=r"^(pending|active|expired|rejected|cancelled|revoked)$"),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        db.execute(
            select(ExecTrustException)
            .where(ExecTrustException.tenant_id == principal.tenant_id)
            .order_by(ExecTrustException.sequence.desc())
            .limit(500)
        )
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, [u for r in rows for u in (r.requested_by, r.decided_by, r.revoked_by)])
    now = utc_now()
    items = [et.exception_view(r, names, now) for r in rows]
    counts: dict[str, int] = {}
    for i in items:
        counts[i["state"]] = counts.get(i["state"], 0) + 1
    if state:
        items = [i for i in items if i["state"] == state]
    return {"items": items, "counts": counts, "total": len(items)}


@router.post("/exceptions", status_code=201)
def request_exception(
    body: ExceptionRequest,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.uids is not None and any(not 0 <= u < 2**32 for u in body.uids):
        raise ApiError(422, "invalid_scope", "UIDs are 0 to 4294967295")
    row = et.request_exception(
        db,
        principal,
        match=body.match.model_dump(exclude_none=True),
        uids=body.uids,
        reason=body.reason,
        ticket=body.ticket,
        valid_days=body.valid_days,
        ip=client_ip(request),
    )
    db.commit()
    return _exception_out(db, principal, row)


@router.post("/exceptions/{xid}/approve")
def approve_exception(
    xid: uuid.UUID,
    body: Decision,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _exception(db, principal, xid)
    et.approve_exception(db, principal, row, body.note, client_ip(request))
    db.commit()
    return _exception_out(db, principal, row)


@router.post("/exceptions/{xid}/reject")
def reject_exception(
    xid: uuid.UUID,
    body: Decision,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _exception(db, principal, xid)
    et.reject_exception(db, principal, row, body.note, client_ip(request))
    db.commit()
    return _exception_out(db, principal, row)


@router.post("/exceptions/{xid}/cancel")
def cancel_exception(
    xid: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _exception(db, principal, xid)
    et.cancel_exception(db, principal, row, client_ip(request))
    db.commit()
    return _exception_out(db, principal, row)


@router.post("/exceptions/{xid}/revoke")
def revoke_exception(
    xid: uuid.UUID,
    body: Decision,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _exception(db, principal, xid)
    et.revoke_exception(db, principal, row, body.note, client_ip(request))
    db.commit()
    return _exception_out(db, principal, row)


# ----------------------------------------------------------------------------- contenção × prevenção


@router.get("/enforcement")
def enforcement(
    days: int = Query(default=7, ge=1, le=90),
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = _device_filter(db, principal, device_id)

    def run() -> dict[str, Any]:
        items = et.enforcement_summary(db, principal.tenant_id, days, device)
        totals = {
            k: sum(i[k] for i in items)
            for k in (
                "prevention",
                "containment",
                "observation",
                "containment_refused",
                "strict_profile",
                "exception_allowed",
                "mismatched",
            )
        }
        return {"available": True, "days": days, "items": items, "totals": totals}

    return _lake_or({"available": False, "days": days, "items": [], "totals": None}, run)
