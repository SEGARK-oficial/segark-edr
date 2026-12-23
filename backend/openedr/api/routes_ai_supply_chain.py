"""Cadeia de suprimentos de IA na console (governança de IA, fase 5; ``openedr/ai_supply_chain.py``).

Leitura: analista. Decisão da reavaliação: responder. Escopo, exceções e validade de um controle: administrador.

* ``GET /api/ai/supply-chain/assessments``: as reavaliações abertas pelas mudanças (sincroniza com o data lake na
  leitura; data lake fora do ar: ``sync: unavailable`` e o que já está no banco);
* ``GET /api/ai/supply-chain/assessments/{id}``: uma reavaliação e o histórico do mesmo sujeito;
* ``POST /api/ai/supply-chain/assessments/{id}/decision``: aceitar, aceitar com exceção (com validade) ou recusar;
* ``GET /api/ai/supply-chain/aibom``: a AI-BOM em CycloneDX 1.7 (``summary=1``: só o resumo);
* ``GET /api/ai/supply-chain/controls`` e ``PUT /api/ai/supply-chain/controls/{id}``: o mapeamento de controles
  (não certifica conformidade).
"""

import json
import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from openedr import ai_supply_chain as sc
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip

router = APIRouter(prefix="/api/ai/supply-chain", tags=["ai-governance"])

Status = Literal["open", "accepted", "accepted_with_exception", "rejected", "superseded"]


@router.get("/assessments")
def list_assessments(
    status: Status | None = None,
    device_id: uuid.UUID | None = None,
    subject_key: str | None = Query(default=None, max_length=600),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = str(tenant_device(db, principal, device_id).id) if device_id else None
    out = sc.assessments(
        db, principal.tenant_id, status=status, device_id=device, subject_key=subject_key, limit=limit, offset=offset
    )
    db.commit()  # a sincronização abriu avaliações e invalidou aprovações
    return out


@router.get("/assessments/{assessment_id}")
def get_assessment(
    assessment_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return sc.detail(db, principal.tenant_id, assessment_id)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["accept", "accept_with_exception", "reject"]
    note: str = Field(min_length=8, max_length=1000)
    valid_until: datetime | None = None


@router.post("/assessments/{assessment_id}/decision")
def decide_assessment(
    assessment_id: uuid.UUID,
    body: Decision,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    sc.decide(
        db,
        principal,
        assessment_id,
        decision=body.decision,
        note=body.note,
        valid_until=body.valid_until,
        ip=client_ip(request),
    )
    db.commit()
    return sc.detail(db, principal.tenant_id, assessment_id)


@router.get("/aibom")
def export_aibom(
    device_id: uuid.UUID | None = None,
    include_hostnames: bool = False,
    summary: bool = False,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Any:
    device = str(tenant_device(db, principal, device_id).id) if device_id else None
    try:
        doc = sc.aibom(db, principal.tenant_id, device_id=device, include_hostnames=include_hostnames)
    except ApiError as exc:
        if exc.status == 503:
            return {"available": False}
        raise
    if summary:
        return {"available": True, **sc.aibom_summary(doc)}
    scope = device[:8] if device else "organizacao"
    name = f"ai-bom-{scope}-{doc['metadata']['timestamp'][:10]}.cdx.json"
    return Response(
        content=json.dumps(doc, ensure_ascii=False, indent=2),
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
    )


@router.get("/controls")
def list_controls(
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return sc.controls(db, principal.tenant_id)


class ControlScope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: str | None = Field(default=None, max_length=2000)
    exceptions: str | None = Field(default=None, max_length=2000)
    owner: str | None = Field(default=None, max_length=128)
    valid_until: datetime | None = None


@router.put("/controls/{control_id}")
def put_control(
    control_id: str,
    body: ControlScope,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    out = sc.set_control(
        db,
        principal,
        control_id,
        scope=body.scope,
        exceptions=body.exceptions,
        owner=body.owner,
        valid_until=body.valid_until,
        ip=client_ip(request),
    )
    db.commit()
    return out
