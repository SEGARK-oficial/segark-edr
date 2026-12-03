"""Intelligence sharing with SEGARK (contract K7; docs/features/intel-sharing.md).

* ``GET /api/intel/terms``: the current terms (versioned text and the levels);
* ``GET /api/intel/sharing``: the tenant's consent and the exporter's state (analysts read);
* ``PUT /api/intel/sharing`` ``{"level": 1..3, "terms_version"}``: accept or change the level (admin; the
  installation must be configured: ``OPENEDR_INTEL_*``);
* ``DELETE /api/intel/sharing``: revoke (admin): level 0 at once, unsent batches discarded, erasure asked
  to the intel now and retried by the exporter until it answers;
* ``POST /api/intel/submissions`` ``{"alert_id"}``: level 3, send that alert's file for analysis (responder;
  only a file already on the platform); ``GET /api/intel/submissions?alert_id=``.

Every change is audited (``intel.sharing_accept``, ``intel.sharing_revoke``, ``intel.submission``).
"""

import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit, licensing
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.intel import samples, sharing, terms
from openedr.models import Alert, IntelSubmission
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso


def _settings() -> Settings:
    """The settings with the license pasted in the console as the intel token when the environment sets none."""
    return licensing.intel_settings(get_settings())


router = APIRouter(prefix="/api/intel", tags=["intel"])
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SharingBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    level: int = Field(ge=1, le=3)
    terms_version: str = Field(min_length=1, max_length=32)


class SubmissionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: uuid.UUID


@router.get("/terms")
def get_terms(_: Principal = Depends(require_role("viewer"))) -> dict[str, Any]:
    return terms.terms_view()


@router.get("/sharing")
def get_sharing(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return sharing.view(db, principal.tenant_id, _settings())


@router.put("/sharing")
def put_sharing(
    body: SharingBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = _settings()
    missing = s.intel_missing()
    if missing:
        raise ApiError(
            409, "intel_not_configured", "this installation is not configured to share: " + ", ".join(missing)
        )
    try:
        sharing.accept(db, principal.tenant_id, principal.user.id, body.level, body.terms_version, client_ip(request))
    except LookupError as exc:
        raise ApiError(409, "terms_outdated", f"accept the current terms ({terms.CURRENT_VERSION})") from exc
    except sharing.ErasurePending as exc:
        raise ApiError(409, "erasure_pending", "the previous revocation's erasure has not finished yet") from exc
    db.commit()
    return sharing.view(db, principal.tenant_id, s)


@router.delete("/sharing")
async def delete_sharing(
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = _settings()

    def _revoke() -> None:
        try:
            sharing.revoke(db, principal.tenant_id, principal.user.id, client_ip(request))
        except LookupError as exc:
            raise ApiError(409, "not_sharing", "sharing is not active") from exc
        db.commit()

    await run_in_threadpool(_revoke)
    if not s.intel_missing():
        # Ask for the erasure now (bounded by the client timeout); the exporter retries if this fails.
        from openedr.intel.exporter import Exporter

        await run_in_threadpool(Exporter(s).erase, principal.tenant_id)
    db.expire_all()
    return await run_in_threadpool(sharing.view, db, principal.tenant_id, s)


def _submission_view(sub: IntelSubmission) -> dict[str, Any]:
    return {
        "id": str(sub.id),
        "alert_id": str(sub.alert_id) if sub.alert_id else None,
        "sha256": sub.sha256,
        "state": sub.state,
        "error": sub.error,
        "requested_at": iso(sub.requested_at),
    }


@router.post("/submissions", status_code=201)
def create_submission(
    body: SubmissionBody,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = _settings()
    tid = principal.tenant_id
    if s.intel_missing() or sharing.tenant_level(db, tid) < 3:
        raise ApiError(409, "level_required", "sending for analysis needs sharing level 3")
    alert = db.get(Alert, body.alert_id)
    if alert is None or alert.tenant_id != tid:
        raise ApiError(404, "not_found", "alert not found")
    sha = str((alert.summary or {}).get("sha256") or "").lower()
    if not SHA256_RE.match(sha):
        raise ApiError(409, "no_file", "this alert names no file hash")
    existing = db.execute(
        select(IntelSubmission).where(IntelSubmission.tenant_id == tid, IntelSubmission.sha256 == sha)
    ).scalar_one_or_none()
    if existing is not None and existing.state in ("queued", "sent"):
        return _submission_view(existing)
    transfer = samples.transfer_for(db, alert, sha, s.intel_max_sample_bytes)
    if transfer is None:
        raise ApiError(
            409,
            "file_not_on_platform",
            "collect the file from this alert's device first (Upload file or from the quarantine), after the alert: "
            "only files already on the platform go",
        )
    got = samples.read(transfer, s.intel_max_sample_bytes)
    if got is None:
        raise ApiError(409, "type_not_accepted", "only ELF, shell, Python, PHP and JAR files up to 32 MiB are sent")
    sub = existing or IntelSubmission(tenant_id=tid, sha256=sha)
    sub.alert_id, sub.file_transfer_id, sub.requested_by = alert.id, transfer.id, principal.user.id
    sub.state, sub.error, sub.export_id = "queued", None, None
    if existing is None:
        db.add(sub)
    db.flush()
    audit.record(
        db,
        action="intel.submission",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tid,
        target_type="alert",
        target_id=str(alert.id),
        ip=client_ip(request),
        detail={"sha256": sha, "file_type": got[1], "size": len(got[0])},
    )
    db.commit()
    return _submission_view(sub)


@router.get("/submissions")
def list_submissions(
    alert_id: uuid.UUID | None = Query(default=None),
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(IntelSubmission).where(IntelSubmission.tenant_id == principal.tenant_id)
    if alert_id is not None:
        alert = db.get(Alert, alert_id)
        if alert is None or alert.tenant_id != principal.tenant_id:
            return {"items": [], "level": sharing.tenant_level(db, principal.tenant_id)}
        sha = str((alert.summary or {}).get("sha256") or "")
        stmt = stmt.where(IntelSubmission.sha256 == sha)
    rows = db.execute(stmt.order_by(IntelSubmission.requested_at.desc()).limit(100)).scalars()
    return {"items": [_submission_view(r) for r in rows], "level": sharing.tenant_level(db, principal.tenant_id)}
