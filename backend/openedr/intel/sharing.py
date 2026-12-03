"""The tenant's consent: accept, change level, revoke (contract K7). Every change is audited
(``intel.sharing_accept``, ``intel.sharing_revoke``, ``intel.erasure``) in the caller's transaction."""

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from openedr import audit
from openedr.intel import terms
from openedr.models import IntelExport, IntelSharing, IntelSubmission, User
from openedr.settings import Settings
from openedr.timeutil import iso, utc_now


class ErasurePending(Exception):
    """A revocation's erasure at the intel has not finished yet."""


def row(db: Session, tenant_id: uuid.UUID, *, lock: bool = False) -> IntelSharing | None:
    stmt = select(IntelSharing).where(IntelSharing.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    return db.execute(stmt).scalar_one_or_none()


def active_level(sharing: IntelSharing | None) -> int:
    if sharing is None or sharing.revoked_at is not None or sharing.accepted_at is None:
        return 0
    return int(sharing.level)


def tenant_level(db: Session, tenant_id: uuid.UUID) -> int:
    return active_level(row(db, tenant_id))


def accept(
    db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID, level: int, terms_version: str, ip: str | None
) -> IntelSharing:
    """Accept the terms at ``level`` (1..3), or change the level of an active consent. Each call is a new
    declaration (new ``accepted_at``), which the next batch carries to the intel."""
    if level not in (1, 2, 3):
        raise ValueError("level must be 1, 2 or 3 (revoke to turn sharing off)")
    if terms_version != terms.CURRENT_VERSION:
        raise LookupError(terms.CURRENT_VERSION)
    now = utc_now()
    s = row(db, tenant_id, lock=True)
    previous = active_level(s)
    if s is not None and s.erasure_state in ("pending", "failed"):
        # The intel must erase the old data before a new consent is declared (its tombstone refuses any
        # consent older than the erasure).
        raise ErasurePending()
    if s is None:
        s = IntelSharing(tenant_id=tenant_id, erasure_state="none")
        db.add(s)
    if s.revoked_at is not None:
        # A new consent after a revocation starts over: nothing from before it is exported again.
        s.export_cursor = now
    # (First consent: export_cursor stays None and the collector starts LOOKBACK_DAYS back.)
    s.level, s.terms_version, s.accepted_by, s.accepted_at = level, terms_version, user_id, now
    s.revoked_at = s.revoked_by = None
    s.updated_at = now
    if level < 2:
        _discard(db, tenant_id, samples_only=True, reason="nível reduzido")
    if level < 3:
        db.execute(
            update(IntelSubmission)
            .where(IntelSubmission.tenant_id == tenant_id, IntelSubmission.state == "queued")
            .values(state="discarded", error="nível reduzido")
        )
    audit.record(
        db,
        action="intel.sharing_accept",
        actor_type="user",
        actor_id=str(user_id),
        tenant_id=tenant_id,
        target_type="intel_sharing",
        target_id=str(tenant_id),
        ip=ip,
        detail={"level": level, "previous_level": previous, "terms_version": terms_version},
    )
    db.flush()
    return s


def _discard(db: Session, tenant_id: uuid.UUID, *, samples_only: bool, reason: str, sent_too: bool = False) -> int:
    states = ("pending", "failed", "sent") if sent_too else ("pending", "failed")
    stmt = update(IntelExport).where(IntelExport.tenant_id == tenant_id, IntelExport.state.in_(states))
    if samples_only:
        stmt = stmt.where(IntelExport.kind == "sample")
    return db.execute(stmt.values(state="discarded", error=reason)).rowcount or 0


def revoke(db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID, ip: str | None) -> IntelSharing:
    """Level 0 now: the exporter stops (it reads the level every batch), unsent batches are discarded and
    the intel is asked to erase everything (``erasure_state=pending``, retried by the exporter)."""
    now = utc_now()
    s = row(db, tenant_id, lock=True)
    if s is None or s.revoked_at is not None or s.accepted_at is None:
        raise LookupError("nothing to revoke")
    previous = s.level
    s.level, s.revoked_at, s.revoked_by, s.updated_at = 0, now, user_id, now
    s.erasure_state, s.erasure_requested_at, s.erasure_done_at, s.erasure_error = "pending", now, None, None
    s.declared_at = None
    discarded = _discard(db, tenant_id, samples_only=False, reason="consentimento revogado", sent_too=True)
    db.execute(
        update(IntelSubmission)
        .where(IntelSubmission.tenant_id == tenant_id, IntelSubmission.state.in_(("queued", "sent", "failed")))
        .values(state="discarded", error="consentimento revogado")
    )
    audit.record(
        db,
        action="intel.sharing_revoke",
        actor_type="user",
        actor_id=str(user_id),
        tenant_id=tenant_id,
        target_type="intel_sharing",
        target_id=str(tenant_id),
        ip=ip,
        detail={"previous_level": previous, "batches_discarded": discarded},
    )
    db.flush()
    return s


def view(db: Session, tenant_id: uuid.UUID, settings: Settings) -> dict[str, Any]:
    s = row(db, tenant_id)
    missing = settings.intel_missing()
    names: dict[uuid.UUID, str] = {}
    ids = [u for u in ((s.accepted_by, s.revoked_by) if s else ()) if u]
    if ids:
        names = {u.id: u.username for u in db.execute(select(User).where(User.id.in_(ids))).scalars()}
    counts = dict(
        db.execute(
            select(IntelExport.state, func.count())
            .where(IntelExport.tenant_id == tenant_id, IntelExport.created_at > utc_now() - timedelta(days=30))
            .group_by(IntelExport.state)
        ).all()
    )
    level = active_level(s)
    return {
        "configured": not missing,
        "missing": missing,
        "level": level,
        "terms_version": s.terms_version if s else None,
        "current_terms_version": terms.CURRENT_VERSION,
        "terms_outdated": bool(level and s and s.terms_version != terms.CURRENT_VERSION),
        "accepted_by": (
            {"id": str(s.accepted_by), "username": names.get(s.accepted_by)} if s and s.accepted_by else None
        ),
        "accepted_at": iso(s.accepted_at) if s else None,
        "revoked_at": iso(s.revoked_at) if s else None,
        "revoked_by": ({"id": str(s.revoked_by), "username": names.get(s.revoked_by)} if s and s.revoked_by else None),
        "last_export_at": iso(s.last_export_at) if s else None,
        "last_export_error": s.last_export_error if s else None,
        "erasure_state": s.erasure_state if s else "none",
        "erasure_requested_at": iso(s.erasure_requested_at) if s else None,
        "erasure_done_at": iso(s.erasure_done_at) if s else None,
        "erasure_error": s.erasure_error if s else None,
        "batches_30d": {k: int(v) for k, v in counts.items()},
    }
