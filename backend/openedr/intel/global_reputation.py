"""The global (cross-customer) verdicts on the agent's reputation path, without ever waiting for the intel.

Hot path (``reputation.verdicts`` for a tenant at level >= 1): one indexed read of
``intel_reputation_cache`` for the hashes nobody else had an opinion on. A fresh ``known`` row answers
(``source=intel``); a miss or an expired row is marked ``pending`` in a SAVEPOINT (a failure there is
swallowed: the answer stays ``unknown``). The exporter fetches pending hashes from the intel off the hot
path and writes the verdicts back. Fail open: intel down, slow, misconfigured or refusing = ``unknown``.

Only condemnations are used here, and none of them ever blocks (security review A3, 05/11/2026): the agent
gets an UNCLASSIFIED score (30-69: neither the malware/PUA bands that block nor the >= 70 that silence).
* ``known`` (malware/PUA a SEGARK analyst approved): an ALERT on the platform (``intel_reputation_alert``, one per
  device and hash), never a block;
* ``suspicious`` (a condemnation pending SEGARK review): informative only (the lookup's name and the console);
* ``clean`` never silences a local detection (a score >= 70 would blind the engine on the strength of other
  customers' analysts); it stays informative for the console.

SEGARK Labs phase 1 (``segark-labs`` ``docs/contratos/fase1.md``):

* C6, retrospective correlation: when a hash's row BECOMES ``known`` (malware/PUA; it was not ``known`` before),
  ``store`` stamps ``retro_pending_at``; the exporter then looks, in every tenant that shares, for the devices that
  already saw the hash (alerts, and the data lake's AV events, detections and executions within its retention) and
  opens the same ``intel.global_reputation`` alert on each, marked ``retrospective`` with the first observation (one
  per device and hash: an alert the lookup already raised is not repeated). The data lake down keeps it pending.
* ``watch``: a sample's hash is fetched again whenever its verdict expires, until ``watch_until``, so a late Labs
  verdict reaches the platform even when no agent looks the hash up again.
"""

import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from openedr.models import Device, IntelReputationCache, IntelSharing
from openedr.timeutil import to_utc, utc_now

log = logging.getLogger("openedr.intel.reputation")
# Unclassified band (30-69): informative for the engine, never a block nor a silence (A3).
KNOWN_SCORE = 40
SUSPICIOUS_SCORE = 50
MAX_PENDING_PER_REQUEST = 100


def tenant_shares(db: Session, tenant_id: uuid.UUID) -> bool:
    """Level >= 1 and not revoked. A database error here fails open (no global lookup)."""
    try:
        with db.begin_nested():
            level, revoked, accepted = db.execute(
                select(IntelSharing.level, IntelSharing.revoked_at, IntelSharing.accepted_at).where(
                    IntelSharing.tenant_id == tenant_id
                )
            ).one_or_none() or (0, None, None)
    except SQLAlchemyError:
        log.warning("intel sharing level unreadable; global reputation skipped")
        return False
    return bool(level >= 1 and revoked is None and accepted is not None)


def lookup(db: Session, hashes: list[str]) -> dict[str, IntelReputationCache]:
    """Fresh global condemnations among ``hashes``; marks the misses pending (never raises)."""
    if not hashes:
        return {}
    now = utc_now()
    try:
        with db.begin_nested():
            rows = {
                r.sha256: r
                for r in db.execute(
                    select(IntelReputationCache).where(IntelReputationCache.sha256.in_(hashes))
                ).scalars()
            }
            stale = [
                h
                for h in hashes
                if h not in rows
                or rows[h].state != "ok"
                or rows[h].expires_at is None
                or to_utc(rows[h].expires_at) <= now
            ][:MAX_PENDING_PER_REQUEST]
            if stale:
                stmt = insert(IntelReputationCache).values(
                    [{"sha256": h, "state": "pending", "requested_at": now, "attempts": 0} for h in stale]
                )
                # An expired verdict goes back to pending; a pending/error row keeps its own retry clock.
                stmt = stmt.on_conflict_do_update(
                    index_elements=["sha256"],
                    set_={"state": "pending", "requested_at": now},
                    where=(IntelReputationCache.state == "ok") & (IntelReputationCache.expires_at <= now),
                )
                db.execute(stmt)
    except SQLAlchemyError:
        log.warning("intel reputation cache unavailable; answering without it")
        return {}
    return {
        h: r
        for h, r in rows.items()
        if r.state == "ok"
        and ((r.status == "known" and r.category in ("malware", "pua")) or r.status == "suspicious")
        and r.expires_at is not None
        and to_utc(r.expires_at) > now
    }


def score_of(row: IntelReputationCache) -> int:
    """Never a malware/PUA score (0-29, the engine would block) nor >= 70 (it would silence): A3."""
    return KNOWN_SCORE if row.status == "known" else SUSPICIOUS_SCORE


def due(db: Session, limit: int) -> list[str]:
    """Hashes the exporter should fetch now: pending, or errors whose backoff ran out."""
    now = utc_now()
    return list(
        db.execute(
            select(IntelReputationCache.sha256)
            .where(
                or_(
                    IntelReputationCache.state == "pending",
                    (IntelReputationCache.state == "error") & (IntelReputationCache.requested_at <= now),
                    # a watched sample hash whose verdict expired: asked again (a late Labs verdict, C6)
                    (IntelReputationCache.state == "ok")
                    & (IntelReputationCache.watch_until > now)
                    & (IntelReputationCache.expires_at <= now),
                )
            )
            .order_by(IntelReputationCache.requested_at)
            .limit(limit)
        ).scalars()
    )


def condemned(row: IntelReputationCache) -> bool:
    return row.status == "known" and row.category in ("malware", "pua")


def store(db: Session, sha256: str, answer: dict[str, Any] | None, ttl_s: int, error: bool = False) -> bool:
    """Write the intel's answer. True when the hash just BECAME a global condemnation (C6: ``retro_pending_at``)."""
    row = db.get(IntelReputationCache, sha256)
    if row is None:
        return False
    now = utc_now()
    if error or answer is None:
        row.attempts += 1
        row.state = "error"
        # Back off: 1, 2, 4 ... up to 6 h before asking again (the answer meanwhile is unknown).
        row.requested_at = now + timedelta(seconds=min(6 * 3600, 60 * 2 ** min(row.attempts, 9)))
        return False
    was = condemned(row)
    status = str(answer.get("status") or "unknown")
    category = str(answer.get("category") or "unknown")
    name = answer.get("name")
    ttl = answer.get("ttl")
    life = min(ttl_s, int(ttl)) if isinstance(ttl, int) and ttl > 0 else ttl_s
    row.state, row.attempts = "ok", 0
    row.status = status if status in ("known", "suspicious", "clean", "unknown") else "unknown"
    row.category = category if category in ("malware", "pua", "clean", "unknown") else "unknown"
    row.name = str(name)[:200] if isinstance(name, str) and name.isprintable() else None
    row.fetched_at, row.expires_at = now, now + timedelta(seconds=life)
    became = condemned(row) and not was
    if became:
        row.retro_pending_at = row.retro_pending_at or now
    elif not condemned(row):
        row.retro_pending_at = None  # no longer condemned before the correlation ran: nothing to open
    return became


def purge_expired(db: Session, older_than_days: int = 7) -> int:
    now = utc_now()
    cut = now - timedelta(days=older_than_days)
    rows = (
        db.execute(
            select(IntelReputationCache)
            .where(
                IntelReputationCache.state == "ok",
                IntelReputationCache.expires_at < cut,
                IntelReputationCache.retro_pending_at.is_(None),
                or_(IntelReputationCache.watch_until.is_(None), IntelReputationCache.watch_until <= now),
            )
            .limit(5000)
        )
        .scalars()
        .all()
    )
    for r in rows:
        db.delete(r)
    return len(rows)


def watch(db: Session, sha256: str, days: int) -> None:
    """Keep asking the intel about a sample's hash for ``days`` (a new row starts pending: fetched next cycle)."""
    if days <= 0:
        return
    now = utc_now()
    until = now + timedelta(days=days)
    stmt = insert(IntelReputationCache).values(
        sha256=sha256, state="pending", requested_at=now, attempts=0, watch_until=until
    )
    db.execute(
        stmt.on_conflict_do_update(
            index_elements=["sha256"],
            set_={"watch_until": func.greatest(func.coalesce(IntelReputationCache.watch_until, until), until)},
        )
    )


def retro_due(db: Session, limit: int) -> list[str]:
    """Hashes whose C6 correlation is still to run, oldest first."""
    return list(
        db.execute(
            select(IntelReputationCache.sha256)
            .where(IntelReputationCache.retro_pending_at.is_not(None))
            .order_by(IntelReputationCache.retro_pending_at)
            .limit(limit)
        ).scalars()
    )


def correlate(db: Session, tenant_id: uuid.UUID, row: IntelReputationCache, max_devices: int) -> int:
    """C6 for one tenant: the retrospective ``intel.global_reputation`` alert on every device of the tenant that saw
    ``row.sha256`` before (first observation in the alert). Returns how many alerts were opened (an existing one is
    kept as it is). Raises ``ApiError`` when the data lake is down (the caller keeps the hash pending)."""
    return correlate_hash(db, tenant_id, row.sha256, row.category, row.name, max_devices)


def correlate_hash(
    db: Session,
    tenant_id: uuid.UUID,
    sha256: str,
    category: str | None,
    name: str | None,
    max_devices: int,
    origin: str = "intel",
) -> int:
    """:func:`correlate` for any condemnation source: the K7 cache, or an entry of the SEGARK global feed (phase 2,
    ``openedr.intel.feed.correlate_pending``)."""
    from openedr import alerts
    from openedr.intel import records

    first, _ = records.observations(db, tenant_id, sha256, max_devices)
    ids: dict[uuid.UUID, Any] = {}
    for key, seen in sorted(first.items(), key=lambda kv: kv[1]):
        try:
            ids[uuid.UUID(key)] = seen
        except ValueError:
            continue
        if len(ids) >= max_devices:
            break
    if not ids:
        return 0
    opened = 0
    devices = db.execute(
        select(Device).where(Device.tenant_id == tenant_id, Device.id.in_(ids), Device.deleted_at.is_(None))
    ).scalars()
    for device in devices:
        opened += int(
            alerts.intel_reputation_alert(
                db, device, sha256, category, name, first_observed=ids[device.id], origin=origin
            )
        )
    return opened
