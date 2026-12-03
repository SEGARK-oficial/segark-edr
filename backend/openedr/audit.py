"""Append-only audit trail with SHA-256 hash chains.

Each row stores ``hash = sha256(prev_hash || canonical_json(row))``, where ``prev_hash`` is the previous
row of the same chain: one chain per tenant plus one for platform-wide events, so tenants do not
serialize on one lock (N-15). Inserts take a transaction-level advisory lock per chain, so concurrent
writers cannot fork it. ``verify_chain`` recomputes every chain; any edited or deleted row breaks its
chain from that point on. Rows written before the split (``chain_key`` NULL) form one legacy chain.

A chain alone cannot reveal that its newest rows were removed. :func:`head` gives an anchor
``<max id>:<digest of every chain's last row up to that id>``, published outside the database (the API
logs it periodically); :func:`check_anchors` recomputes the digest for an old anchor — rows up to its
id never change in an append-only trail, so any removed tail or rewritten row makes it differ.
"""

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from openedr.models import AuditEvent, User
from openedr.timeutil import iso, utc_now

GENESIS = "0" * 64
LEGACY = "legacy"  # rows written before chains were split


def chain_key(tenant_id: uuid.UUID | None) -> str:
    return str(tenant_id) if tenant_id else "platform"


def _lock_key(chain: str) -> int:
    return int.from_bytes(hashlib.sha256(f"openedr-audit:{chain}".encode()).digest()[:8], "big", signed=True)


def _canonical(fields: dict[str, Any]) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str).encode()


def _digest(prev_hash: str, fields: dict[str, Any]) -> str:
    return hashlib.sha256(prev_hash.encode() + _canonical(fields)).hexdigest()


def _fields(
    *,
    tenant_id: uuid.UUID | None,
    at: datetime,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target_type: str | None,
    target_id: str | None,
    outcome: str,
    ip: str | None,
    detail: dict[str, Any],
) -> dict[str, Any]:
    return {
        "tenant_id": str(tenant_id) if tenant_id else None,
        "at": iso(at),
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "outcome": outcome,
        "ip": ip,
        "detail": detail,
    }


def record(
    db: Session,
    *,
    action: str,
    actor_type: str,
    actor_id: str | None,
    tenant_id: uuid.UUID | None,
    outcome: str = "success",
    target_type: str | None = None,
    target_id: str | None = None,
    ip: str | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append one event inside the caller's transaction (committed with the business change).

    A ``user`` actor that is the shadow user of a service account (API v1, openedr/service_principal.py) is
    recorded as ``service_account`` with the account's id (the same id), so the trail tells automation from people.
    """
    if actor_type == "user" and actor_id:
        try:
            actor = db.get(User, uuid.UUID(actor_id))
        except ValueError:
            actor = None
        if actor is not None and actor.is_service:
            actor_type = "service_account"
            detail = {**(detail or {}), "via": "api_v1"}
    chain = chain_key(tenant_id)
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _lock_key(chain)})
    prev = db.execute(
        select(AuditEvent.hash).where(AuditEvent.chain_key == chain).order_by(AuditEvent.id.desc()).limit(1)
    ).scalar()
    prev_hash = prev or GENESIS
    at = utc_now()
    fields = _fields(
        tenant_id=tenant_id,
        at=at,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        ip=ip,
        detail=detail or {},
    )
    event = AuditEvent(
        tenant_id=tenant_id,
        at=at,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        ip=ip,
        detail=detail or {},
        prev_hash=prev_hash,
        hash=_digest(prev_hash, fields),
        chain_key=chain,
    )
    db.add(event)
    db.flush()
    return event


def verify_chain(db: Session, batch: int = 5000) -> tuple[bool, int, int | None]:
    """Return ``(ok, rows_checked, first_bad_id)`` over every chain."""
    prev: dict[str, str] = {}
    checked = 0
    last_id = 0
    while True:
        rows = (
            db.execute(select(AuditEvent).where(AuditEvent.id > last_id).order_by(AuditEvent.id).limit(batch))
            .scalars()
            .all()
        )
        if not rows:
            return True, checked, None
        for row in rows:
            chain = row.chain_key or LEGACY
            fields = _fields(
                tenant_id=row.tenant_id,
                at=row.at,
                actor_type=row.actor_type,
                actor_id=row.actor_id,
                action=row.action,
                target_type=row.target_type,
                target_id=row.target_id,
                outcome=row.outcome,
                ip=row.ip,
                detail=row.detail,
            )
            expected_prev = prev.get(chain, GENESIS)
            if row.prev_hash != expected_prev or row.hash != _digest(expected_prev, fields):
                return False, checked, row.id
            prev[chain] = row.hash
            checked += 1
            last_id = row.id


def _heads_digest(db: Session, upto: int) -> str:
    rows = db.execute(
        text(
            "SELECT DISTINCT ON (coalesce(chain_key, :legacy)) coalesce(chain_key, :legacy) AS chain, id, hash "
            "FROM audit_event WHERE id <= :upto ORDER BY coalesce(chain_key, :legacy), id DESC"
        ),
        {"legacy": LEGACY, "upto": upto},
    ).all()
    material = "\n".join(f"{chain}:{row_id}:{row_hash}" for chain, row_id, row_hash in sorted(rows))
    return hashlib.sha256(material.encode()).hexdigest()


def head(db: Session) -> tuple[int, str] | None:
    """An anchor ``(max id, digest of each chain's last row up to it)``: publish it outside the database."""
    top = db.execute(select(func.max(AuditEvent.id))).scalar()
    return (top, _heads_digest(db, top)) if top else None


def check_anchors(db: Session, anchors: list[tuple[int, str]]) -> list[int]:
    """Anchors published earlier must still match: rows up to an anchor's id never change, so a removed
    tail (in any chain) or a rewritten and re-chained history — even by the database owner with the
    trigger disabled — gives another digest. Returns the ids of the anchors that do not match."""
    return [anchor_id for anchor_id, digest in anchors if _heads_digest(db, anchor_id) != digest]


def parse_anchor(value: str) -> tuple[int, str]:
    anchor_id, _, anchor_hash = value.partition(":")
    if not anchor_id.isdigit() or len(anchor_hash) != 64:
        raise ValueError("anchor must be <id>:<64 hex sha256>")
    return int(anchor_id), anchor_hash.lower()
