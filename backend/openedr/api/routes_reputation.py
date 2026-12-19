"""File reputation (docs/features/reputation.md): the tenant's block and allow lists of file hashes and
the verdict the cloud lookup gives for a hash.

* Block entries (score 0-19): one administrator, active at once (incident response), audited; they reach
  agents in the ``av_blocklist`` chunk (devices are recompiled in the same transaction) and the lookup.
* Allow entries (score 70-100) blind the engine on every host. One administrator adds them, active at once and
  audited, as ``sha256_allow`` in an exclusions policy; when the tenant asks for a second administrator
  (``policy_settings.require_second_approval``, second_approval.py) they stay ``pending_approval`` until an
  administrator independent of the author approves them, as a risky policy publication.
* "Restaurar e permitir" on a quarantined file (``routes_terminal.allow_quarantined``, docs/features/quarentena.md)
  adds an allow entry with a scope (``tenant``, ``group``, ``device``) that also travels in the signed
  ``allowlists.sha256_allow`` of the devices it covers (``policy_allow``). It is listed, approved, edited and removed
  here like any other entry; removing it (or its expiry) takes the hash out of those policies.
* A hash has at most one live entry, so it is never in both lists, and a block entry is refused (409)
  while an exclusions policy allows the hash (``allowlists.sha256_allow``).
* Analysts and above read; administrators change. Every change is audited (``reputation.hash_*``).
* What the cloud blinded on the agents (W3.7 ``av_events`` ``silent_detection``: ``result=silent``, a
  score >= 70 or a suppression silenced an engine detection; ``result=voided``, a score >= 90 annulled
  it) never becomes an alert, but the verdict view lists it per hash and ``GET /silenced`` counts it
  for the page, from ClickHouse ``ev_av``. A data lake outage leaves ``available: false``, never an error.
"""

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit, clickhouse, reputation, second_approval
from openedr.api.paging import decode_cursor, encode_cursor, parse_time
from openedr.api.security import Principal, require_independent_approver, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import HASH_ENTRY_STATES, LIVE_HASH_STATES, Alert, Device, HashListEntry
from openedr.policy.compiler import compile_tenant
from openedr.policy.schemas import no_control
from openedr.search import Query as LakeQuery
from openedr.search import clickhouse_db
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api/reputation", tags=["reputation"])
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HISTORY_ALERTS = 50
SILENCED_ITEMS = 20
SILENCED_DAYS = 7
SILENCED_RESULTS = ("silent", "voided")


def _sha(value: str) -> str:
    v = (value or "").strip().lower()
    if not SHA256_RE.match(v):
        raise ValueError("sha256 must be 64 hexadecimal characters")
    return v


def _text(value: str | None, what: str) -> str | None:
    if value is None:
        return None
    v = value.strip()
    if v and not no_control(v):
        raise ValueError(f"{what} must not contain control characters")
    return v or None


def _future(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    v = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if v <= utc_now():
        raise ValueError("expires_at must be in the future")
    return v


def _score_ok(list_: str, score: int) -> bool:
    lo, hi = reputation.BLOCK_SCORE if list_ == "block" else reputation.ALLOW_SCORE
    return lo <= score <= hi


class EntryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sha256: str = Field(max_length=80)
    list: Literal["block", "allow"]
    score: int | None = None
    name: str | None = Field(default=None, max_length=128)
    comment: str = Field(min_length=1, max_length=256)
    expires_at: datetime | None = None

    @field_validator("sha256")
    @classmethod
    def _sha256(cls, value: str) -> str:
        return _sha(value)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        return _text(value, "name")

    @field_validator("expires_at")
    @classmethod
    def _expires(cls, value: datetime | None) -> datetime | None:
        return _future(value)

    @field_validator("comment")
    @classmethod
    def _comment(cls, value: str) -> str:
        v = _text(value, "comment")
        if not v:
            raise ValueError("comment is required (why, ticket, incident)")
        return v


class EntryPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, max_length=128)
    comment: str | None = Field(default=None, min_length=1, max_length=256)
    score: int | None = None
    expires_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        return _text(value, "name")

    @field_validator("expires_at")
    @classmethod
    def _expires(cls, value: datetime | None) -> datetime | None:
        return _future(value)

    @field_validator("comment")
    @classmethod
    def _comment(cls, value: str | None) -> str | None:
        if value is None:
            return None
        v = _text(value, "comment")
        if not v:
            raise ValueError("comment cannot be empty")
        return v


class RejectBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, max_length=1000)


# ------------------------------------------------------------------------------ helpers


def _entry(db: Session, principal: Principal, entry_id: uuid.UUID) -> HashListEntry:
    entry = db.execute(
        select(HashListEntry)
        .where(HashListEntry.id == entry_id, HashListEntry.tenant_id == principal.tenant_id)
        .with_for_update()
    ).scalar_one_or_none()
    if entry is None:
        raise ApiError(404, "not_found", "hash list entry not found")
    return entry


def _audit(
    db: Session,
    principal: Principal,
    request: Request,
    action: str,
    entry: HashListEntry,
    detail: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="hash_list_entry",
        target_id=str(entry.id),
        ip=client_ip(request),
        detail={"sha256": entry.sha256, "list": entry.list, **(detail or {})},
    )


def _view(db: Session, entry: HashListEntry, **extra: Any) -> dict[str, Any]:
    return {**reputation.entry_view(entry, reputation.entry_names(db, [entry])), **extra}


def expire_entry(db: Session, entry: HashListEntry, now: datetime) -> bool:
    """A live entry past its expiry that the maintenance loop has not swept yet. True when it was an active
    block entry: the caller recompiles the tenant before committing, or devices keep the hash in
    ``av_blocklist`` until the next compilation."""
    previous = entry.state
    entry.state, entry.removed_at, entry.updated_at = "removed", now, now
    audit.record(
        db,
        action="reputation.hash_expire",
        actor_type="system",
        actor_id="platform",
        tenant_id=entry.tenant_id,
        target_type="hash_list_entry",
        target_id=str(entry.id),
        detail={"sha256": entry.sha256, "list": entry.list, "state": previous, "expires_at": iso(entry.expires_at)},
    )
    db.flush()
    return entry.list == "block" and previous == "active"


def _require_live(entry: HashListEntry) -> None:
    if entry.state not in LIVE_HASH_STATES:
        raise ApiError(409, "invalid_state", f"entry is {entry.state}")
    if reputation.expired(entry):
        raise ApiError(409, "expired", "the entry has expired; add a new one")


_LIST_LABEL = {"block": "block list", "allow": "allow list"}


# ------------------------------------------------------------------------------ lists


@router.get("/hashes")
def list_hashes(
    list_: Literal["block", "allow"] | None = Query(default=None, alias="list"),
    state: str | None = Query(default=None),
    q: str | None = None,
    limit: int = 50,
    cursor: str | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit = max(1, min(limit, 200))
    if state is None:
        states = [*LIVE_HASH_STATES]
    else:
        states = [s.strip() for s in state.split(",") if s.strip()]
        bad = [s for s in states if s not in HASH_ENTRY_STATES]
        if bad:
            raise ApiError(400, "invalid_request", f"unknown state: {', '.join(bad)}")
    query = select(HashListEntry).where(HashListEntry.tenant_id == principal.tenant_id)
    if list_:
        query = query.where(HashListEntry.list == list_)
    if states:
        query = query.where(HashListEntry.state.in_(states))
    text_q = (q or "").strip()[:128]
    if text_q:
        pattern = "%" + text_q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        clauses = [
            HashListEntry.name.ilike(pattern, escape="\\"),
            HashListEntry.comment.ilike(pattern, escape="\\"),
        ]
        if re.fullmatch(r"[0-9a-fA-F]{4,64}", text_q):
            clauses.append(HashListEntry.sha256.startswith(text_q.lower()))
        query = query.where(or_(*clauses))
    if (after := decode_cursor(cursor, 2)) is not None:
        created = parse_time(after[0], "cursor")
        try:
            last_id = uuid.UUID(after[1])
        except ValueError as exc:
            raise ApiError(400, "invalid_cursor", "malformed cursor") from exc
        query = query.where(
            or_(
                HashListEntry.created_at < created,
                and_(HashListEntry.created_at == created, HashListEntry.id < last_id),
            )
        )
    rows = list(
        db.execute(query.order_by(HashListEntry.created_at.desc(), HashListEntry.id.desc()).limit(limit + 1)).scalars()
    )
    page = rows[:limit]
    names = reputation.entry_names(db, page)
    now = utc_now()
    next_cursor = encode_cursor(rows[limit - 1].created_at, str(rows[limit - 1].id)) if len(rows) > limit else None
    return {
        "items": [reputation.entry_view(e, names, now) for e in page],
        "next_cursor": next_cursor,
        "counts": _counts(db, principal.tenant_id, now),
    }


def _counts(db: Session, tenant_id: uuid.UUID, now: datetime) -> dict[str, int]:
    rows = db.execute(
        select(HashListEntry.list, HashListEntry.state, func.count())
        .where(
            HashListEntry.tenant_id == tenant_id,
            HashListEntry.state.in_(LIVE_HASH_STATES),
            (HashListEntry.expires_at.is_(None)) | (HashListEntry.expires_at > now),
        )
        .group_by(HashListEntry.list, HashListEntry.state)
    ).all()
    found = {(lst, st): n for lst, st, n in rows}
    return {
        "block": found.get(("block", "active"), 0),
        "allow": found.get(("allow", "active"), 0),
        "pending": found.get(("allow", "pending_approval"), 0) + found.get(("block", "pending_approval"), 0),
    }


@router.post("/hashes", status_code=201)
def create_hash(
    body: EntryCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    score = body.score if body.score is not None else reputation.DEFAULT_SCORE[body.list]
    if not _score_ok(body.list, score):
        lo, hi = reputation.BLOCK_SCORE if body.list == "block" else reputation.ALLOW_SCORE
        raise ApiError(400, "invalid_request", f"score of a {body.list} entry must be {lo}..{hi}")
    tid = principal.tenant_id
    # One writer per (tenant, hash): the partial unique index would refuse the second anyway.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"openedr-hash:{tid}:{body.sha256}"})
    now = utc_now()
    existing = reputation.live_entry(db, tid, body.sha256)
    block_left = False  # an expired active block entry removed here also leaves the devices' av_blocklist
    if existing is not None and reputation.expired(existing, now):
        block_left = expire_entry(db, existing, now)
        existing = None
    if existing is not None:
        where = _LIST_LABEL[existing.list]
        pending = " (waiting for approval)" if existing.state == "pending_approval" else ""
        raise ApiError(409, "conflict", f"the hash is already in the {where}{pending}; remove that entry first")
    if body.list == "block":
        allowing = reputation.policies_allowing(db, tid, body.sha256)
        if allowing:
            names = ", ".join(f'"{p["name"]}"' for p in allowing)
            raise ApiError(
                409,
                "allowed_by_policy",
                f"the hash is allowed by the exclusions policy {names} (allowlists.sha256_allow); a device "
                "cannot allow and block the same hash: remove it from that policy first",
            )
    wait = second_approval.required(db, tid)
    entry = HashListEntry(
        tenant_id=tid,
        sha256=body.sha256,
        list=body.list,
        score=score,
        name=body.name,
        comment=body.comment,
        state="pending_approval" if body.list == "allow" and wait else "active",
        expires_at=body.expires_at,
        created_by=principal.user.id,
        created_at=now,
        updated_at=now,
    )
    db.add(entry)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "conflict", "the hash is already in a list") from exc
    # An active allow entry is the tenant's exception to the SEGARK feed in av_blocklist (compiler.blocklist_chunk).
    changed = compile_tenant(db, tid) if entry.list == "block" or entry.state == "active" or block_left else 0
    _audit(
        db,
        principal,
        request,
        "reputation.hash_add",
        entry,
        {
            "score": score,
            "name": entry.name,
            "comment": entry.comment,
            "expires_at": iso(entry.expires_at),
            "state": entry.state,
            "devices_changed": changed,
        },
    )
    db.commit()
    return _view(db, entry, devices_changed=changed, approval_required=entry.state == "pending_approval")


@router.patch("/hashes/{entry_id}")
def patch_hash(
    entry_id: uuid.UUID,
    body: EntryPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    entry = _entry(db, principal, entry_id)
    _require_live(entry)
    if entry.state == "pending_approval" and entry.created_by != principal.user.id:
        # The approver approves what the author wrote: nobody else edits a pending entry (reject it instead).
        raise ApiError(409, "invalid_state", "only its author edits an entry waiting for approval; reject it instead")
    fields = body.model_fields_set
    wanted: dict[str, Any] = {}
    if "name" in fields and body.name != entry.name:
        wanted["name"] = body.name
    if "comment" in fields and body.comment is not None and body.comment != entry.comment:
        wanted["comment"] = body.comment
    if "score" in fields and body.score is not None and body.score != entry.score:
        if not _score_ok(entry.list, body.score):
            lo, hi = reputation.BLOCK_SCORE if entry.list == "block" else reputation.ALLOW_SCORE
            raise ApiError(400, "invalid_request", f"score of a {entry.list} entry must be {lo}..{hi}")
        wanted["score"] = body.score
    if "expires_at" in fields:
        old = to_utc(entry.expires_at) if entry.expires_at else None
        if body.expires_at != old:
            wanted["expires_at"] = body.expires_at
    if entry.list == "allow" and entry.state == "active":
        # Anything that widens an approved blind spot needs a new approval: remove and add again.
        old = to_utc(entry.expires_at) if entry.expires_at else None
        new = wanted.get("expires_at", old)
        if "score" in wanted or ("expires_at" in wanted and (new is None or (old is not None and new > old))):
            raise ApiError(
                409,
                "approval_required",
                "changing the score or extending an approved allow entry needs a second administrator: "
                "remove it and add a new entry",
            )
    if not wanted:
        return _view(db, entry, devices_changed=0)
    before = {k: iso(getattr(entry, k)) if k == "expires_at" else getattr(entry, k) for k in wanted}
    for key, value in wanted.items():
        setattr(entry, key, value)
    entry.updated_at = utc_now()
    db.flush()
    changed = 0
    if entry.list == "block" and entry.state == "active" and "name" in wanted:
        changed = compile_tenant(db, principal.tenant_id)  # the name travels in av_blocklist
    after = {k: iso(v) if k == "expires_at" else v for k, v in wanted.items()}
    _audit(
        db,
        principal,
        request,
        "reputation.hash_update",
        entry,
        {"changes": {k: [before[k], after[k]] for k in wanted}, "devices_changed": changed},
    )
    db.commit()
    return _view(db, entry, devices_changed=changed)


@router.delete("/hashes/{entry_id}")
def remove_hash(
    entry_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    entry = _entry(db, principal, entry_id)
    if entry.state not in LIVE_HASH_STATES:
        raise ApiError(409, "invalid_state", f"entry is {entry.state}")
    previous = entry.state
    now = utc_now()
    entry.state, entry.removed_by, entry.removed_at, entry.updated_at = "removed", principal.user.id, now, now
    db.flush()
    # Either list: a removed allow entry lets the SEGARK feed block the hash again.
    changed = compile_tenant(db, principal.tenant_id) if previous == "active" else 0
    _audit(db, principal, request, "reputation.hash_remove", entry, {"state": previous, "devices_changed": changed})
    db.commit()
    return _view(db, entry, devices_changed=changed)


@router.post("/hashes/{entry_id}/approve")
def approve_hash(
    entry_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    entry = _entry(db, principal, entry_id)
    if entry.state != "pending_approval":
        raise ApiError(409, "invalid_state", f"entry is {entry.state}")
    if reputation.expired(entry):
        raise ApiError(409, "expired", "the entry has expired; add a new one")
    # The same rule as a risky policy publication (sha256_allow): with the tenant's second approval on, independent
    # of the author (an entry whose author's account was deleted cannot be approved: 409 author_unknown). Off, an
    # entry still waiting from before is released by any administrator.
    if second_approval.required(db, principal.tenant_id):
        require_independent_approver(db, principal.user, entry.created_by, entry.created_at)
    now = utc_now()
    entry.state, entry.approved_by, entry.approved_at, entry.updated_at = "active", principal.user.id, now, now
    db.flush()
    changed = compile_tenant(db, principal.tenant_id)  # a block, or the tenant's exception to the SEGARK feed
    _audit(db, principal, request, "reputation.hash_approve", entry, {"score": entry.score, "devices_changed": changed})
    db.commit()
    return _view(db, entry, devices_changed=changed)


@router.post("/hashes/{entry_id}/reject")
def reject_hash(
    entry_id: uuid.UUID,
    request: Request,
    body: RejectBody | None = None,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    entry = _entry(db, principal, entry_id)
    if entry.state != "pending_approval":
        raise ApiError(409, "invalid_state", f"entry is {entry.state}")
    now = utc_now()
    entry.state, entry.rejected_by, entry.rejected_at, entry.updated_at = "rejected", principal.user.id, now, now
    reason = (body.reason or "").strip() if body is not None else ""
    entry.reject_reason = reason or None
    db.flush()
    _audit(db, principal, request, "reputation.hash_reject", entry, {"reason": entry.reject_reason})
    db.commit()
    return _view(db, entry)


# ------------------------------------------------------------------------------ verdict


def alert_history(db: Session, tenant_id: uuid.UUID, sha256: str) -> tuple[list[dict[str, Any]], int]:
    """The tenant's alerts about this file hash, newest first (``ix_alert_tenant_sha256``)."""
    sha_col = Alert.summary["sha256"].astext
    where = [Alert.tenant_id == tenant_id, sha_col != "", sha_col == sha256]
    total = db.execute(select(func.count()).select_from(Alert).where(*where)).scalar_one()
    rows = db.execute(
        select(Alert, Device.hostname)
        .join(Device, Device.id == Alert.device_id)
        .where(*where)
        .order_by(Alert.last_seen.desc(), Alert.id.desc())
        .limit(HISTORY_ALERTS)
    ).all()
    items = [
        {
            "id": str(a.id),
            "title": a.title,
            "severity": a.severity,
            "status": a.status,
            "source": a.source,
            "device_id": str(a.device_id),
            "hostname": host,
            "last_seen": iso(a.last_seen),
            "threat_source": str((a.summary or {}).get("threat_source") or ""),
            "threat_name": str((a.summary or {}).get("threat_name") or ""),
        }
        for a, host in rows
    ]
    return items, total


def _score(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _unavailable(exc: ApiError) -> bool:
    return exc.status == 503  # data lake down or busy: the rest of the answer still stands


def silenced_for_hash(db: Session, tenant_id: uuid.UUID, sha256: str) -> dict[str, Any]:
    """Engine detections of this file the cloud silenced or voided on the tenant's agents: counts per
    result and the newest ``SILENCED_ITEMS`` (``ev_av``, ``kind=silent_detection``; never alerts)."""
    q = LakeQuery(str(tenant_id))
    q.where += ["kind = 'silent_detection'", f"sha256 = {q.bind(sha256, 'String')}"]
    where, table = " AND ".join(q.where), f"{clickhouse_db()}.ev_av"
    try:
        counts = clickhouse.tenant_query(
            str(tenant_id),
            f"SELECT result, uniqExact(event_id) FROM {table} WHERE {where} GROUP BY result",  # noqa: S608
            q.params,
        ).result_rows
        rows = clickhouse.tenant_query(
            str(tenant_id),
            "SELECT observed_at, device_id, result, reputation_score, threat_name, threat_source, rule_id, "  # noqa: S608
            f"trigger, scan_type FROM {table} FINAL WHERE {where} "
            f"ORDER BY observed_at DESC, event_id DESC LIMIT {SILENCED_ITEMS}",
            q.params,
        ).result_rows
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "silent": None, "voided": None, "items": []}
    by_result = {str(result): int(n) for result, n in counts}
    hosts = _hostnames(db, tenant_id, {str(r[1]) for r in rows})
    items = [
        {
            "observed_at": iso(at.replace(tzinfo=UTC) if at.tzinfo is None else at),
            "device_id": str(device),
            "hostname": hosts.get(str(device)),
            "result": str(result),
            "reputation_score": _score(score),
            "threat_name": str(name),
            "threat_source": str(source),
            "rule_id": str(rule),
            "trigger": str(trigger),
            "scan_type": str(scan_type),
        }
        for at, device, result, score, name, source, rule, trigger, scan_type in rows
    ]
    return {
        "available": True,
        "silent": by_result.get("silent", 0),
        "voided": by_result.get("voided", 0),
        "items": items,
    }


def _hostnames(db: Session, tenant_id: uuid.UUID, ids: set[str]) -> dict[str, str]:
    wanted = []
    for value in ids:
        try:
            wanted.append(uuid.UUID(value))
        except ValueError:
            continue
    if not wanted:
        return {}
    rows = db.execute(select(Device.id, Device.hostname).where(Device.tenant_id == tenant_id, Device.id.in_(wanted)))
    return {str(i): h for i, h in rows}


@router.get("/silenced")
def silenced_summary(
    days: int = SILENCED_DAYS,
    principal: Principal = Depends(require_role("analyst")),
) -> dict[str, Any]:
    """The page's counter: engine detections the cloud silenced or voided on the tenant's agents in the
    last ``days`` (1-90), with how many files and devices."""
    days = max(1, min(days, 90))
    tid = str(principal.tenant_id)
    q = LakeQuery(tid)
    q.where += ["kind = 'silent_detection'", f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}"]
    sql = (
        "SELECT uniqExactIf(event_id, result = 'silent'), uniqExactIf(event_id, result = 'voided'), "  # noqa: S608
        "uniqExactIf(sha256, sha256 != ''), uniqExact(device_id) "
        f"FROM {clickhouse_db()}.ev_av WHERE {' AND '.join(q.where)}"
    )
    try:
        [(silent, voided, files, devices)] = clickhouse.tenant_query(tid, sql, q.params).result_rows
    except ApiError as exc:
        if not _unavailable(exc):
            raise
        return {"available": False, "days": days, "silent": None, "voided": None, "files": None, "devices": None}
    return {
        "available": True,
        "days": days,
        "silent": int(silent),
        "voided": int(voided),
        "files": int(files),
        "devices": int(devices),
    }


def current_verdict(db: Session, tenant_id: uuid.UUID, sha256: str) -> reputation.Verdict:
    s = get_settings()
    return reputation.verdicts(
        db,
        tenant_id,
        [sha256],
        fleet=s.reputation_fleet_verdicts,
        fleet_min_devices=s.reputation_fleet_min_devices,
        ttl=s.reputation_ttl_s,
        unknown_ttl=s.reputation_unknown_ttl_s,
        # The SEGARK feed as the console sees it (no device): alert only; ``feed_view`` says what prevention gives.
        feed=s.intel_feed_enabled,
    )[sha256]


def feed_view(db: Session, tenant_id: uuid.UUID, sha256: str) -> dict[str, Any] | None:
    """The hash's entry in the SEGARK global feed (C10), with what the lookup answers with and without prevention and
    the tenant's threat protection policies that apply it."""
    from openedr.intel import feed as intel_feed
    from openedr.models import IntelFeedEntry, Policy, PolicyVersion
    from openedr.policy.types import INTEL_PREVENTION

    if not get_settings().intel_feed_enabled:
        return None
    e = db.get(IntelFeedEntry, sha256)
    if e is None:
        return None
    now = utc_now()
    policies = db.execute(
        select(Policy.id, Policy.name)
        .join(
            PolicyVersion,
            (PolicyVersion.policy_id == Policy.id) & (PolicyVersion.version == Policy.published_version),
        )
        .where(
            Policy.tenant_id == tenant_id,
            Policy.type == "threat_protection",
            Policy.archived_at.is_(None),
            PolicyVersion.content.contains({"reputation": {INTEL_PREVENTION: True}}),
        )
        .order_by(Policy.is_base, Policy.priority, Policy.name)
    ).all()
    return {
        "verdict": e.verdict,
        "name": e.name,
        "labs_score": e.score,
        "score_version": e.score_version,
        "version": e.version,
        "published_at": iso(e.published_at),
        "expires_at": iso(e.expires_at),
        "active": to_utc(e.expires_at) > now,
        "prevention_available": intel_feed.prevention_allowed(db, now),
        "prevention_score": intel_feed.PREVENTION_SCORE[e.verdict],
        "alert_score": intel_feed.ALERT_SCORE,
        "prevention_policies": [{"id": str(pid), "name": name} for pid, name in policies],
    }


@router.get("/intel-feed")
def intel_feed_status(
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The SEGARK global feed this installation applied (C10): ring, seq, age, suspension, entries, last error."""
    from openedr.intel import feed as intel_feed

    return intel_feed.status_view(db)


@router.get("/verdict")
def verdict(
    request: Request,
    sha256: str,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """What the cloud lookup answers for this hash now, with the list entries and alerts behind it."""
    try:
        sha = _sha(sha256)
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc)) from exc
    tid = principal.tenant_id
    v = current_verdict(db, tid, sha)
    entries = list(
        db.execute(
            select(HashListEntry)
            .where(HashListEntry.tenant_id == tid, HashListEntry.sha256 == sha)
            .order_by(HashListEntry.created_at.desc(), HashListEntry.id.desc())
        ).scalars()
    )
    names = reputation.entry_names(db, entries)
    live = next((e for e in entries if e.state in LIVE_HASH_STATES), None)
    alerts, total = alert_history(db, tid, sha)
    silenced = silenced_for_hash(db, tid, sha)
    audit.record(
        db,
        action="reputation.verdict_read",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tid,
        target_type="sha256",
        target_id=sha,
        ip=client_ip(request),
        detail={"status": v.status, "score": v.score, "source": v.source},
    )
    db.commit()
    return {
        "sha256": sha,
        "enabled": get_settings().reputation_enabled,
        "verdict": v.view(),
        "band": reputation.band(v.score),
        "entry": reputation.entry_view(live, names) if live else None,
        "entries": [reputation.entry_view(e, names) for e in entries],
        "policy_allow": reputation.policies_allowing(db, tid, sha),
        "alerts": alerts,
        "alert_total": total,
        "silenced": silenced,
        "intel_feed": feed_view(db, tid, sha),
    }
