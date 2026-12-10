"""The SEGARK global reputation feed on the platform (``segark-labs`` ``docs/contratos/fase2.md``: format C7, C10).

The SEGARK Labs publishes, per ring (``internal`` ⊇ ``pilot`` ⊇ ``stable``), signed manifests of the hashes a reviewer
condemned (``malware`` or ``pua``): a daily ``snapshot`` (the whole state) and ``delta`` packages (changes since
``base_seq``). The platform applies the ring it follows (``OPENEDR_INTEL_FEED_RING``, default ``stable``):

* **modes A and B** (``python -m openedr.intel.feed``, compose service ``intel-feed``): every
  ``OPENEDR_INTEL_FEED_INTERVAL_S`` (300 s) one cycle downloads from the distribution server with the installation's
  license (``GET /v1/intel-feed/<ring>/latest``, then ``deltas?after=<seq>``; the ``snapshot`` when there is no base or
  a link is missing);
* **mode C** (``openedr intel import FILE``): the envelope of a snapshot or a delta carried by hand, with the same
  checks and no network.

Verification, always and before anything is trusted (:func:`verify`, then :func:`apply` under the state row lock):
the Ed25519 signature of the exact manifest bytes with a pinned key (:data:`DEFAULT_PUBKEYS`, or exactly
``OPENEDR_INTEL_FEED_PUBKEYS`` when set); the canonical form (sorted keys, no spaces, UTF-8, no duplicate key, integers
without exponent); ``type``; the configured ``ring``; every C7 field, size limit and validity (``expires_at`` in the
future, at most 7 days for a snapshot and 2 for a delta, an entry at most 90 days); ``seq`` greater than the last one
applied (anti-rollback) and a delta only on the ``base_seq`` applied. A refused package changes nothing: the last
valid one keeps answering (``intel_feed_state``), and the refusal is audited once (``intel_feed.reject``).

Applying (one transaction): a snapshot replaces every entry, a delta upserts its entries and deletes its removals; an
entry already expired is not stored, and an entry past ``expires_at`` stops counting at once (every read filters it).
A NEW hash is marked for the retrospective correlation (C6): the service opens ``intel.global_reputation`` on every
device, in every tenant of the installation, that already saw it (:func:`correlate_pending`). ``suspended: true`` (the
Labs' emergency suspension) keeps the entries as alerts only until a manifest with ``suspended: false`` arrives.
Audit: ``intel_feed.apply``, ``intel_feed.reject``, ``intel_feed.suspended``.

The lookup (``openedr.reputation.verdicts``) reads the entries after the tenant's lists: with the policy's
``intel_prevention`` on (:func:`prevention_on`) and the feed usable (:func:`prevention_allowed`: applied, not
suspended, the last manifest still valid) a ``malware`` entry answers 10 and a ``pua`` 25 (``source=intel_feed``);
otherwise the entry only alerts (score 40, the platform alert ``intel.global_reputation``).

Prevention before execution (the lookup is asynchronous: a cache miss lets the first exec run): with the same
conditions, the ``malware`` entries also go in the ``av_blocklist`` chunk of the device (``compiler.blocklist_chunk``),
after the tenant's own block entries and minus the tenant's exceptions (``sha256_allow`` of the exclusions policy and
active allow entries). :func:`refresh_blocklists` recompiles the tenants when what the feed blocks changes.
"""

import argparse
import base64
import binascii
import contextlib
import getpass
import hashlib
import json
import logging
import math
import os
import re
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr import audit, licensing
from openedr.db import get_engine, session_scope
from openedr.http import ApiError
from openedr.logs import configure_logging, log_event, quiet_http_clients
from openedr.models import Device, IntelFeedEntry, IntelFeedState, Tenant
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso, to_utc, utc_now

log = logging.getLogger("openedr.intel.feed")

TYPE = "segark-intel-feed/1"
RINGS = ("internal", "pilot", "stable")
KINDS = ("snapshot", "delta")
VERDICTS = ("malware", "pua")
#: The feed's public keys built into the platform (hex, ``pubkey intel-feed`` on the signer K2): the "intel-feed"
#: key generated on LXC 113 on 2026-11-29 (segark-edr-agent #169). ``OPENEDR_INTEL_FEED_PUBKEYS``, when set,
#: replaces them. Rotation: add the new key here BEFORE it signs, remove the old one after the old packages expire.
DEFAULT_PUBKEYS: tuple[str, ...] = ("09888a4dcfc222035a8b9b627466e1f7adc46dc7e2eb7c2905fcef268972a7de",)

MAX_MANIFEST_BYTES = 64 * 1024 * 1024
# base64 of the largest manifest + a signature and the JSON around it
MAX_ENVELOPE_BYTES = 4 * math.ceil(MAX_MANIFEST_BYTES / 3) + 4096
MAX_SNAPSHOT_ENTRIES = 200_000
MAX_DELTA_ENTRIES = 20_000
MAX_REMOVALS = 200_000
SNAPSHOT_VALIDITY_S = 7 * 86400
DELTA_VALIDITY_S = 2 * 86400
ENTRY_MAX_LIFE_S = 7_776_000  # 90 days
MAX_NAME = 120
MAX_TEXT = 256
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

#: Lookup scores (C10): prevention, by verdict; alert only (unclassified, as the K7 global verdict, security review A3).
PREVENTION_SCORE = {"malware": 10, "pua": 25}
ALERT_SCORE = 40

LOCK_KEY = 0x4F45_4946_4545  # "OEIFEE": one sync cycle per installation
DELTAS_PAGE = 10  # deltas per request (each up to 20 000 entries)
MAX_PAGES = 100  # per cycle: a longer backlog continues next cycle (or the snapshot is used)
RETRO_PER_CYCLE = 50
UPSERT_CHUNK = 2000
ALIVE_FILE = Path(tempfile.gettempdir()) / "openedr-intel-feed.alive"
USER_AGENT = "openedr-intel-feed"


# --------------------------------------------------------------------------------------------- verification


class FeedError(ValueError):
    """A package refused (stable ``code`` for the audit, the console and the CLI)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Entry:
    sha256: str
    verdict: str
    name: str | None
    score: int
    score_version: str
    reason_id: str
    version: int
    published_at: int
    expires_at: int


@dataclass
class Manifest:
    ring: str
    kind: str
    seq: int
    base_seq: int | None
    issued_at: int
    expires_at: int
    suspended: bool
    key_id: str
    entries: list[Entry]
    removals: list[str]
    digest: str  # SHA-256 of the exact manifest bytes

    def meta(self) -> dict[str, Any]:
        return {
            "ring": self.ring,
            "kind": self.kind,
            "seq": self.seq,
            "base_seq": self.base_seq,
            "key_id": self.key_id,
            "issued_at": _iso_ts(self.issued_at),
            "expires_at": _iso_ts(self.expires_at),
            "suspended": self.suspended,
        }


def canonical(obj: Any) -> bytes:
    """The C7 canonical form (the vector's ``canonical``)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _iso_ts(ts: int | None) -> str | None:
    return iso(datetime.fromtimestamp(ts, UTC)) if ts is not None else None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise FeedError("not_canonical", f"duplicate key {key[:40]!r}")
        out[key] = value
    return out


def _no_constant(value: str) -> Any:
    raise FeedError("not_canonical", f"{value} is not JSON")


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _text(value: Any, what: str, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or not value.isprintable():
        raise FeedError("invalid_manifest", f"{what} must be a printable string of 1-{limit} characters")
    return value


def trusted_keys(settings: Settings | None = None) -> list[str]:
    """The pinned keys: ``OPENEDR_INTEL_FEED_PUBKEYS`` when set (exactly those), else :data:`DEFAULT_PUBKEYS`."""
    s = settings or get_settings()
    keys = s.intel_feed_pubkeys if s.intel_feed_pubkeys is not None else list(DEFAULT_PUBKEYS)
    return [k.lower() for k in keys]


def parse_envelope(raw: Any) -> tuple[bytes, bytes, str | None]:
    """``{"manifest": base64, "signature": base64(64 bytes), "key_id"}`` -> (manifest bytes, signature, key_id)."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_ENVELOPE_BYTES:
            raise FeedError("too_large", f"the envelope is larger than {MAX_ENVELOPE_BYTES} bytes")
        try:
            raw = json.loads(raw)
        except ValueError as exc:
            raise FeedError("invalid_envelope", "the envelope is not JSON") from exc
    if not isinstance(raw, dict):
        raise FeedError("invalid_envelope", "the envelope must be a JSON object")
    manifest_b64, sig_b64, key_id = raw.get("manifest"), raw.get("signature"), raw.get("key_id")
    if not isinstance(manifest_b64, str) or not isinstance(sig_b64, str):
        raise FeedError("invalid_envelope", "manifest and signature must be base64 strings")
    if key_id is not None and not (isinstance(key_id, str) and KEY_ID_RE.match(key_id)):
        raise FeedError("invalid_envelope", "key_id must be a short identifier")
    if len(manifest_b64) > MAX_ENVELOPE_BYTES:
        raise FeedError("too_large", f"the manifest is larger than {MAX_MANIFEST_BYTES} bytes")
    try:
        manifest = base64.b64decode(manifest_b64, validate=True)
        signature = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FeedError("invalid_envelope", "manifest or signature is not valid base64") from exc
    if len(manifest) > MAX_MANIFEST_BYTES:
        raise FeedError("too_large", f"the manifest is larger than {MAX_MANIFEST_BYTES} bytes")
    if len(signature) != 64:
        raise FeedError("invalid_envelope", "the signature must be 64 raw bytes")
    return manifest, signature, key_id


def _check_signature(manifest: bytes, signature: bytes, keys: Iterable[str]) -> None:
    keys = list(keys)
    if not keys:
        raise FeedError("no_trusted_key", "no trusted feed key (set OPENEDR_INTEL_FEED_PUBKEYS)")
    for key in keys:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(signature, manifest)
            return
        except (InvalidSignature, ValueError):
            continue
    raise FeedError("bad_signature", "the signature does not verify with any trusted feed key")


def _entry(raw: Any, index: int) -> Entry:
    if not isinstance(raw, dict):
        raise FeedError("invalid_manifest", f"entries[{index}] must be an object")
    sha = raw.get("sha256")
    if not isinstance(sha, str) or not SHA256_RE.match(sha):
        raise FeedError("invalid_manifest", f"entries[{index}].sha256 must be 64 lowercase hex characters")
    if raw.get("verdict") not in VERDICTS:
        raise FeedError("invalid_manifest", f"entries[{index}].verdict must be malware or pua")
    name = raw.get("name")
    if name is not None and (not isinstance(name, str) or len(name) > MAX_NAME):
        raise FeedError("invalid_manifest", f"entries[{index}].name must be null or at most {MAX_NAME} characters")
    score = raw.get("score")
    if not _int(score) or not 0 <= score <= 100:
        raise FeedError("invalid_manifest", f"entries[{index}].score must be an integer from 0 to 100")
    for key in ("version", "published_at", "expires_at"):
        if not _int(raw.get(key)) or raw[key] < 0:
            raise FeedError("invalid_manifest", f"entries[{index}].{key} must be a non-negative integer")
    life = raw["expires_at"] - raw["published_at"]
    if life <= 0 or life > ENTRY_MAX_LIFE_S:
        raise FeedError("invalid_validity", f"entries[{index}] must expire within 90 days of its publication")
    return Entry(
        sha256=sha,
        verdict=raw["verdict"],
        name=name or None,
        score=score,
        score_version=_text(raw.get("score_version"), f"entries[{index}].score_version"),
        reason_id=_text(raw.get("reason_id"), f"entries[{index}].reason_id"),
        version=raw["version"],
        published_at=raw["published_at"],
        expires_at=raw["expires_at"],
    )


def verify(envelope: Any, *, keys: Iterable[str], ring: str, now: datetime | None = None) -> Manifest:
    """Every check of C10 that needs no state (the sequence is :func:`apply`'s, under the lock). Raises FeedError."""
    manifest, signature, envelope_key = parse_envelope(envelope)
    _check_signature(manifest, signature, keys)  # nothing below is read before the signature holds
    try:
        doc = json.loads(manifest.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except FeedError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("not_canonical", "the manifest is not UTF-8 JSON") from exc
    if not isinstance(doc, dict):
        raise FeedError("invalid_manifest", "the manifest must be a JSON object")
    if canonical(doc) != manifest:
        raise FeedError("not_canonical", "the manifest is not in canonical form")
    if doc.get("type") != TYPE:
        raise FeedError("wrong_type", f"type must be {TYPE}")
    if doc.get("ring") not in RINGS:
        raise FeedError("invalid_manifest", f"ring must be one of {', '.join(RINGS)}")
    if doc["ring"] != ring:
        raise FeedError("wrong_ring", f"the package is for ring {doc['ring']}, this installation follows {ring}")
    kind = doc.get("kind")
    if kind not in KINDS:
        raise FeedError("invalid_manifest", "kind must be snapshot or delta")
    seq = doc.get("seq")
    if not _int(seq) or seq < 0:
        raise FeedError("invalid_manifest", "seq must be a non-negative integer")
    base_seq = doc.get("base_seq")
    if kind == "snapshot" and "base_seq" in doc:
        raise FeedError("invalid_manifest", "a snapshot has no base_seq")
    if kind == "delta" and (not _int(base_seq) or not 0 <= base_seq < seq):
        raise FeedError("invalid_manifest", "a delta needs a base_seq smaller than its seq")
    issued, expires = doc.get("issued_at"), doc.get("expires_at")
    if not _int(issued) or not _int(expires) or issued < 0:
        raise FeedError("invalid_manifest", "issued_at and expires_at must be integers (Unix time)")
    limit = SNAPSHOT_VALIDITY_S if kind == "snapshot" else DELTA_VALIDITY_S
    if expires <= issued or expires - issued > limit:
        raise FeedError("invalid_validity", f"a {kind} is valid for at most {limit // 86400} days")
    if not isinstance(doc.get("suspended"), bool):
        raise FeedError("invalid_manifest", "suspended must be true or false")
    key_id = doc.get("key_id")
    if not isinstance(key_id, str) or not KEY_ID_RE.match(key_id):
        raise FeedError("invalid_manifest", "key_id must be a short identifier")
    if envelope_key is not None and envelope_key != key_id:
        raise FeedError("invalid_envelope", "the envelope's key_id differs from the manifest's")
    raw_entries, raw_removals = doc.get("entries"), doc.get("removals")
    if not isinstance(raw_entries, list) or not isinstance(raw_removals, list):
        raise FeedError("invalid_manifest", "entries and removals must be lists")
    cap = MAX_SNAPSHOT_ENTRIES if kind == "snapshot" else MAX_DELTA_ENTRIES
    if len(raw_entries) > cap:
        raise FeedError("too_large", f"a {kind} has at most {cap} entries")
    if kind == "snapshot" and raw_removals:
        raise FeedError("invalid_manifest", "a snapshot has no removals")
    if len(raw_removals) > MAX_REMOVALS:
        raise FeedError("too_large", f"at most {MAX_REMOVALS} removals")
    entries = [_entry(e, i) for i, e in enumerate(raw_entries)]
    hashes = {e.sha256 for e in entries}
    if len(hashes) != len(entries):
        raise FeedError("invalid_manifest", "a hash appears twice in entries")
    if any(not isinstance(r, str) or not SHA256_RE.match(r) for r in raw_removals):
        raise FeedError("invalid_manifest", "removals must be 64 lowercase hex characters")
    if len(set(raw_removals)) != len(raw_removals) or hashes & set(raw_removals):
        raise FeedError("invalid_manifest", "a hash appears twice in removals or in both lists")
    now_ts = int((now or utc_now()).timestamp())
    if expires <= now_ts:
        raise FeedError("expired", f"the package expired at {_iso_ts(expires)}")
    return Manifest(
        ring=doc["ring"],
        kind=kind,
        seq=seq,
        base_seq=base_seq if kind == "delta" else None,
        issued_at=issued,
        expires_at=expires,
        suspended=doc["suspended"],
        key_id=key_id,
        entries=entries,
        removals=list(raw_removals),
        digest=hashlib.sha256(manifest).hexdigest(),
    )


# ------------------------------------------------------------------------------------------------- state


def _state(db: Session, *, lock: bool = False) -> IntelFeedState:
    db.execute(pg_insert(IntelFeedState).values(id=1).on_conflict_do_nothing(index_elements=["id"]))
    query = select(IntelFeedState).where(IntelFeedState.id == 1)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    return db.execute(query).scalar_one()


def _ts(ts: int) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


def active_count(db: Session, now: datetime | None = None) -> int:
    cut = now or utc_now()
    return int(db.scalar(select(func.count()).select_from(IntelFeedEntry).where(IntelFeedEntry.expires_at > cut)) or 0)


@dataclass
class Result:
    """What one package did: ``applied``, ``already_applied`` (the same manifest again), ``rejected``, or ``gap`` (a
    delta whose base is not the one applied, seen by the sync cycle: it falls back to the snapshot, nothing audited)."""

    outcome: str
    code: str | None = None
    message: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    added: int = 0
    updated: int = 0
    removed: int = 0
    expired: int = 0
    entries: int = 0

    def view(self) -> dict[str, Any]:
        out: dict[str, Any] = {"outcome": self.outcome, **self.meta}
        if self.code:
            out.update(code=self.code, message=self.message)
        if self.outcome == "applied":
            out.update(
                added=self.added, updated=self.updated, removed=self.removed, expired=self.expired, entries=self.entries
            )
        return out


def _check_sequence(state: IntelFeedState, m: Manifest) -> str | None:
    """Anti-rollback and the delta's base. ``already`` when the very manifest applied last comes again."""
    same_ring = state.ring == m.ring and state.seq is not None
    if same_ring and state.seq is not None and m.seq <= state.seq:
        if m.seq == state.seq and state.manifest_sha256 == m.digest:
            return "already"
        raise FeedError("rollback", f"seq {m.seq} is not newer than the applied {state.seq} (anti-rollback)")
    if m.kind == "delta":
        if not same_ring:
            raise FeedError("no_base", f"a delta (base {m.base_seq}) needs a snapshot of ring {m.ring} applied first")
        if m.base_seq != state.seq:
            raise FeedError("base_mismatch", f"the delta is based on seq {m.base_seq}, the applied seq is {state.seq}")
    return None


_COLUMNS = ("verdict", "name", "score", "score_version", "reason_id", "version", "published_at", "expires_at", "seq")


def _upsert(db: Session, entries: list[Entry], seq: int, now: datetime, existing: set[str]) -> None:
    for i in range(0, len(entries), UPSERT_CHUNK):
        chunk = entries[i : i + UPSERT_CHUNK]
        stmt = pg_insert(IntelFeedEntry).values(
            [
                {
                    "sha256": e.sha256,
                    "verdict": e.verdict,
                    "name": e.name,
                    "score": e.score,
                    "score_version": e.score_version,
                    "reason_id": e.reason_id,
                    "version": e.version,
                    "published_at": _ts(e.published_at),
                    "expires_at": _ts(e.expires_at),
                    "seq": seq,
                    # C6: a hash new to the feed is correlated in every tenant (a renewal is not new)
                    "retro_pending_at": None if e.sha256 in existing else now,
                }
                for e in chunk
            ]
        )
        db.execute(
            stmt.on_conflict_do_update(index_elements=["sha256"], set_={c: getattr(stmt.excluded, c) for c in _COLUMNS})
        )


def _delete(db: Session, hashes: Iterable[str]) -> int:
    hashes = list(hashes)
    gone = 0
    for i in range(0, len(hashes), UPSERT_CHUNK):
        result = db.execute(delete(IntelFeedEntry).where(IntelFeedEntry.sha256.in_(hashes[i : i + UPSERT_CHUNK])))
        gone += int(result.rowcount or 0)  # type: ignore[attr-defined]
    return gone


def _audit_tenant(db: Session, settings: Settings) -> uuid.UUID | None:
    return licensing.system_audit_tenant(db, settings)


def apply(
    db: Session,
    m: Manifest,
    *,
    source: str,
    actor_type: str,
    actor_id: str,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> Result:
    """Apply a VERIFIED manifest in the caller's transaction (the state row is locked: one writer at a time).
    Raises FeedError (sequence) before anything is written."""
    s = settings or get_settings()
    now = now or utc_now()
    state = _state(db, lock=True)
    if _check_sequence(state, m) == "already":
        state.last_checked_at, state.last_outcome = now, "up_to_date"
        state.last_error, state.last_error_at, state.failures = None, None, 0
        return Result("already_applied", meta=m.meta())
    now_ts = int(now.timestamp())
    if m.kind == "snapshot":
        existing = set(db.execute(select(IntelFeedEntry.sha256)).scalars())
    else:  # a delta only needs to know which of its own hashes are there already
        mine = [e.sha256 for e in m.entries]
        existing = set()
        for i in range(0, len(mine), UPSERT_CHUNK):
            existing |= set(
                db.execute(
                    select(IntelFeedEntry.sha256).where(IntelFeedEntry.sha256.in_(mine[i : i + UPSERT_CHUNK]))
                ).scalars()
            )
    live = [e for e in m.entries if e.expires_at > now_ts]
    expired = [e.sha256 for e in m.entries if e.expires_at <= now_ts]  # never stored; a stored one leaves
    if m.kind == "snapshot":
        keep = {e.sha256 for e in live}
        removed = _delete(db, (h for h in existing if h not in keep))
    else:
        removed = _delete(db, [*m.removals, *(h for h in expired if h in existing)])
    _upsert(db, live, m.seq, now, existing)
    added = sum(1 for e in live if e.sha256 not in existing)
    was_suspended = bool(state.suspended) and state.seq is not None
    state.ring, state.seq, state.kind, state.key_id = m.ring, m.seq, m.kind, m.key_id
    if m.kind == "snapshot":
        state.snapshot_seq = m.seq
    state.manifest_sha256 = m.digest
    state.suspended = m.suspended
    state.issued_at, state.expires_at = _ts(m.issued_at), _ts(m.expires_at)
    state.applied_at, state.source = now, source
    state.last_checked_at, state.last_outcome = now, "applied"
    state.last_error, state.last_error_at, state.last_reject, state.failures = None, None, None, 0
    db.flush()
    state.entries = active_count(db, now)
    result = Result(
        "applied",
        meta=m.meta(),
        added=added,
        updated=len(live) - added,
        removed=removed,
        expired=len(expired),
        entries=state.entries,
    )
    tenant = _audit_tenant(db, s)
    audit.record(
        db,
        action="intel_feed.apply",
        actor_type=actor_type,
        actor_id=actor_id,
        tenant_id=tenant,
        target_type="intel_feed",
        target_id=f"{m.ring}:{m.seq}",
        detail={**result.view(), "source": source, "manifest_sha256": m.digest},
    )
    if m.suspended != was_suspended:
        audit.record(
            db,
            action="intel_feed.suspended",
            actor_type=actor_type,
            actor_id=actor_id,
            tenant_id=tenant,
            target_type="intel_feed",
            target_id=f"{m.ring}:{m.seq}",
            detail={"suspended": m.suspended, "ring": m.ring, "seq": m.seq, "source": source},
        )
    return result


def record_reject(
    db: Session,
    error: FeedError,
    *,
    source: str,
    actor_type: str,
    actor_id: str,
    meta: dict[str, Any] | None = None,
    digest: str | None = None,
    settings: Settings | None = None,
) -> None:
    """A refused package: the state keeps the last valid one; the refusal is the last error and is audited once per
    (reason, package)."""
    s = settings or get_settings()
    now = utc_now()
    state = _state(db, lock=True)
    meta = meta or {}
    key = f"{error.code}:{meta.get('ring')}:{meta.get('seq')}:{(digest or '')[:16]}"[:200]
    state.last_checked_at, state.last_outcome = now, "rejected"
    state.last_error, state.last_error_at = f"{error.code}: {error.message}"[:500], now
    state.failures = (state.failures or 0) + 1
    if state.last_reject == key:
        return
    state.last_reject = key
    audit.record(
        db,
        action="intel_feed.reject",
        actor_type=actor_type,
        actor_id=actor_id,
        tenant_id=_audit_tenant(db, s),
        outcome="failure",
        target_type="intel_feed",
        target_id=f"{meta.get('ring') or '?'}:{meta.get('seq') if meta.get('seq') is not None else '?'}",
        detail={"code": error.code, "message": error.message[:300], "source": source, **meta},
    )


def record_error(message: str) -> None:
    """A check that could not reach or read the source (no audit: nothing was refused)."""
    with session_scope() as db:
        state = _state(db, lock=True)
        now = utc_now()
        state.last_checked_at, state.last_outcome = now, "error"
        state.last_error, state.last_error_at = message[:500], now
        state.failures = (state.failures or 0) + 1


def record_up_to_date() -> None:
    with session_scope() as db:
        state = _state(db, lock=True)
        state.last_checked_at, state.last_outcome = utc_now(), "up_to_date"
        state.last_error, state.last_error_at, state.failures = None, None, 0


def _claimed_meta(envelope: Any) -> dict[str, Any]:
    """What an unverified package says about itself, for the audit of its refusal (never trusted)."""
    try:
        manifest, _, _ = parse_envelope(envelope)
        doc = json.loads(manifest)
    except (FeedError, ValueError, TypeError):
        return {}
    if not isinstance(doc, dict):
        return {}
    out: dict[str, Any] = {"claimed": True}
    for key in ("ring", "kind", "seq", "base_seq"):
        value = doc.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value)) <= 32:
            out[key] = value
    return out


def _envelope_digest(envelope: Any) -> str | None:
    """Identifies a refused package that could not be verified (its manifest and signature bytes)."""
    try:
        manifest, signature, _ = parse_envelope(envelope)
    except FeedError:
        return None
    return hashlib.sha256(manifest + signature).hexdigest()


def process(
    envelope: Any,
    *,
    source: str,
    actor_type: str,
    actor_id: str,
    settings: Settings | None = None,
    now: datetime | None = None,
    gap_ok: bool = False,
) -> Result:
    """Verify and apply one envelope (own transactions). A refused package is recorded and audited; with ``gap_ok`` a
    delta whose base is not the applied seq answers ``gap`` instead (the sync cycle then takes the snapshot)."""
    s = settings or get_settings()
    who = {"source": source, "actor_type": actor_type, "actor_id": actor_id, "settings": s}
    try:
        m = verify(envelope, keys=trusted_keys(s), ring=s.intel_feed_ring, now=now)
    except FeedError as exc:
        with session_scope() as db:
            record_reject(db, exc, meta=_claimed_meta(envelope), digest=_envelope_digest(envelope), **who)
        log_event(log, logging.WARNING, "intel_feed.reject", code=exc.code, error=exc.message, source=source)
        return Result("rejected", exc.code, exc.message, _claimed_meta(envelope))
    try:
        with session_scope() as db:
            result = apply(db, m, source=source, actor_type=actor_type, actor_id=actor_id, settings=s, now=now)
    except FeedError as exc:
        if gap_ok and exc.code in ("base_mismatch", "no_base"):
            return Result("gap", exc.code, exc.message, m.meta())
        with session_scope() as db:
            record_reject(db, exc, meta=m.meta(), digest=m.digest, **who)
        log_event(log, logging.WARNING, "intel_feed.reject", code=exc.code, error=exc.message, source=source, seq=m.seq)
        return Result("rejected", exc.code, exc.message, m.meta())
    log_event(log, logging.INFO, "intel_feed.apply", **{k: v for k, v in result.view().items() if v is not None})
    return result


# ------------------------------------------------------------------------------------------- modes A and B


def base_url(settings: Settings | None = None) -> str | None:
    """Where the feed is downloaded from: ``OPENEDR_INTEL_FEED_URL``, else the distribution server of a configured
    release track (its origin and the path before ``/v1/``), else None (mode C only)."""
    s = settings or get_settings()
    if s.intel_feed_url:
        return s.intel_feed_url
    for url in licensing.index_urls(s):
        if licensing.dist_track(url) is None:
            continue
        parts = urlsplit(url)
        prefix = parts.path[: parts.path.rfind("/v1/")]
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{parts.hostname}{port}{prefix}".rstrip("/")
    return None


class SyncFailure(RuntimeError):
    pass


class Dist:
    """The C9 download routes of one ring (bearer: the installation's license, sent to the server's origin only)."""

    def __init__(self, http: Any, base: str, ring: str) -> None:
        self.http = http
        self.root = f"{base}/v1/intel-feed/{ring}"

    def _json(self, url: str, limit: int) -> Any:
        from openedr import release_sync as rs

        try:
            data = self.http.get_bytes(url, limit)
        except rs.NotFound:
            return None
        except rs.SyncError as exc:
            raise SyncFailure(str(exc)) from exc
        try:
            return json.loads(data)
        except ValueError as exc:
            raise SyncFailure(f"{rs._safe_url(url)} did not answer JSON") from exc

    def latest(self) -> dict[str, Any] | None:
        got = self._json(f"{self.root}/latest", 64 * 1024)
        if got is None:
            return None
        if not isinstance(got, dict) or not _int(got.get("seq")):
            raise SyncFailure("latest: an object with an integer seq was expected")
        return got

    def snapshot(self) -> Any:
        return self._json(f"{self.root}/snapshot", MAX_ENVELOPE_BYTES)

    def deltas(self, after: int) -> tuple[list[Any], int | None]:
        got = self._json(f"{self.root}/deltas?after={after}&limit={DELTAS_PAGE}", DELTAS_PAGE * MAX_ENVELOPE_BYTES // 8)
        if got is None:
            return [], None
        if not isinstance(got, dict) or not isinstance(got.get("items"), list):
            raise SyncFailure("deltas: an object with items was expected")
        nxt = got.get("next")
        return got["items"], nxt if _int(nxt) else None


def _applied_seq(ring: str) -> int | None:
    """The seq applied for ``ring`` (None: nothing applied, or another ring: its sequence does not count here)."""
    with session_scope() as db:
        state = db.get(IntelFeedState, 1)
        return state.seq if state is not None and state.ring == ring else None


def license_token(settings: Settings) -> str | None:
    """The stored EDR license (valid or in grace, this installation's): the dist's download credential (C9)."""
    auth = licensing.import_authorization_now(settings)
    return auth.token if auth.kind == "license" else None


def idle_reason(settings: Settings) -> str | None:
    if not settings.intel_feed_enabled:
        return "OPENEDR_INTEL_FEED_ENABLED=false"
    if base_url(settings) is None:
        return "no distribution server (OPENEDR_INTEL_FEED_URL or a dist release track): mode C, openedr intel import"
    if not trusted_keys(settings):
        return "no trusted feed key (OPENEDR_INTEL_FEED_PUBKEYS)"
    return None


def sync_once(
    settings: Settings | None = None, *, transport: httpx.BaseTransport | None = None, now: datetime | None = None
) -> dict[str, Any]:
    """One cycle of modes A and B. Returns what it did (``outcome`` and how many packages it applied)."""
    from openedr import release_sync as rs

    s = settings or get_settings()
    reason = idle_reason(s)
    if reason is not None:
        return {"outcome": "idle", "reason": reason}
    token = license_token(s)
    if token is None:
        record_error("sem licença EDR válida nesta instalação: o servidor de distribuição exige a licença")
        return {"outcome": "no_license"}
    base = base_url(s)
    assert base is not None
    with get_engine().connect() as lock_conn:
        got = lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}).scalar()
        lock_conn.commit()
        if not got:
            return {"outcome": "busy"}
        try:
            with httpx.Client(transport=transport, timeout=httpx.Timeout(30.0, read=120.0)) as client:
                http = rs.Http(client, token=token, token_origin=base, user_agent=USER_AGENT)
                return _sync(Dist(http, base, s.intel_feed_ring), s, now)
        except SyncFailure as exc:
            record_error(str(exc))
            return {"outcome": "error", "error": str(exc)[:300]}
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
            lock_conn.commit()


def _run(envelope: Any, s: Settings, now: datetime | None, *, gap_ok: bool) -> Result:
    return process(
        envelope, source="dist", actor_type="system", actor_id="intel-feed", settings=s, now=now, gap_ok=gap_ok
    )


def _sync(dist: Dist, s: Settings, now: datetime | None) -> dict[str, Any]:
    ring = s.intel_feed_ring
    latest = dist.latest()
    if latest is None:
        record_error(f"o servidor de distribuição ainda não tem o pacote do anel {ring}")
        return {"outcome": "not_published"}
    target = int(latest["seq"])
    current = _applied_seq(ring)
    if current is not None and current >= target:
        record_up_to_date()
        return {"outcome": "up_to_date", "seq": current}
    applied = 0
    if current is not None:
        got, n = _deltas(dist, s, now)
        applied += n
        if got == "rejected":
            return {"outcome": "rejected", "applied": applied, "seq": _applied_seq(ring)}
        current = _applied_seq(ring)
        if got == "end" and current is not None and current >= target:
            return {"outcome": "ok", "applied": applied, "seq": current}
    # No base, a missing link, or deltas that do not reach the latest: the snapshot, then the deltas after it.
    envelope = dist.snapshot()
    if envelope is None:
        record_error(f"o servidor de distribuição não tem o snapshot do anel {ring}")
        return {"outcome": "error", "applied": applied}
    result = _run(envelope, s, now, gap_ok=False)
    if result.outcome == "rejected":
        return {"outcome": "rejected", "code": result.code, "applied": applied, "seq": _applied_seq(ring)}
    applied += int(result.outcome == "applied")
    got, n = _deltas(dist, s, now)
    applied += n
    current = _applied_seq(ring)
    if got == "rejected":
        return {"outcome": "rejected", "applied": applied, "seq": current}
    if got == "gap":
        record_error(f"o snapshot e os deltas do anel {ring} não se encadeiam (seq aplicado {current})")
        return {"outcome": "error", "applied": applied, "seq": current}
    if current is None or current < target:
        record_error(f"o servidor anuncia o seq {target} do anel {ring}, mas só chegou até o {current}")
        return {"outcome": "error", "applied": applied, "seq": current}
    return {"outcome": "ok", "applied": applied, "seq": current}


def _deltas(dist: Dist, s: Settings, now: datetime | None) -> tuple[str, int]:
    """Apply, in order, the deltas after the applied seq. ``end`` (the server has nothing more), ``gap`` (a delta
    whose base is not the applied seq: a missing link) or ``rejected`` (an invalid package: stop, the last valid one
    stays)."""
    applied = 0
    for _ in range(MAX_PAGES):
        current = _applied_seq(s.intel_feed_ring)
        if current is None:
            return "gap", applied
        items, nxt = dist.deltas(current)
        if not items:
            return "end", applied
        before = applied
        for envelope in items:
            result = _run(envelope, s, now, gap_ok=True)
            if result.outcome == "gap":
                return "gap", applied
            if result.outcome == "rejected":
                return "rejected", applied
            applied += int(result.outcome == "applied")
        if nxt is None or applied == before:
            return "end", applied
    return "end", applied


# -------------------------------------------------------------------------------------------------- mode C


def import_file(path: Path, settings: Settings | None = None, *, operator: str | None = None) -> Result:
    """``openedr intel import FILE``: the envelope of a snapshot or delta, the same checks, no network."""
    s = settings or get_settings()
    operator = operator or f"cli:{getpass.getuser()}"
    try:
        size = path.stat().st_size
        if size > MAX_ENVELOPE_BYTES:
            raise FeedError("too_large", f"the file is larger than {MAX_ENVELOPE_BYTES} bytes")
        data = path.read_bytes()
    except OSError as exc:
        return Result("error", "unreadable", f"cannot read {path.name}: {exc.strerror or type(exc).__name__}")
    except FeedError as exc:
        with session_scope() as db:
            record_reject(db, exc, source="import", actor_type="operator", actor_id=operator, settings=s)
        return Result("rejected", exc.code, exc.message)
    result = process(data, source="import", actor_type="operator", actor_id=operator, settings=s)
    if result.outcome == "applied":
        refresh_blocklists()  # mode C has no service cycle: the block lists follow the import at once
    return result


# -------------------------------------------------------------------------------------------------- lookup


def entries_for(db: Session, hashes: list[str], now: datetime) -> dict[str, IntelFeedEntry]:
    """The feed's unexpired entries among ``hashes`` (one indexed read)."""
    if not hashes:
        return {}
    rows = db.execute(
        select(IntelFeedEntry).where(IntelFeedEntry.sha256.in_(hashes), IntelFeedEntry.expires_at > now)
    ).scalars()
    return {r.sha256: r for r in rows}


def usable(state: IntelFeedState | None, now: datetime) -> bool:
    """The applied feed may prevent: applied, not suspended and its last manifest still valid. A feed nobody could
    refresh past its validity (no news of a suspension or a removal) falls back to alerting."""
    return (
        state is not None
        and state.seq is not None
        and not state.suspended
        and state.expires_at is not None
        and to_utc(state.expires_at) > now
    )


def prevention_allowed(db: Session, now: datetime) -> bool:
    return usable(db.get(IntelFeedState, 1), now)


def prevention_on(db: Session, device: Device) -> bool:
    """The device's effective threat protection policy turns on ``intel_prevention`` (C10)."""
    from openedr.policy import compiler
    from openedr.policy.types import INTEL_PREVENTION

    loaded = compiler.load_policies(db, device.tenant_id)
    resolved = compiler.resolve_loaded({"threat_protection": loaded.get("threat_protection", [])}, device)
    r = resolved.get("threat_protection")
    section = r.content.get("reputation") if r is not None and isinstance(r.content, dict) else None
    return isinstance(section, dict) and section.get(INTEL_PREVENTION) is True


# ------------------------------------------------------------------------------------------ correlation C6


def _allowed(db: Session, tenant_id: uuid.UUID, sha256: str, now: datetime) -> bool:
    """The tenant allows the hash (its allow list, or an exclusions policy): no retrospective alert there."""
    from openedr import reputation

    entry = reputation.list_entries(db, tenant_id, [sha256], now).get(sha256)
    if entry is not None and entry.list == "allow":
        return True
    return bool(reputation.policies_allowing(db, tenant_id, sha256))


def correlate_pending(settings: Settings | None = None, limit: int = RETRO_PER_CYCLE) -> int:
    """C6 for the feed's new entries, in every tenant of the installation (modes B and C share nothing, the feed is
    the installation's). The data lake down keeps them pending for the next cycle (the alerts are idempotent)."""
    from openedr.intel import global_reputation

    s = settings or get_settings()
    now = utc_now()
    with session_scope() as db:
        pending = list(
            db.execute(
                select(IntelFeedEntry.sha256)
                .where(IntelFeedEntry.retro_pending_at.is_not(None))
                .order_by(IntelFeedEntry.retro_pending_at)
                .limit(limit)
            ).scalars()
        )
        tenants = list(
            db.execute(
                select(Tenant.id).where(Tenant.disabled_at.is_(None), Tenant.purged_at.is_(None)).order_by(Tenant.id)
            ).scalars()
        )
    opened = 0
    for sha in pending:
        for tenant_id in tenants:
            try:
                with session_scope() as db:
                    e = db.get(IntelFeedEntry, sha)
                    if e is None or to_utc(e.expires_at) <= now:
                        break
                    if _allowed(db, tenant_id, sha, now):
                        continue
                    opened += global_reputation.correlate_hash(
                        db, tenant_id, sha, e.verdict, e.name, s.intel_retro_max_devices, origin="intel_feed"
                    )
            except ApiError as exc:
                log_event(log, logging.WARNING, "intel_feed.retro_deferred", sha256=sha, error=exc.code)
                return opened
        with session_scope() as db:
            db.execute(update(IntelFeedEntry).where(IntelFeedEntry.sha256 == sha).values(retro_pending_at=None))
    return opened


def purge_expired(now: datetime | None = None) -> int:
    """Expired entries already count for nothing; drop them and refresh the count."""
    now = now or utc_now()
    with session_scope() as db:
        gone = int(
            db.execute(delete(IntelFeedEntry).where(IntelFeedEntry.expires_at <= now)).rowcount or 0  # type: ignore[attr-defined]
        )
        state = db.get(IntelFeedState, 1)
        if state is not None:
            state.entries = active_count(db, now)
    return gone


# ---------------------------------------------------------------------------------------------- console


def status_view(db: Session, settings: Settings | None = None, now: datetime | None = None) -> dict[str, Any]:
    """``GET /api/reputation/intel-feed``: the package applied, its age and the last check. Never a credential."""
    s = settings or get_settings()
    now = now or utc_now()
    state = db.get(IntelFeedState, 1)
    base = base_url(s)
    applied = state is not None and state.seq is not None
    issued = to_utc(state.issued_at) if applied and state.issued_at else None
    expires = to_utc(state.expires_at) if applied and state.expires_at else None
    return {
        "enabled": s.intel_feed_enabled,
        "mode": "dist" if base else "import",
        "server": _origin(base) if base else None,
        "configured_ring": s.intel_feed_ring,
        "trusted_keys": len(trusted_keys(s)),
        "interval_s": s.intel_feed_interval_s,
        "applied": applied,
        "ring": state.ring if applied else None,
        "seq": state.seq if applied else None,
        "snapshot_seq": state.snapshot_seq if applied else None,
        "kind": state.kind if applied else None,
        "key_id": state.key_id if applied else None,
        "suspended": bool(state.suspended) if applied else False,
        "issued_at": iso(issued),
        "expires_at": iso(expires),
        "expired": expires is not None and expires <= now,
        "age_s": int((now - issued).total_seconds()) if issued else None,
        "applied_at": iso(state.applied_at) if applied else None,
        "source": state.source if applied else None,
        "entries": active_count(db, now) if applied else 0,
        "prevention_available": usable(state, now),
        "last_checked_at": iso(state.last_checked_at) if state else None,
        "last_outcome": state.last_outcome if state else None,
        "last_error": state.last_error if state else None,
        "last_error_at": iso(state.last_error_at) if state else None,
        "failures": int(state.failures or 0) if state else 0,
    }


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "")


def gauges(db: Session, now: datetime | None = None) -> dict[str, float]:
    """The API's Prometheus gauges (``openedr_intel_feed_*``)."""
    now = now or utc_now()
    state = db.get(IntelFeedState, 1)
    applied = state is not None and state.seq is not None
    issued = to_utc(state.issued_at) if applied and state is not None and state.issued_at else None
    expires = to_utc(state.expires_at) if applied and state is not None and state.expires_at else None
    return {
        "seq": float(state.seq) if applied and state is not None and state.seq is not None else -1.0,
        "age_seconds": (now - issued).total_seconds() if issued else -1.0,
        "suspended": float(bool(applied and state is not None and state.suspended)),
        "expired": float(expires is not None and expires <= now),
        "entries": float(active_count(db, now)) if applied else 0.0,
        "error": float(state is not None and state.last_outcome in ("error", "rejected")),
    }


# ---------------------------------------------------------------------------------------------- service


def _alive() -> None:
    with contextlib.suppress(OSError):
        ALIVE_FILE.touch()


def refresh_blocklists() -> int | None:
    """Prevention before execution: the feed's ``malware`` entries reach the ``av_blocklist`` of every device whose
    threat protection policy applies ``intel_prevention`` (``compiler.blocklist_chunk``). When what the feed blocks
    changed since the last run (a package applied, an entry expired, the feed suspended, no longer valid or turned
    off: ``intel_feed_state.block_digest``), every active tenant is recompiled in one transaction (a device is only
    re-signed when its manifest changed). Returns how many manifests changed, None when nothing had to be done."""
    from openedr.policy import compiler  # the compiler reads the feed's tables: no import at module load

    with session_scope() as db:
        state = _state(db, lock=True)
        feed = compiler.load_feed_blocks(db)
        digest = compiler.feed_blocks_digest(feed)
        if state.block_digest == digest:
            return None
        tenants = list(
            db.execute(
                select(Tenant.id).where(Tenant.disabled_at.is_(None), Tenant.purged_at.is_(None)).order_by(Tenant.id)
            ).scalars()
        )
        changed = sum(compiler.compile_tenant(db, t, feed=feed) for t in tenants)
        state.block_digest = digest
    log_event(log, logging.INFO, "intel_feed.blocklists", entries=len(feed), tenants=len(tenants), changed=changed)
    return changed


def run_cycle(settings: Settings, *, transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    stats = sync_once(settings, transport=transport)
    if settings.intel_feed_enabled:
        stats["retro_alerts"] = correlate_pending(settings)
        stats["purged"] = purge_expired()
    # Always, also with the feed off: turning it off must take its entries out of the block lists.
    stats["blocklists_changed"] = refresh_blocklists()
    return stats


def main(argv: list[str] | None = None, *, sleep: Callable[[float], None] = time.sleep) -> int:
    parser = argparse.ArgumentParser(prog="python -m openedr.intel.feed", description="SEGARK global reputation feed")
    parser.add_argument("--once", action="store_true", help="run one cycle now and exit")
    args = parser.parse_args(argv)
    s = get_settings()
    configure_logging(s.log_level)
    quiet_http_clients()
    log_event(log, logging.INFO, "intel_feed.start", ring=s.intel_feed_ring, idle=idle_reason(s) or "")
    while True:
        started = time.monotonic()
        try:
            stats = run_cycle(s)
            log_event(log, logging.INFO, "intel_feed.cycle", **{k: str(v) for k, v in stats.items()})
        except Exception:  # a database outage must not end the service
            log.exception("intel feed cycle failed")
        _alive()
        if args.once:
            return 0
        deadline = started + s.intel_feed_interval_s
        while time.monotonic() < deadline:
            sleep(min(30.0, max(0.0, deadline - time.monotonic())))
            _alive()


if __name__ == "__main__":  # pragma: no cover
    os.umask(0o077)
    sys.exit(main())
