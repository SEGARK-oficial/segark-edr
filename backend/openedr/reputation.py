"""Cloud reputation (agent contract §7.3; docs/features/reputation.md): the platform's verdict on a file
hash, shared by the agent-gateway (``POST /devices/{id}/reputation/lookup``) and the console.

Sources, in order (the first that has an opinion answers):

1. **The tenant's hash lists** (``hash_list_entry``, active and not expired): a block entry answers
   ``known``, its score (0-19, malware) and name ("Blocked by Administrator" by default); an allow entry
   answers ``clean`` with its score (70-100: silent, trusted or allowed).
2. **The SEGARK global feed** (SEGARK Labs phase 2, contract C10; ``OPENEDR_INTEL_FEED_ENABLED``): an unexpired entry
   of the signed feed the installation applied (``openedr.intel.feed``, every tenant, sharing or not). With the
   device's threat protection policy applying it in prevention (``reputation.intel_prevention``) and the feed usable
   (applied, not suspended, its last manifest still valid), ``malware`` answers 10 and ``pua`` 25 (``known``, the
   engine detects and remediates; the agent's own guards stay: detect-only on system paths, the quarantine
   breaker). Otherwise it only alerts: score 40 (unclassified) and the platform alert ``intel.global_reputation``.
   ``source=intel_feed`` either way. An allow entry of step 1 always wins.
3. **Fleet verdicts** (``OPENEDR_REPUTATION_FLEET_VERDICTS``): a hash the engine already detected in this
   tenant's alerts (not closed as a false positive) answers ``known`` with score 5 (malware) or 25 (PUA)
   and the engine's name, so a host with older engine content learns what another host found.
   ``firstSeen``/``lastSeen``/``prevalence`` then describe those detections (prevalence = devices).
   Detections that came from the cloud lookup or the block list themselves never feed it back.
   A device's reports are its own word: a verdict needs ``OPENEDR_REPUTATION_FLEET_MIN_DEVICES`` (2)
   distinct devices reporting the detection, and malware needs that many malware reports (otherwise
   PUA), so one rogue or compromised host cannot condemn a legitimate file for the whole tenant.
4. **The global intel** (contract K7; only for a tenant sharing at level >= 1): a cached cross-customer
   condemnation answers ``known`` (malware 10, PUA 25, ``source=intel``). The cache is read, never waited
   for: misses are queued for the intel exporter and answer ``unknown`` now (``openedr.intel.global_reputation``).
5. Otherwise ``unknown`` (score -1).

An allow entry has a scope (migration 0077): ``tenant`` (every entry added on the Reputação page), or the ``group`` or
``device`` "Restaurar e permitir" chose (docs/features/quarentena.md). The lookup answers a device only with the
entries that cover it (``covers``); the console, which asks for no device, sees every entry.

``suppression`` is ``manual`` when an active allow entry (score >= 70) covers a file the agent sent with
local detections of an identity origin (vdl, rules, hash); ML, reputation and block-list detections are
never suppressed by identity (contract §7.3).
"""

import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from openedr import audit
from openedr.models import LIVE_HASH_STATES, Device, HashListEntry, Policy, PolicyVersion, User
from openedr.policy.groups import dynamic_rules, in_group
from openedr.policy.schemas import BLOCKED_BY_ADMINISTRATOR, no_control
from openedr.timeutil import iso, to_utc, utc_now

BLOCK_SCORE = (0, 19)
ALLOW_SCORE = (70, 100)
DEFAULT_SCORE = {"block": 0, "allow": 100}
FLEET_MALWARE_SCORE = 5
FLEET_PUA_SCORE = 25
MAX_NAME = 128
# §7.6 threat_source values; the engine wire's `signature` and `heuristic` are rules (DESIGN item 4).
THREAT_SOURCES = ("vdl", "rules", "hash", "ml", "reputation", "blocklist", "behavioral")
SOURCE_ALIASES = {"signature": "rules", "heuristic": "rules"}
IDENTITY_SOURCES = frozenset({"vdl", "rules", "hash"})


def normalise_source(value: str | None) -> str:
    v = (value or "").strip().lower()[:32]
    return SOURCE_ALIASES.get(v, v)


def band(score: int) -> str:
    """The contract's score scale (the reference's REP_* constants)."""
    if score < 0:
        return "unknown"
    if score < 20:
        return "malware"
    if score < 30:
        return "pua"
    if score < 70:
        return "unclassified"
    if score < 90:
        return "silent"
    if score < 100:
        return "trusted"
    return "allowed"


def effective(entry: HashListEntry, now: datetime | None = None) -> bool:
    """Active and not expired: what the agents get."""
    if entry.state != "active":
        return False
    return entry.expires_at is None or to_utc(entry.expires_at) > (now or utc_now())


def expired(entry: HashListEntry, now: datetime | None = None) -> bool:
    return entry.expires_at is not None and to_utc(entry.expires_at) <= (now or utc_now())


def _clean_name(value: str | None) -> str | None:
    if not value:
        return None
    name = "".join(c for c in value if no_control(c)).strip()[:MAX_NAME]
    return name or None


@dataclass
class Verdict:
    sha256: str
    status: str  # known | clean | unknown
    score: int
    category: str  # malware | pua | clean | unknown
    source: str  # hash_list | intel_feed | fleet | intel | none
    ttl: int
    name: str | None = None
    entry: HashListEntry | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    prevalence: int | None = None
    # source == "intel": the global verdict behind it (known | suspicious) and its category (console, alerting).
    global_status: str | None = None
    global_category: str | None = None
    # source == "intel_feed": True when the policy applies the feed in prevention (score 10/25), False when it only
    # alerts (score 40).
    feed_prevention: bool | None = None

    def suppression(self, detections: Iterable[str]) -> str:
        """``manual`` when an allow entry (>= 70) silences the request's identity detections of this file."""
        if self.entry is None or self.entry.list != "allow" or self.score < ALLOW_SCORE[0]:
            return "none"
        return "manual" if any(normalise_source(s) in IDENTITY_SOURCES for s in detections) else "none"

    def wire(self, suppression: str = "none") -> dict[str, Any]:
        """One element of the lookup response ``results`` (contract §7.3)."""
        out: dict[str, Any] = {
            "sha256": self.sha256,
            "status": self.status,
            "score": self.score,
            "category": self.category,
            "suppression": suppression,
            "ttl": self.ttl,
        }
        if self.name:
            out["name"] = self.name
        if self.first_seen is not None:
            out["firstSeen"] = int(to_utc(self.first_seen).timestamp())
        if self.last_seen is not None:
            out["lastSeen"] = int(to_utc(self.last_seen).timestamp())
        if self.prevalence is not None:
            out["prevalence"] = self.prevalence
        return out

    def view(self) -> dict[str, Any]:
        """The console's view: the wire fields plus where the opinion came from and its band."""
        out = self.wire()
        out.pop("firstSeen", None)
        out.pop("lastSeen", None)
        out["name"] = self.name
        out["source"] = self.source
        out["band"] = band(self.score)
        out["first_seen"] = int(to_utc(self.first_seen).timestamp()) if self.first_seen else None
        out["last_seen"] = int(to_utc(self.last_seen).timestamp()) if self.last_seen else None
        out["prevalence"] = self.prevalence
        if self.global_status is not None:
            out["global_status"] = self.global_status
            out["global_category"] = self.global_category
        if self.feed_prevention is not None:
            out["feed_prevention"] = self.feed_prevention
        return out


@dataclass(frozen=True)
class FleetVerdict:
    malware: bool
    name: str | None
    first_seen: datetime | None
    last_seen: datetime | None
    devices: int


def covers(scope: str, target: str | None, device: Device, groups: dict[str, dict[str, Any]]) -> bool:
    """Whether an entry of ``scope``/``target`` applies to ``device`` (``groups``: the tenant's dynamic group rules; a
    group not in it is static, ``device.group_name``)."""
    if scope == "tenant":
        return True
    if scope == "device":
        return target == str(device.id)
    if scope == "group":
        return target is not None and in_group(target, device, groups)
    return False


def list_entries(
    db: Session, tenant_id: uuid.UUID, hashes: list[str], now: datetime, device: Device | None = None
) -> dict[str, HashListEntry]:
    """Effective (active, unexpired) list entries of these hashes; with ``device``, only those that cover it."""
    if not hashes:
        return {}
    rows = list(
        db.execute(
            select(HashListEntry).where(
                HashListEntry.tenant_id == tenant_id,
                HashListEntry.sha256.in_(hashes),
                HashListEntry.state == "active",
                (HashListEntry.expires_at.is_(None)) | (HashListEntry.expires_at > now),
            )
        ).scalars()
    )
    if device is not None:
        groups = dynamic_rules(db, tenant_id) if any(e.scope == "group" for e in rows) else {}
        rows = [e for e in rows if covers(e.scope, e.scope_target, device, groups)]
    return {e.sha256: e for e in rows}


_FLEET_SQL = text(
    """
    SELECT s.sha256, min(s.first_seen), max(s.last_seen), count(DISTINCT s.device_id),
           count(DISTINCT s.device_id) FILTER (WHERE NOT s.pua),
           (array_agg(s.threat_name ORDER BY s.last_seen DESC) FILTER (WHERE NOT s.pua))[1],
           (array_agg(s.threat_name ORDER BY s.last_seen DESC) FILTER (WHERE s.pua))[1]
    FROM (
        SELECT a.summary->>'sha256' AS sha256, a.summary->>'threat_name' AS threat_name,
               lower(coalesce(a.summary->>'threat_type', '')) = 'pua' AS pua,
               a.first_seen, a.last_seen, a.device_id
        FROM alert a
        WHERE a.tenant_id = :tenant
          -- raw SQL: the session's hiding of deleted alerts (openedr.models) does not apply here
          AND a.deleted_at IS NULL
          AND (a.summary->>'sha256') <> ''
          AND (a.summary->>'sha256') = ANY(:hashes)
          AND a.status <> 'false_positive'
          AND coalesce(a.summary->>'threat_name', '') <> ''
          AND coalesce(a.summary->>'threat_source', '') NOT IN ('reputation', 'blocklist', 'behavioral')
          AND (a.source = 'detection' OR (a.source = 'av' AND a.summary->>'kind' = 'clean'))
          -- AMSI hashes name script buffers, not files: never a fleet opinion about a file hash.
          AND coalesce(a.summary->>'trigger', '') <> 'amsi'
    ) s
    GROUP BY s.sha256
    HAVING count(DISTINCT s.device_id) >= :min_devices
    """
)


def fleet_verdicts(
    db: Session, tenant_id: uuid.UUID, hashes: list[str], *, min_devices: int
) -> dict[str, FleetVerdict]:
    """Engine detections of these hashes in the tenant's alerts (one query, by ``ix_alert_tenant_sha256``),
    for hashes that at least ``min_devices`` distinct devices reported. Malware when that many devices
    reported it as malware; otherwise PUA (the PUA reports' name)."""
    if not hashes:
        return {}
    rows = db.execute(
        _FLEET_SQL, {"tenant": tenant_id, "hashes": list(hashes), "min_devices": max(1, min_devices)}
    ).all()
    out = {}
    for sha, first, last, devices, malware_devices, malware_name, pua_name in rows:
        malware = int(malware_devices) >= min_devices
        name = malware_name if malware else pua_name
        out[sha] = FleetVerdict(malware, _clean_name(name), first, last, int(devices))
    return out


def _ttl(base: int, entry: HashListEntry | None, now: datetime) -> int:
    """Never cache a verdict past its entry's expiry: removals then reach the agents in time."""
    if entry is None or entry.expires_at is None:
        return base
    left = int((to_utc(entry.expires_at) - now).total_seconds())
    return max(0, min(base, left))


def verdicts(
    db: Session,
    tenant_id: uuid.UUID,
    hashes: list[str],
    *,
    fleet: bool,
    fleet_min_devices: int,
    ttl: int,
    unknown_ttl: int,
    now: datetime | None = None,
    intel: bool = False,
    feed: bool = False,
    feed_prevention: Callable[[], bool] | None = None,
    device: Device | None = None,
) -> dict[str, Verdict]:
    """The verdict of every hash (each one answered, ``unknown`` when nobody has an opinion). ``feed_prevention``
    tells whether the device's policy applies the SEGARK feed in prevention; it is called only when a hash is in the
    feed (a policy resolution), and None means alert only (the console: no device). ``device``: the agent asking (its
    lookup sees only the allow entries whose scope covers it)."""
    now = now or utc_now()
    out: dict[str, Verdict] = {}
    for sha, entry in list_entries(db, tenant_id, hashes, now, device).items():
        if entry.list == "block":
            out[sha] = Verdict(
                sha,
                "known",
                entry.score,
                "malware",
                "hash_list",
                _ttl(ttl, entry, now),
                entry.name or BLOCKED_BY_ADMINISTRATOR,
                entry,
            )
        else:
            out[sha] = Verdict(
                sha, "clean", entry.score, "clean", "hash_list", _ttl(ttl, entry, now), entry.name, entry
            )
    rest = [h for h in hashes if h not in out]
    if feed and rest:
        from openedr.intel import feed as intel_feed

        hits = intel_feed.entries_for(db, rest, now)
        if hits:
            prevent = intel_feed.prevention_allowed(db, now) and feed_prevention is not None and feed_prevention()
            for sha, e in hits.items():
                left = max(0, min(ttl, int((to_utc(e.expires_at) - now).total_seconds())))
                if prevent:
                    out[sha] = Verdict(
                        sha,
                        "known",
                        intel_feed.PREVENTION_SCORE[e.verdict],
                        e.verdict,
                        "intel_feed",
                        left,
                        _clean_name(e.name),
                        feed_prevention=True,
                    )
                else:
                    # Alert only (as the K7 global verdict, A3): an unclassified score and category.
                    out[sha] = Verdict(
                        sha,
                        "known",
                        intel_feed.ALERT_SCORE,
                        "unknown",
                        "intel_feed",
                        left,
                        _clean_name(e.name),
                        global_status="known",
                        global_category=e.verdict,
                        feed_prevention=False,
                    )
    rest = [h for h in hashes if h not in out]
    if fleet and rest:
        for sha, f in fleet_verdicts(db, tenant_id, rest, min_devices=fleet_min_devices).items():
            out[sha] = Verdict(
                sha,
                "known",
                FLEET_MALWARE_SCORE if f.malware else FLEET_PUA_SCORE,
                "malware" if f.malware else "pua",
                "fleet",
                ttl,
                f.name,
                None,
                f.first_seen,
                f.last_seen,
                f.devices,
            )
    rest = [h for h in hashes if h not in out]
    if intel and rest:
        from openedr.intel import global_reputation

        for sha, row in global_reputation.lookup(db, rest).items():
            left = int(to_utc(row.expires_at).timestamp() - now.timestamp()) if row.expires_at else ttl
            # A3: an unclassified score and category: the engine neither blocks nor silences on a global
            # verdict. ``known`` raises a platform alert (gateway); ``suspicious`` is informative only.
            out[sha] = Verdict(
                sha,
                "known",
                global_reputation.score_of(row),
                "unknown",
                "intel",
                max(0, min(ttl, left)),
                _clean_name(row.name) if row.status == "known" else None,
                global_status=row.status,
                global_category=row.category,
            )
    for sha in hashes:
        if sha not in out:
            out[sha] = Verdict(sha, "unknown", -1, "unknown", "none", unknown_ttl)
    return out


# ------------------------------------------------------------------------------ console helpers


def usernames(db: Session, ids: Iterable[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {u.id: u.username for u in db.execute(select(User).where(User.id.in_(wanted))).scalars()}


def _ref(names: dict[uuid.UUID, str], user_id: uuid.UUID | None) -> dict[str, Any] | None:
    return None if user_id is None else {"id": str(user_id), "username": names.get(user_id)}


def entry_names(db: Session, entries: Iterable[HashListEntry]) -> dict[uuid.UUID, str]:
    """Usernames of the people in the entries and, for the ``device`` scope, the device's hostname (both by id)."""
    entries = list(entries)
    names = usernames(db, (u for e in entries for u in (e.created_by, e.approved_by, e.rejected_by, e.removed_by)))
    devices = {_device_id(e) for e in entries} - {None}
    if devices:
        names.update(db.execute(select(Device.id, Device.hostname).where(Device.id.in_(devices))).tuples().all())
    return names


def _device_id(e: HashListEntry) -> uuid.UUID | None:
    if e.scope != "device" or not e.scope_target:
        return None
    try:
        return uuid.UUID(e.scope_target)
    except ValueError:
        return None


def entry_view(e: HashListEntry, names: dict[uuid.UUID, str], now: datetime | None = None) -> dict[str, Any]:
    now = now or utc_now()
    return {
        "id": str(e.id),
        "sha256": e.sha256,
        "list": e.list,
        "score": e.score,
        "band": band(e.score),
        "name": e.name,
        "comment": e.comment,
        "state": e.state,
        "effective": effective(e, now),
        "expired": e.state in LIVE_HASH_STATES and expired(e, now),
        "expires_at": iso(e.expires_at),
        "created_by": _ref(names, e.created_by),
        "created_at": iso(e.created_at),
        "updated_at": iso(e.updated_at),
        "approved_by": _ref(names, e.approved_by),
        "approved_at": iso(e.approved_at),
        "rejected_by": _ref(names, e.rejected_by),
        "rejected_at": iso(e.rejected_at),
        "reject_reason": e.reject_reason,
        "removed_by": _ref(names, e.removed_by),
        "removed_at": iso(e.removed_at),
        "scope": e.scope,
        "scope_target": e.scope_target,
        "scope_hostname": names.get(dev) if (dev := _device_id(e)) else None,
        "policy_allow": bool(e.policy_allow),
        "quarantine_id": e.quarantine_id,
        "source_device_id": str(e.source_device_id) if e.source_device_id else None,
    }


def live_entry(db: Session, tenant_id: uuid.UUID, sha256: str) -> HashListEntry | None:
    """The hash's active or pending entry (at most one: ``uq_hash_list_entry_live``)."""
    return db.execute(
        select(HashListEntry).where(
            HashListEntry.tenant_id == tenant_id,
            HashListEntry.sha256 == sha256,
            HashListEntry.state.in_(LIVE_HASH_STATES),
        )
    ).scalar_one_or_none()


def policies_allowing(db: Session, tenant_id: uuid.UUID, sha256: str) -> list[dict[str, str]]:
    """Exclusions policies (published, enabled, not archived) whose ``allowlists.sha256_allow`` has the hash:
    a device they apply to allows it locally, and a block entry would contradict them."""
    rows = db.execute(
        select(Policy.id, Policy.name)
        .join(
            PolicyVersion,
            (PolicyVersion.policy_id == Policy.id) & (PolicyVersion.version == Policy.published_version),
        )
        .where(
            Policy.tenant_id == tenant_id,
            Policy.type == "exclusions",
            Policy.archived_at.is_(None),
            Policy.enabled.is_(True),
            PolicyVersion.content.contains({"allowlists": {"sha256_allow": [sha256]}}),
        )
        .order_by(Policy.is_base, Policy.priority, Policy.name)
    ).all()
    return [{"id": str(pid), "name": name} for pid, name in rows]


def expire_due(db: Session) -> set[uuid.UUID]:
    """Live entries past ``expires_at`` become ``removed`` (audited as the system). Returns the tenants
    whose block list changed (their devices need a recompile): an active block entry left, or an active allow entry
    (the tenant's exception to the SEGARK feed in av_blocklist). Safe in every API worker (SKIP LOCKED)."""
    now = utc_now()
    rows = (
        db.execute(
            select(HashListEntry)
            .where(
                HashListEntry.state.in_(LIVE_HASH_STATES),
                HashListEntry.expires_at.is_not(None),
                HashListEntry.expires_at <= now,
            )
            .order_by(HashListEntry.id)
            .limit(500)
            .with_for_update(skip_locked=True)
        )
        .scalars()
        .all()
    )
    tenants: set[uuid.UUID] = set()
    for e in rows:
        previous = e.state
        e.state = "removed"
        e.removed_at = now
        e.updated_at = now
        if previous == "active":
            tenants.add(e.tenant_id)
        audit.record(
            db,
            action="reputation.hash_expire",
            actor_type="system",
            actor_id="platform",
            tenant_id=e.tenant_id,
            target_type="hash_list_entry",
            target_id=str(e.id),
            detail={"sha256": e.sha256, "list": e.list, "state": previous, "expires_at": iso(e.expires_at)},
        )
    db.flush()
    return tenants
