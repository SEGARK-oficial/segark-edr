"""AV content rings, the content auto-rollback and the kill-switch entries (K3, agent
``docs/contratos/canais-conteudo-av.md``; docs/features/content-rings.md).

**Rings.** Content packs go through the SAME ordered release rings as the agent (``release_ring``; the first is the
internal ring, the second the canary, the others general), per content slot (``av_content.slot``) and
independently of the agent payload:

* the **first** ring follows the newest stored pack of the slot;
* each **next** ring receives its predecessor's pack once the content gate passed: the pack spent
  ``OPENEDR_CONTENT_RING_SOAK_HOURS`` in the predecessor, at least ``min_hosts`` of the predecessor's hosts report
  it installed (``<update content>``), none of them reports a refused content pack since (``content_rejected``),
  and at most ``OPENEDR_CONTENT_RING_MAX_DETECT_PCT`` % of them detected one of its NEW rules (rule ids in the pack
  and not in the slot's previous pack, matched with the alerts' ``rule_id``). With ``OPENEDR_CONTENT_RINGS_AUTO``
  the move is automatic; otherwise a platform administrator promotes (``promote``, audited, ``force`` skips the
  gate);
* a **withdrawn** pack is replaced at once by the newest usable pack below it; a platform administrator can
  **hold** a ring on the pack below its current one (``step_back``, pinned) and release it (``unpin``).

A ring's catalogs offer, per slot, the newest pack at or below the ring's pack that the ring's payload can load
(``av_content.pick`` with a ``ceiling``). Hosts never install a lower sequence (agent anti-rollback): stepping a
ring back only stops hosts that did not take the pack yet; those that did are covered by the kill-switch.

**Detection counting** (the gate's detection rate and the rollback signal, security review A1): a detection of a
new rule counts only on an active host that RUNS the pack (``<update content>`` at or above its sequence), seen
since the pack was imported; hosts are grouped by tenant and each tenant weighs at most
``floor(threshold / K) + 1`` hosts, where ``threshold`` is the number of hosts to exceed and ``K`` is
``OPENEDR_CONTENT_ROLLBACK_MIN_TENANTS`` (3) or the number of tenants that run the pack when fewer; and at least
``K`` distinct tenants must report the rule. So one tenant (whose agents can claim any ``rule_id``) can neither
block a promotion nor trigger a rollback on its own, while a single-tenant installation behaves as before
(``K`` = 1). Every alert status counts, ``false_positive`` included: an analyst closing a new rule's hits as false
positives is exactly the signal the gate and the rollback exist for.

**Rollback signal** (``check_rollback``, from the release-sync loop every ``OPENEDR_CONTENT_ROLLBACK_INTERVAL_S``):
when a new rule of a slot's newest pack (imported less than ``OPENEDR_CONTENT_ROLLBACK_MAX_AGE_H`` ago) was detected
in the last ``OPENEDR_CONTENT_ROLLBACK_WINDOW_S`` on more than ``OPENEDR_CONTENT_ROLLBACK_PCT`` % (and on at least
``OPENEDR_CONTENT_ROLLBACK_MIN_DEVICES``, weighted as above) of the hosts that run it, the job does NOT act
platform-wide by itself: it **pauses** the slot's track (no ring receives that pack or a newer one; rings that
already have it keep it) and opens a ``content_rollback_request`` (audited ``av_content.rollback_requested``, logged
as a warning). A platform administrator **confirms** it (``confirm_rollback``: the pack is withdrawn, every ring
falls back to N-1, the offending rule ids go into the platform-wide kill-switch with ``source = auto_rollback``) or
**dismisses** it (``dismiss_rollback``: the track resumes). One request per pack, ever.
"""

import json
import logging
import re
import struct
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from sqlalchemy import BigInteger, and_, case, cast, func, select
from sqlalchemy.orm import Session

from openedr import audit, av_content, release_rings
from openedr.logs import log_event
from openedr.models import (
    INCLUDE_DELETED,
    Alert,
    AvContentPack,
    AvSuppression,
    ContentRingState,
    ContentRollbackRequest,
    Device,
    DeviceUpdateStatus,
    ReleaseRing,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

logger = logging.getLogger("openedr.content_rings")

CONTENT_REJECTED = "content_rejected"  # the agent's updater code for a pack its content installer refused
RULE_FILE_EXT = (".yar", ".yara")
MAX_RULE_FILE = 32 * 1024 * 1024
RULE_DECL = re.compile(rb"(?m)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]{0,127})\b")
ROLLBACK_ACTION = "av_content.auto_rollback"  # the confirmed withdrawal (kept name: dashboards and alerts use it)
ROLLBACK_REQUESTED = "av_content.rollback_requested"
ROLLBACK_DISMISSED = "av_content.rollback_dismissed"


# ------------------------------------------------------------------------------ rules of a pack


def _namespace(name: str) -> str:
    """The engine's namespace of a rule file (20_av_engine rules.rs ``namespace_of``)."""
    for ext in (".yara", ".yar"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name.replace("/", ".")


@lru_cache(maxsize=64)
def pack_rules(sha256: str) -> frozenset[str]:
    """``namespace:identifier`` of every rule declared in the ``.yar`` files of a stored pack (immutable,
    SHA-addressed: cached). Empty when the file is missing or unreadable."""
    path = av_content.content_file(sha256)
    out: set[str] = set()
    try:
        with path.open("rb") as fh:
            head = fh.read(12)
            if len(head) < 12 or head[:8] != av_content.MAGIC:
                return frozenset()
            (length,) = struct.unpack("<I", head[8:12])
            if not 1 <= length <= av_content.MAX_HEADER:
                return frozenset()
            manifest = json.loads(fh.read(length)).get("manifest") or {}
            offset = 12 + length
            for f in manifest.get("files") or []:
                name, size = f.get("name"), f.get("size")
                if not isinstance(name, str) or not isinstance(size, int) or size < 0:
                    return frozenset(out)
                if name.endswith(RULE_FILE_EXT) and size <= MAX_RULE_FILE:
                    fh.seek(offset)
                    for m in RULE_DECL.finditer(fh.read(size)):
                        out.add(f"{_namespace(name)}:{m.group(1).decode()}")
                offset += size
    except (OSError, ValueError):
        return frozenset()
    return frozenset(out)


def identifier(rule_id: str) -> str:
    return rule_id.rsplit(":", 1)[-1]


def new_rules(pack: AvContentPack, previous: AvContentPack | None) -> frozenset[str]:
    """Rule identifiers declared by ``pack`` and not by ``previous`` (the slot's pack below it). Identifiers, not
    ``namespace:identifier``: how the engine namespaces the union of the slots is the engine's business."""
    mine = {identifier(r) for r in pack_rules(pack.sha256)}
    if previous is not None:
        mine -= {identifier(r) for r in pack_rules(previous.sha256)}
    return frozenset(mine)


# ------------------------------------------------------------------------------ hosts and detections


def _seq_of(slot: str) -> Any:
    """SQL: the sequence the device reports for ``slot`` (``<update content>``), 0 when absent."""
    raw = DeviceUpdateStatus.content[av_content.status_name(slot)].astext
    return case((raw.op("~")("^[0-9]{1,19}$"), cast(raw, BigInteger)), else_=0)


def _hosts_query(ring: str | None, assign: release_rings.Assignments | None) -> Any:
    query = (
        select(Device.id)
        .select_from(Device)
        .join(DeviceUpdateStatus, DeviceUpdateStatus.device_id == Device.id)
        .where(Device.state == "active")
    )
    if ring is not None and assign is not None:
        query = release_rings._with_group(query).where(
            release_rings.effective_ring_expr(assign.default, assign.names) == ring
        )
    return query


def running(db: Session, pack: AvContentPack, *, ring: str | None = None, assign: Any = None) -> int:
    """Active hosts (of ``ring``, when given) that report ``pack``'s slot at or above its sequence."""
    slot = av_content.slot(pack.channel)
    sub = _hosts_query(ring, assign).where(_seq_of(slot) >= pack.sequence).subquery()
    return int(db.execute(select(func.count()).select_from(sub)).scalar_one() or 0)


def refused_since(db: Session, since: datetime, *, ring: str, assign: Any) -> int:
    sub = (
        _hosts_query(ring, assign)
        .where(DeviceUpdateStatus.last_error == CONTENT_REJECTED, DeviceUpdateStatus.last_error_at >= since)
        .subquery()
    )
    return int(db.execute(select(func.count()).select_from(sub)).scalar_one() or 0)


def running_tenants(db: Session, pack: AvContentPack, *, ring: str | None = None, assign: Any = None) -> int:
    """Distinct tenants of the active hosts (of ``ring``) that run ``pack``."""
    slot = av_content.slot(pack.channel)
    query = (
        select(func.count(func.distinct(Device.tenant_id)))
        .select_from(Device)
        .join(DeviceUpdateStatus, DeviceUpdateStatus.device_id == Device.id)
        .where(Device.state == "active", _seq_of(slot) >= pack.sequence)
    )
    if ring is not None and assign is not None:
        query = release_rings._with_group(query).where(
            release_rings.effective_ring_expr(assign.default, assign.names) == ring
        )
    return int(db.execute(query).scalar_one() or 0)


def detections(
    db: Session,
    pack: AvContentPack,
    rules: frozenset[str],
    since: datetime,
    *,
    ring: str | None = None,
    assign: Any = None,
) -> dict[str, dict[uuid.UUID, int]]:
    """Per observed alert ``rule_id`` whose identifier is in ``rules``, per tenant: distinct active devices (of
    ``ring``) that RUN ``pack`` (their slot at or above its sequence) with such an alert seen since ``since`` and
    not before the pack was imported. Every alert status counts (see the module docstring)."""
    if not rules:
        return {}
    since = max(to_utc(since), to_utc(pack.imported_at)) if pack.imported_at else since
    slot = av_content.slot(pack.channel)
    rule_id = Alert.summary["rule_id"].astext
    ident = func.regexp_replace(rule_id, "^.*:", "")
    query = (
        select(rule_id, Device.tenant_id, func.count(func.distinct(Alert.device_id)))
        .select_from(Alert)
        .join(Device, and_(Device.id == Alert.device_id, Device.tenant_id == Alert.tenant_id))
        .join(DeviceUpdateStatus, DeviceUpdateStatus.device_id == Device.id)
        .where(
            Alert.last_seen >= since,
            Device.state == "active",
            ident.in_(sorted(rules)),
            _seq_of(slot) >= pack.sequence,
        )
        .group_by(rule_id, Device.tenant_id)
    )
    if ring is not None and assign is not None:
        query = release_rings._with_group(query).where(
            release_rings.effective_ring_expr(assign.default, assign.names) == ring
        )
    out: dict[str, dict[uuid.UUID, int]] = {}
    # Like every status, a deleted alert still counts (openedr/deletion.py): the rollback signal measures what the
    # new rules raised on the hosts, not how a tenant triaged it, and nobody reads these rows back.
    for r, tenant, n in db.execute(query.execution_options(**INCLUDE_DELETED)).all():
        if r:
            out.setdefault(r, {})[tenant] = int(n)
    return out


@dataclass(frozen=True)
class Weighed:
    """One rule's detections weighed across tenants (``weigh``)."""

    devices: int  # raw distinct devices
    weighted: int  # sum over tenants of min(devices, cap)
    tenants: int  # distinct tenants with at least one
    over: bool  # above the threshold, with enough tenants and devices

    def view(self) -> dict[str, int]:
        return {"devices": self.devices, "weighted": self.weighted, "tenants": self.tenants}


def tenants_needed(running_tenant_count: int) -> int:
    """K: ``OPENEDR_CONTENT_ROLLBACK_MIN_TENANTS``, or every tenant that runs the pack when fewer (at least 1)."""
    return max(1, min(get_settings().content_rollback_min_tenants, running_tenant_count))


def weigh(per_tenant: dict[uuid.UUID, int], *, hosts: int, pct: float, k: int, min_devices: int = 1) -> Weighed:
    """Over the threshold = the weighted count exceeds ``pct`` % of ``hosts`` and reaches ``min_devices``, with at
    least ``k`` distinct tenants. Each tenant weighs at most ``max(floor(T / k) + 1, ceil(min_devices / k))``, ``T``
    = pct % of hosts: crossing the threshold takes ``k`` tenants that each carry about 1/k of it."""
    threshold = pct * hosts / 100.0
    cap = max(int(threshold // k) + 1, -(-min_devices // k))
    weighted = sum(min(n, cap) for n in per_tenant.values())
    tenants = sum(1 for n in per_tenant.values() if n > 0)
    over = hosts > 0 and tenants >= k and weighted >= min_devices and weighted > threshold
    return Weighed(sum(per_tenant.values()), weighted, tenants, over)


# ------------------------------------------------------------------------------ gate and resolution


# The 15-second reconcile reuses a gate's counts this long (as release_rings); a manual promotion counts afresh.
GATE_CACHE_S = 60.0
_gate_cache: dict[tuple[Any, ...], tuple[float, tuple[int, int, int, tuple[str | None, Weighed | None]]]] = {}


def clear_gate_cache() -> None:
    _gate_cache.clear()


@dataclass
class ContentGate:
    source: str
    slot: str
    candidate: AvContentPack
    soak_hours: int
    elapsed_hours: float
    hosts: int
    min_hosts: int
    refused: int
    max_detect_pct: float
    worst_rule: str | None = None
    worst_devices: int = 0  # weighted (``weigh``)
    worst_tenants: int = 0
    tenants_needed: int = 1
    auto: bool = True
    blockers: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.blockers

    @property
    def detect_pct(self) -> float | None:
        return round(100.0 * self.worst_devices / self.hosts, 2) if self.hosts else None

    def view(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "candidate": {"id": str(self.candidate.id), "sequence": self.candidate.sequence},
            "soak_hours": self.soak_hours,
            "elapsed_hours": round(self.elapsed_hours, 1),
            "hosts": self.hosts,
            "min_hosts": self.min_hosts,
            "refused": self.refused,
            "max_detect_pct": self.max_detect_pct,
            "worst_rule": self.worst_rule,
            "detect_pct": self.detect_pct,
            "worst_tenants": self.worst_tenants,
            "tenants_needed": self.tenants_needed,
            "auto": self.auto,
            "passed": self.passed,
            "blockers": self.blockers,
        }


def evaluate_gate(
    db: Session,
    assign: release_rings.Assignments,
    source: ReleaseRing,
    pack: AvContentPack,
    previous: AvContentPack | None,
    since: datetime,
    now: datetime,
    *,
    fresh: bool = False,
) -> ContentGate:
    settings = get_settings()
    elapsed = max(0.0, (now - to_utc(since)).total_seconds() / 3600)
    key = (source.name, pack.id, int(to_utc(since).timestamp()), assign.default, tuple(sorted(assign.names)))
    hit = _gate_cache.get(key)
    if hit is not None and not fresh and hit[0] > time.monotonic():
        hosts, refused, k, worst = hit[1]
    else:
        hosts = running(db, pack, ring=source.name, assign=assign)
        refused = refused_since(db, since, ring=source.name, assign=assign)
        k = tenants_needed(running_tenants(db, pack, ring=source.name, assign=assign))
        found = detections(db, pack, new_rules(pack, previous), since, ring=source.name, assign=assign)
        pct = settings.content_ring_max_detect_pct
        weighed = {r: weigh(t, hosts=hosts, pct=pct, k=k) for r, t in found.items()}
        # The worst rule: one over the threshold first, then the heaviest.
        worst = max(weighed.items(), key=lambda kv: (kv[1].over, kv[1].weighted), default=(None, None))
        if len(_gate_cache) >= 256:
            _gate_cache.clear()
        _gate_cache[key] = (time.monotonic() + GATE_CACHE_S, (hosts, refused, k, worst))
    worst_w = worst[1]
    gate = ContentGate(
        source=source.name,
        slot=av_content.slot(pack.channel),
        candidate=pack,
        soak_hours=settings.content_ring_soak_hours,
        elapsed_hours=elapsed,
        hosts=hosts,
        min_hosts=source.min_hosts,
        refused=refused,
        max_detect_pct=settings.content_ring_max_detect_pct,
        worst_rule=worst[0],
        worst_devices=worst_w.weighted if worst_w else 0,
        worst_tenants=worst_w.tenants if worst_w else 0,
        tenants_needed=k,
        auto=settings.content_rings_auto,
    )
    if elapsed < gate.soak_hours:
        gate.blockers.append("soaking")
    if hosts < source.min_hosts:
        gate.blockers.append("too_few_hosts")
    if refused:
        gate.blockers.append("content_rejected")
    if worst_w is not None and worst_w.over:
        gate.blockers.append("detection_rate")
    return gate


@dataclass
class RingContent:
    ring: ReleaseRing
    slot: str
    pack: AvContentPack | None
    since: datetime | None
    pinned: bool = False
    gate: ContentGate | None = None
    notes: list[str] = field(default_factory=list)

    def view(self) -> dict[str, Any]:
        p = self.pack
        return {
            "ring": self.ring.name,
            "slot": self.slot,
            "pack": {"id": str(p.id), "channel": p.channel, "sequence": p.sequence, "version": p.version}
            if p
            else None,
            "since": iso(self.since),
            "pinned": self.pinned,
            "gate": self.gate.view() if self.gate else None,
            "notes": self.notes,
        }


@dataclass
class ContentResolution:
    rings: list[ReleaseRing]
    by_key: dict[tuple[str, str], RingContent]  # (ring, slot)

    def ceiling(self, ring: str) -> dict[str, int]:
        """Per slot, the highest sequence ``ring``'s catalogs may offer (a slot absent: nothing yet)."""
        return {s: rc.pack.sequence for (r, s), rc in self.by_key.items() if r == ring and rc.pack is not None}


def _below(slot_rows: list[AvContentPack], sequence: int) -> AvContentPack | None:
    """The newest stored (not withdrawn) pack of the slot below ``sequence``."""
    return next((r for r in slot_rows if r.withdrawn_at is None and r.sequence < sequence), None)


def _move(
    db: Session,
    st: ContentRingState,
    target: AvContentPack | None,
    reason: str,
    now: datetime,
    *,
    actor_type: str = "system",
    actor_id: str = "content-rings",
    tenant_id: uuid.UUID | None = None,
    ip: str | None = None,
    user_id: uuid.UUID | None = None,
) -> None:
    previous = st.pack_id
    st.pack_id, st.since, st.updated_at, st.updated_by = (target.id if target else None), now, now, user_id
    audit.record(
        db,
        action="content_ring.move",
        actor_type=actor_type,
        actor_id=actor_id,
        tenant_id=tenant_id,
        target_type="content_ring",
        target_id=f"{st.ring}:{st.slot}",
        ip=ip,
        detail={
            "ring": st.ring,
            "slot": st.slot,
            "reason": reason,
            "from": str(previous) if previous else None,
            "to": str(target.id) if target else None,
            "sequence": target.sequence if target else None,
        },
    )


def resolve(
    db: Session, *, apply: bool = True, now: datetime | None = None, ip: str | None = None
) -> ContentResolution:
    """Every (ring, slot)'s pack now; with ``apply`` the moves (first ring following the newest pack, the withdrawal
    fallback, automatic progressions) are written and audited. Callers that apply hold the catalog lock
    (``agent_updates.refresh_catalogs``)."""
    now = now or utc_now()
    rings = release_rings.ordered(db)
    rows = list(db.execute(select(AvContentPack).order_by(AvContentPack.sequence.desc())).scalars())
    by_id = {r.id: r for r in rows}
    by_slot: dict[str, list[AvContentPack]] = {}
    for r in rows:
        by_slot.setdefault(av_content.slot(r.channel), []).append(r)
    query = select(ContentRingState)
    if apply:
        query = query.with_for_update()
    states = {(s.ring, s.slot): s for s in db.execute(query).scalars()}
    paused = paused_slots(db)
    res = ContentResolution(rings, {})
    assign: release_rings.Assignments | None = None
    slots = sorted(set(by_slot) | {slot for _, slot in states})
    for slot in slots:
        slot_rows = by_slot.get(slot, [])
        newest = next((r for r in slot_rows if r.withdrawn_at is None), None)
        stop = paused.get(slot)  # a pending rollback request: nothing at or above this sequence moves on
        prev: RingContent | None = None
        for ring in rings:
            st = states.get((ring.name, slot))
            if st is None:
                st = ContentRingState(ring=ring.name, slot=slot, pack_id=None, since=now, pinned=False, updated_at=now)
                if apply:
                    db.add(st)
            current = by_id.get(st.pack_id) if st.pack_id else None
            rc = RingContent(ring, slot, current, st.since if current else None, bool(st.pinned))
            move: tuple[AvContentPack | None, str] | None = None
            if current is not None and current.withdrawn_at is not None:
                move = (_below(slot_rows, current.sequence), "withdrawn")
            elif st.pinned:
                if current is None:
                    rc.notes.append("pinned_missing")
            elif prev is None:
                if newest is not None and (current is None or newest.id != current.id):
                    if stop is not None and newest.sequence >= stop:
                        rc.notes.append("rollback_pending")
                    else:
                        move = (newest, "newest")
            elif prev.pack is not None and (current is None or prev.pack.sequence > current.sequence):
                cand = prev.pack
                if assign is None:
                    assign = release_rings.assignments(db)
                gate = evaluate_gate(
                    db, assign, prev.ring, cand, _below(slot_rows, cand.sequence), prev.since or now, now
                )
                if stop is not None and cand.sequence >= stop:
                    gate.blockers.append("rollback_pending")
                if gate.passed and gate.auto:
                    move = (cand, "progression")
                else:
                    rc.gate = gate
                    rc.notes.append("awaiting_promotion" if gate.passed else "gate_blocked")
            if move is not None:
                target, reason = move
                if apply:
                    _move(db, st, target, reason, now, ip=ip)
                rc.pack, rc.since = target, now
            res.by_key[(ring.name, slot)] = rc
            prev = rc
    if apply:
        db.flush()
    return res


def _state(db: Session, ring: str, slot: str) -> ContentRingState:
    from openedr.http import ApiError

    if db.get(ReleaseRing, ring) is None:
        raise ApiError(404, "not_found", "ring not found")
    st = db.get(ContentRingState, (ring, slot), with_for_update=True)
    if st is None:
        raise ApiError(404, "not_found", "no content for this ring and slot")
    return st


def promote(db: Session, ring: str, slot: str, *, force: bool, user_id: uuid.UUID, ip: str | None) -> RingContent:
    """Give ``ring`` its predecessor's pack now (the gate must pass unless ``force``); unpins the ring."""
    from openedr.http import ApiError

    now = utc_now()
    rings = release_rings.ordered(db)
    names = [r.name for r in rings]
    if ring not in names or names.index(ring) == 0:
        raise ApiError(409, "invalid_ring", "the first ring follows the newest pack; promote a later ring")
    source = rings[names.index(ring) - 1]
    st = _state(db, ring, slot)
    src = db.get(ContentRingState, (source.name, slot))
    cand = db.get(AvContentPack, src.pack_id) if src is not None and src.pack_id else None
    if cand is None or cand.withdrawn_at is not None:
        raise ApiError(409, "nothing_to_promote", "the previous ring has no usable pack for this slot")
    current = db.get(AvContentPack, st.pack_id) if st.pack_id else None
    if current is not None and current.sequence >= cand.sequence:
        raise ApiError(409, "nothing_to_promote", "the ring already has this pack or a newer one")
    stop = paused_slots(db).get(slot)
    if stop is not None and cand.sequence >= stop:
        # Not even with force: the administrator decides the rollback request first.
        raise ApiError(409, "rollback_pending", "a rollback request pauses this slot: confirm or dismiss it first")
    slot_rows = list(
        db.execute(
            select(AvContentPack)
            .where(AvContentPack.channel.in_(av_content.slot_channels(slot)))
            .order_by(AvContentPack.sequence.desc())
        ).scalars()
    )
    gate = evaluate_gate(
        db, release_rings.assignments(db), source, cand, _below(slot_rows, cand.sequence), src.since, now, fresh=True
    )
    if not gate.passed and not force:
        raise ApiError(409, "gate_blocked", "the content gate did not pass: " + ", ".join(gate.blockers))
    st.pinned = False
    _move(
        db,
        st,
        cand,
        "forced" if not gate.passed else "promotion",
        now,
        actor_type="user",
        actor_id=str(user_id),
        ip=ip,
        user_id=user_id,
    )
    db.flush()
    return RingContent(source, slot, cand, now, False, gate)


def step_back(db: Session, ring: str, slot: str, *, user_id: uuid.UUID, ip: str | None) -> None:
    """Hold ``ring`` on the pack below its current one (pinned). Hosts that already took the current pack keep it
    (anti-rollback); the kill-switch covers them."""
    from openedr.http import ApiError

    st = _state(db, ring, slot)
    current = db.get(AvContentPack, st.pack_id) if st.pack_id else None
    if current is None:
        raise ApiError(409, "nothing_to_step_back", "the ring has no pack for this slot")
    slot_rows = list(
        db.execute(
            select(AvContentPack)
            .where(AvContentPack.channel.in_(av_content.slot_channels(slot)))
            .order_by(AvContentPack.sequence.desc())
        ).scalars()
    )
    st.pinned = True
    _move(
        db,
        st,
        _below(slot_rows, current.sequence),
        "step_back",
        utc_now(),
        actor_type="user",
        actor_id=str(user_id),
        ip=ip,
        user_id=user_id,
    )
    db.flush()


def unpin(db: Session, ring: str, slot: str, *, user_id: uuid.UUID, ip: str | None) -> None:
    st = _state(db, ring, slot)
    if st.pinned:
        st.pinned, st.updated_at, st.updated_by = False, utc_now(), user_id
        audit.record(
            db,
            action="content_ring.unpin",
            actor_type="user",
            actor_id=str(user_id),
            tenant_id=None,
            target_type="content_ring",
            target_id=f"{ring}:{slot}",
            ip=ip,
            detail={"ring": ring, "slot": slot},
        )
        db.flush()


# ------------------------------------------------------------------------------ kill-switch entries


def suppression_view(row: AvSuppression) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "scope": "global" if row.tenant_id is None else "tenant",
        "kind": row.kind,
        "value": row.value,
        "reason": row.reason,
        "source": row.source,
        "pack_id": str(row.pack_id) if row.pack_id else None,
        "created_at": iso(row.created_at),
        "removed_at": iso(row.removed_at),
    }


def add_suppression(
    db: Session,
    *,
    tenant_id: uuid.UUID | None,
    kind: str,
    value: str,
    reason: str,
    source: str = "manual",
    pack_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
) -> tuple[AvSuppression, bool]:
    """The live entry for (scope, kind, value), created when missing. ``(row, created)``."""
    q = select(AvSuppression).where(
        AvSuppression.kind == kind,
        AvSuppression.value == value,
        AvSuppression.removed_at.is_(None),
        AvSuppression.tenant_id.is_(None) if tenant_id is None else AvSuppression.tenant_id == tenant_id,
    )
    existing = db.execute(q).scalars().first()
    if existing is not None:
        return existing, False
    row = AvSuppression(
        tenant_id=tenant_id,
        kind=kind,
        value=value,
        reason=reason[:256],
        source=source,
        pack_id=pack_id,
        created_by=user_id,
        created_at=utc_now(),
    )
    db.add(row)
    db.flush()
    return row, True


# ------------------------------------------------------------------------------ auto-rollback


@dataclass
class RollbackDecision:
    pack: AvContentPack
    hosts: int
    tenants: int
    offending: dict[str, Weighed]


def paused_slots(db: Session) -> dict[str, int]:
    """Per slot with a pending rollback request, the lowest sequence it pauses."""
    rows = db.execute(
        select(ContentRollbackRequest.slot, func.min(ContentRollbackRequest.sequence))
        .where(ContentRollbackRequest.status == "pending")
        .group_by(ContentRollbackRequest.slot)
    ).all()
    return {slot: int(seq) for slot, seq in rows}


def rollback_candidates(db: Session, now: datetime | None = None) -> list[RollbackDecision]:
    """Per slot of the ``signatures`` family, the newest stored pack whose new rules fire above the threshold
    (weighed per tenant, only on hosts that run it) and that has no rollback request yet."""
    settings = get_settings()
    now = now or utc_now()
    since = now - timedelta(seconds=settings.content_rollback_window_s)
    rows = list(db.execute(select(AvContentPack).order_by(AvContentPack.sequence.desc())).scalars())
    requested = set(db.execute(select(ContentRollbackRequest.pack_id)).scalars())
    by_slot: dict[str, list[AvContentPack]] = {}
    for r in rows:
        by_slot.setdefault(av_content.slot(r.channel), []).append(r)
    out: list[RollbackDecision] = []
    for slot, all_rows in sorted(by_slot.items()):
        if av_content.family(slot) != "signatures":
            continue
        # Only the newest pack EVER imported in the slot (withdrawn ones included): after a rollback, N-1 is the
        # pack the fleet already ran, never a new one, and the job must not cascade down the slot's history.
        if all_rows[0].withdrawn_at is not None:
            continue
        slot_rows = [r for r in all_rows if r.withdrawn_at is None]
        pack = slot_rows[0]
        if pack.id in requested:  # one request per pack, ever: a decided one is never reopened
            continue
        if to_utc(pack.imported_at) < now - timedelta(hours=settings.content_rollback_max_age_h):
            continue
        rules = new_rules(pack, slot_rows[1] if len(slot_rows) > 1 else None)
        hosts = running(db, pack)
        if not rules or not hosts:
            continue
        tenants = running_tenants(db, pack)
        k = tenants_needed(tenants)
        found = detections(db, pack, rules, since)
        offending = {}
        for r, per_tenant in found.items():
            w = weigh(
                per_tenant,
                hosts=hosts,
                pct=settings.content_rollback_pct,
                k=k,
                min_devices=settings.content_rollback_min_devices,
            )
            if w.over:
                offending[r] = w
        if offending:
            out.append(RollbackDecision(pack, hosts, tenants, offending))
    return out


def open_request(db: Session, decision: RollbackDecision, now: datetime | None = None) -> ContentRollbackRequest:
    """Pause the slot's track and ask a platform administrator (audited, logged as a warning)."""
    settings = get_settings()
    pack = decision.pack
    row = ContentRollbackRequest(
        pack_id=pack.id,
        slot=av_content.slot(pack.channel),
        sequence=pack.sequence,
        status="pending",
        hosts=decision.hosts,
        tenants=decision.tenants,
        offending={r: w.view() for r, w in sorted(decision.offending.items())},
        created_at=now or utc_now(),
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        action=ROLLBACK_REQUESTED,
        actor_type="system",
        actor_id="content-rollback",
        tenant_id=None,
        target_type="av_content_pack",
        target_id=str(pack.id),
        detail={
            "request": str(row.id),
            "channel": pack.channel,
            "sequence": pack.sequence,
            "sha256": pack.sha256,
            "hosts": decision.hosts,
            "tenants": decision.tenants,
            "offending": row.offending,
            "threshold_pct": settings.content_rollback_pct,
            "window_s": settings.content_rollback_window_s,
        },
    )
    log_event(
        logger,
        logging.WARNING,
        "content.rollback_requested",
        channel=pack.channel,
        sequence=pack.sequence,
        hosts=decision.hosts,
        rules=",".join(sorted(decision.offending)),
    )
    return row


def check_rollback(db: Session, now: datetime | None = None) -> list[uuid.UUID]:
    """The rollback job: opens a request (pausing the slot's track) per pack over the threshold; returns those packs'
    ids. It never withdraws or suppresses by itself. Off with ``OPENEDR_CONTENT_ROLLBACK_ENABLED=false``."""
    if not get_settings().content_rollback_enabled:
        return []
    opened: list[uuid.UUID] = []
    for d in rollback_candidates(db, now):
        open_request(db, d, now)
        opened.append(d.pack.id)
    return opened


def request_view(row: ContentRollbackRequest, pack: AvContentPack | None = None) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "pack": {"id": str(row.pack_id), "channel": pack.channel if pack else None, "sequence": row.sequence},
        "slot": row.slot,
        "status": row.status,
        "hosts": row.hosts,
        "tenants": row.tenants,
        "offending": row.offending,
        "created_at": iso(row.created_at),
        "decided_at": iso(row.decided_at),
        "decision_reason": row.decision_reason,
    }


def _pending(db: Session, request_id: uuid.UUID) -> ContentRollbackRequest:
    from openedr.http import ApiError

    row = db.get(ContentRollbackRequest, request_id, with_for_update=True)
    if row is None:
        raise ApiError(404, "not_found", "rollback request not found")
    if row.status != "pending":
        raise ApiError(409, "invalid_state", "rollback request already decided")
    return row


def confirm_rollback(
    db: Session, request_id: uuid.UUID, *, user_id: uuid.UUID, ip: str | None, reason: str = ""
) -> tuple[ContentRollbackRequest, AvContentPack | None]:
    """A platform administrator confirms: the pack is withdrawn (every ring falls back to N-1), the offending rules
    are suppressed platform-wide, the devices are recompiled and the catalogs refreshed. The caller commits and then
    deletes the pack's file. Returns the request and the pack withdrawn now (None if it already was)."""
    from openedr import agent_updates  # circular at import time

    settings = get_settings()
    row = _pending(db, request_id)
    now = utc_now()
    row.status, row.decided_at, row.decided_by, row.decision_reason = "confirmed", now, user_id, reason[:256]
    pack = db.get(AvContentPack, row.pack_id, with_for_update=True)
    withdrawn = None
    added: list[AvSuppression] = []
    if pack is not None:
        if pack.withdrawn_at is None:
            pack.withdrawn_at = now
            withdrawn = pack
        for rule, w in sorted(row.offending.items()):
            text = (
                f"rollback {pack.channel} {pack.sequence}: {w.get('devices')} of {row.hosts} hosts, "
                f"{w.get('tenants')} tenants in {settings.content_rollback_window_s // 60} min"
            )
            sup, created = add_suppression(
                db,
                tenant_id=None,
                kind="rule",
                value=rule,
                reason=text,
                source="auto_rollback",
                pack_id=pack.id,
                user_id=user_id,
            )
            if created:
                added.append(sup)
    audit.record(
        db,
        action=ROLLBACK_ACTION,
        actor_type="user",
        actor_id=str(user_id),
        tenant_id=None,
        target_type="av_content_pack",
        target_id=str(row.pack_id),
        ip=ip,
        detail={
            "request": str(row.id),
            "channel": pack.channel if pack else None,
            "sequence": row.sequence,
            "sha256": pack.sha256 if pack else None,
            "hosts": row.hosts,
            "tenants": row.tenants,
            "offending": row.offending,
            "suppressed": [r.value for r in added],
            "reason": row.decision_reason,
        },
    )
    log_event(logger, logging.WARNING, "content.rollback_confirmed", sequence=row.sequence, slot=row.slot)
    db.flush()
    release_rings._recompile_all(db)  # av_suppress reaches every device that announces it
    agent_updates.refresh_catalogs(db, actor_type="user", actor_id=str(user_id), reason=ROLLBACK_ACTION, ip=ip)
    return row, withdrawn


def dismiss_rollback(
    db: Session, request_id: uuid.UUID, *, user_id: uuid.UUID, ip: str | None, reason: str
) -> ContentRollbackRequest:
    """A platform administrator dismisses (a real outbreak, say): the track resumes; nothing is suppressed."""
    from openedr import agent_updates  # circular at import time

    row = _pending(db, request_id)
    row.status, row.decided_at, row.decided_by, row.decision_reason = "dismissed", utc_now(), user_id, reason[:256]
    audit.record(
        db,
        action=ROLLBACK_DISMISSED,
        actor_type="user",
        actor_id=str(user_id),
        tenant_id=None,
        target_type="av_content_pack",
        target_id=str(row.pack_id),
        ip=ip,
        detail={"request": str(row.id), "sequence": row.sequence, "slot": row.slot, "reason": row.decision_reason},
    )
    db.flush()
    agent_updates.refresh_catalogs(db, actor_type="user", actor_id=str(user_id), reason=ROLLBACK_DISMISSED, ip=ip)
    return row


def rollback_requests(db: Session, *, pending_only: bool = False, limit: int = 50) -> list[dict[str, Any]]:
    query = select(ContentRollbackRequest, AvContentPack).outerjoin(
        AvContentPack, AvContentPack.id == ContentRollbackRequest.pack_id
    )
    if pending_only:
        query = query.where(ContentRollbackRequest.status == "pending")
    query = query.order_by(ContentRollbackRequest.created_at.desc()).limit(limit)
    return [request_view(r, p) for r, p in db.execute(query).all()]


def status(db: Session) -> dict[str, Any]:
    res = resolve(db, apply=False)
    return {
        "rings": [r.name for r in res.rings],
        "items": [rc.view() for rc in res.by_key.values()],
        "auto": get_settings().content_rings_auto,
        "soak_hours": get_settings().content_ring_soak_hours,
        "max_detect_pct": get_settings().content_ring_max_detect_pct,
        "min_tenants": get_settings().content_rollback_min_tenants,
        "rollbacks": rollback_requests(db),
    }
