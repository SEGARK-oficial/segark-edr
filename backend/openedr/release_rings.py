"""Release rings: which agent version each device runs, ring by ring (Onda 4 round 2, team REL).

Agent contract §8.2, §8.8 and §16; docs/features/release-rings.md.

* **Rings** (``release_ring``) are platform-wide and ordered (``position``): one stack serves one company, so
  every tenant's devices share the same rings (audit M2; a tenant administrator sees and assigns only his own
  devices and groups, and the gate's host counts are shown to platform administrators only). A device belongs to its own
  ``device.release_ring``, else to its group's ring (``release_ring_group``, per tenant), else to the default
  ring. Migration 0023 creates one ring, ``broad`` (default): with a single ring everything behaves as before.
* **Per (ring, arch)** (``release_ring_state``) the platform records the release the ring's catalog lists:

  - the **first** ring follows the per-arch release selection (``install_links.selections``: channel and
    latest / N-1 / pinned), exactly what a single-ring platform served;
  - each **next** ring receives its predecessor's release once the predecessor passed its **gate**: the
    release spent ``soak_hours`` in it, it has at least ``min_hosts`` hosts of that architecture (audit M2: no
    passing "on time alone" unless ``min_hosts`` is 0), at least ``min_healthy_pct`` % of them run it with a
    healthy update check, and none of them reports a rolled-back install (``promote_rolled_back``: the
    progression freezes without anyone acting). Only hosts that **really follow** the ring count (audit M3:
    an agent that accepts the schema-2 ``updating`` chunk follows its assigned ring; an older one follows the
    ring it reports reading, else the default ring's ring-less URL). The counts are one SQL aggregate, cached
    ``GATE_CACHE_S`` (audit M4: the 15-second reconcile never loads the devices). ``auto_progress`` on the
    predecessor moves it by itself; otherwise a platform administrator promotes it (``promote``, always with
    fresh counts), with the same gate unless forced (audited);
  - progression only moves **forward**; a **withdrawn** release is replaced at once by the newest usable one
    below it (the kill switch, as for a withdrawn pin). When the withdrawn release was a pinned ring's, the
    replacement keeps the pin (progression must not move the ring forward on its own) but **never** inherits
    its downgrade authorisation: ``downgrade_until`` is cleared, audited (``downgrade_revoked``) and the
    capable agents' ``updating`` chunks are recompiled; an administrator pins again if a downgrade is still
    wanted;
  - a platform administrator can **pin** a ring to a release (progression leaves it alone) and, with the pin,
    **request a downgrade** authorisation for a short time (at most ``MAX_DOWNGRADE_HOURS``; a reason and a fresh
    TOTP code, audit M1). A second, independent platform administrator approves it (four eyes, fresh TOTP
    code); only then ``downgrade_until`` is set and the signed ``updating`` chunk of the ring's capable agents
    carries ``allow_downgrade_to`` (contract §8.8). A request nobody approves lapses after
    ``DOWNGRADE_REQUEST_TTL``.

``resolve`` is evaluated by every ``agent_updates.refresh_catalogs`` (API changes, release-sync runs and its
15-second reconcile), under the catalog lock, so automatic progression needs no scheduler of its own.
"""

import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import BigInteger, Integer, and_, case, cast, func, literal, not_, or_, select, text, update
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from openedr import audit
from openedr.agent_release import ARCHES as LINUX_ARCHES
from openedr.agent_release import TARGETS as ARCHES
from openedr.agent_release import WINDOWS_TARGET, device_target, version_key
from openedr.device_health import update_bad_expr, update_warning_expr
from openedr.install_links import Selection, in_channel, selections
from openedr.models import AgentRelease, Device, ReleaseRing, ReleaseRingGroup, ReleaseRingState
from openedr.timeutil import iso, to_utc, utc_now

RING_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
MAX_RINGS = 8
# The platform's cap on a downgrade authorisation (the agent refuses anything beyond 7 days from now).
MAX_DOWNGRADE_HOURS = 72
DEFAULT_DOWNGRADE_HOURS = 24
# A downgrade request waits this long for its second administrator, then lapses (audit M1).
DOWNGRADE_REQUEST_TTL = timedelta(hours=24)
# Contract §16: the ``updating`` schema that carries ``ring`` and ``allow_downgrade_*``; sent only to agents
# that announce it in ``<update updatingSchema>``.
UPDATING_SCHEMA_RINGS = 2
ROLLED_BACK = "promote_rolled_back"
_DIGITS = re.compile(r"[0-9]{1,12}")


class RingError(ValueError):
    """A ring operation refused; ``code`` is the API error code."""

    def __init__(self, code: str, message: str, gate: "Gate | None" = None) -> None:
        super().__init__(message)
        self.code = code
        self.gate = gate


def valid_ring(name: Any) -> bool:
    return isinstance(name, str) and bool(RING_RE.fullmatch(name))


def ordered(db: Session) -> list[ReleaseRing]:
    return list(db.execute(select(ReleaseRing).order_by(ReleaseRing.position)).scalars())


def default_name(rings: list[ReleaseRing]) -> str:
    """The default ring (the last one if none is flagged, which the unique index and the API prevent)."""
    for r in rings:
        if r.is_default:
            return r.name
    return rings[-1].name if rings else "broad"


# ------------------------------------------------------------------------------ assignments


@dataclass
class Assignments:
    default: str
    names: set[str]
    groups: dict[tuple[uuid.UUID, str], str] = field(default_factory=dict)

    def ring_of(self, device: Device) -> str:
        return self.source_of(device)[0]

    def source_of(self, device: Device) -> tuple[str, str]:
        """``(ring, how)``: ``device`` (its own), ``group`` or ``default``."""
        if device.release_ring and device.release_ring in self.names:
            return device.release_ring, "device"
        ring = self.groups.get((device.tenant_id, device.group_name or ""))
        if ring and ring in self.names:
            return ring, "group"
        return self.default, "default"

    def effective_of(self, device: Device) -> str:
        """The ring whose catalog the device's agent really reads (audit M3): its assigned ring when the agent
        accepts the schema-2 ``updating`` chunk (it carries the ring); otherwise the ring it reports reading
        (``<update ring>``, the URL its installer wrote), else the default ring (the ring-less URL)."""
        if updating_schema(device) >= UPDATING_SCHEMA_RINGS:
            return self.ring_of(device)
        reported = reported_ring(device)
        return reported if reported in self.names else self.default

    def group_ring(self, tenant_id: uuid.UUID, group: str | None) -> str:
        ring = self.groups.get((tenant_id, group or ""))
        return ring if ring and ring in self.names else self.default


def assignments(db: Session, tenant_id: uuid.UUID | None = None) -> Assignments:
    rings = ordered(db)
    query = select(ReleaseRingGroup)
    if tenant_id is not None:
        query = query.where(ReleaseRingGroup.tenant_id == tenant_id)
    groups = {(g.tenant_id, g.group_name): g.ring for g in db.execute(query).scalars()}
    return Assignments(default_name(rings), {r.name for r in rings}, groups)


# ------------------------------------------------------------------------------ gate


@dataclass
class Gate:
    """Whether ``source``'s release may move to the next ring now."""

    source: str
    candidate_id: uuid.UUID
    candidate: str
    soak_hours: int
    elapsed_hours: float
    hosts: int
    healthy: int
    required_pct: int
    rolled_back: int
    auto: bool
    min_hosts: int = 0
    blockers: list[str] = field(default_factory=list)

    @property
    def healthy_pct(self) -> float | None:
        return round(100.0 * self.healthy / self.hosts, 1) if self.hosts else None

    @property
    def passed(self) -> bool:
        return not self.blockers

    def view(self, counts: bool = True) -> dict[str, Any]:
        """``counts`` False (a tenant administrator, audit M2): the platform-wide host counts are left out (they
        include other tenants' hosts); the verdict and its blockers stay."""
        return {
            "source": self.source,
            "candidate": {"id": str(self.candidate_id), "version": self.candidate},
            "soak_hours": self.soak_hours,
            "elapsed_hours": round(self.elapsed_hours, 1),
            "hosts": self.hosts if counts else None,
            "healthy": self.healthy if counts else None,
            "healthy_pct": self.healthy_pct if counts else None,
            "required_pct": self.required_pct,
            "min_hosts": self.min_hosts,
            "rolled_back": self.rolled_back if counts else None,
            "auto": self.auto,
            "passed": self.passed,
            "blockers": self.blockers,
        }


# Audit M4: the gate's counts (one aggregate per ring, arch and candidate) are reused this long by the
# 15-second reconcile, the console's GET and the install scripts; a manual promotion always counts afresh.
GATE_CACHE_S = 60.0
_GATE_CACHE_MAX = 256
_gate_cache: dict[tuple[Any, ...], tuple[float, tuple[int, int, int]]] = {}


def clear_gate_cache() -> None:
    _gate_cache.clear()


def _snap_text(*path: str) -> ColumnElement[Any]:
    value: Any = Device.status_snapshot
    for key in path[:-1]:
        value = value[key]
    return value[path[-1]].astext


def effective_ring_expr(default: str, names: set[str]) -> ColumnElement[Any]:
    """SQL twin of :meth:`Assignments.effective_of` (needs the outer join on ``release_ring_group``)."""
    raw = _snap_text("update", "updatingSchema")
    schema = case((raw.op("~")("^[0-9]{1,3}$"), cast(raw, Integer)), else_=1)
    assigned = func.coalesce(Device.release_ring, ReleaseRingGroup.ring, literal(default))
    reported = _snap_text("update", "ring")
    return case(
        (schema >= UPDATING_SCHEMA_RINGS, assigned),
        (reported.in_(sorted(names)), reported),
        else_=literal(default),
    )


def _with_group(query: Any) -> Any:
    return query.outerjoin(
        ReleaseRingGroup,
        and_(ReleaseRingGroup.tenant_id == Device.tenant_id, ReleaseRingGroup.group_name == Device.group_name),
    )


def gate_counts(
    db: Session, assign: Assignments, ring: str, arch: str, release: AgentRelease, since: datetime
) -> tuple[int, int, int]:
    """``(hosts, healthy, rolled back)`` of the active hosts of ``arch`` that really follow ``ring``: one aggregate
    in the database, never the devices themselves (audit M3, M4). *Healthy* = they run ``release`` (``<update
    agentVersion>``, else the status' version) and their ``update`` check is neither bad nor warning (the SQL
    twins of ``device_health.update_check``)."""
    up_version = func.nullif(_snap_text("update", "agentVersion"), "")
    version = func.coalesce(up_version, Device.agent_version)
    healthy = and_(
        version == release.version,
        Device.last_status_at.isnot(None),
        not_(func.coalesce(update_bad_expr(), False)),
        not_(func.coalesce(update_warning_expr(), False)),
    )
    error_at = _snap_text("update", "lastErrorAt")
    error_at_n = case((error_at.op("~")("^[0-9]{1,12}$"), cast(error_at, BigInteger)), else_=0)
    rolled = or_(
        _snap_text("update", "lastResult") == f"failed:{ROLLED_BACK}",
        and_(_snap_text("update", "lastError") == ROLLED_BACK, error_at_n >= int(to_utc(since).timestamp())),
    )
    query = _with_group(
        select(
            func.count(),
            func.count().filter(func.coalesce(healthy, False)),
            func.count().filter(func.coalesce(rolled, False)),
        ).select_from(Device)
    ).where(
        Device.state == "active",
        target_hosts(arch),
        effective_ring_expr(assign.default, assign.names) == ring,
    )
    hosts, ok, back = db.execute(query).one()
    return int(hosts or 0), int(ok or 0), int(back or 0)


def evaluate_gate(
    db: Session,
    assign: Assignments,
    source: ReleaseRing,
    arch: str,
    release: AgentRelease,
    since: datetime,
    now: datetime,
    *,
    fresh: bool = False,
) -> Gate:
    elapsed = max(0.0, (now - to_utc(since)).total_seconds() / 3600)
    key = (source.name, arch, release.id, int(to_utc(since).timestamp()), assign.default, tuple(sorted(assign.names)))
    hit = _gate_cache.get(key)
    if hit is not None and not fresh and hit[0] > time.monotonic():
        hosts, healthy, rolled = hit[1]
    else:
        hosts, healthy, rolled = gate_counts(db, assign, source.name, arch, release, since)
        if len(_gate_cache) >= _GATE_CACHE_MAX:
            _gate_cache.clear()
        _gate_cache[key] = (time.monotonic() + GATE_CACHE_S, (hosts, healthy, rolled))
    gate = Gate(
        source=source.name,
        candidate_id=release.id,
        candidate=release.version,
        soak_hours=source.soak_hours,
        elapsed_hours=elapsed,
        hosts=hosts,
        healthy=healthy,
        required_pct=source.min_healthy_pct,
        rolled_back=rolled,
        auto=source.auto_progress,
        min_hosts=source.min_hosts,
    )
    if elapsed < source.soak_hours:
        gate.blockers.append("soaking")
    if hosts < source.min_hosts:
        gate.blockers.append("too_few_hosts")
    if rolled:
        gate.blockers.append("rolled_back")
    if hosts and 100 * healthy < source.min_healthy_pct * hosts:
        gate.blockers.append("unhealthy")
    return gate


# ------------------------------------------------------------------------------ resolution


@dataclass
class RingRelease:
    ring: ReleaseRing
    arch: str
    release: AgentRelease | None
    since: datetime | None
    pinned: bool = False
    downgrade_until: datetime | None = None
    gate: Gate | None = None
    notes: list[str] = field(default_factory=list)
    # A downgrade authorisation waiting for its second administrator, or the approved one's provenance.
    downgrade_request: dict[str, Any] | None = None

    def view(self, counts: bool = True) -> dict[str, Any]:
        r = self.release
        return {
            "arch": self.arch,
            "release": {"id": str(r.id), "version": r.version, "channel": r.channel} if r else None,
            "since": iso(self.since),
            "pinned": self.pinned,
            "downgrade_until": iso(self.downgrade_until),
            "downgrade_request": self.downgrade_request,
            "gate": self.gate.view(counts) if self.gate else None,
            "notes": self.notes,
        }


@dataclass
class Resolution:
    rings: list[ReleaseRing]
    by_key: dict[tuple[str, str], RingRelease]
    # A downgrade authorisation expired or was revoked here (a withdrawn pinned release): the capable agents'
    # ``updating`` chunks must drop it.
    downgrade_changed: bool = False

    def get(self, arch: str, ring: str) -> RingRelease | None:
        return self.by_key.get((arch, ring))

    @property
    def default(self) -> str:
        return default_name(self.rings)


def _below(rows: list[AgentRelease], arch: str, release: AgentRelease, channel: str) -> AgentRelease | None:
    """The newest promoted, usable release of ``arch`` below ``release`` (the withdrawal kill switch)."""
    floor = version_key(release.version)
    candidates = [
        r
        for r in rows
        if r.arch == arch
        and r.withdrawn_at is None
        and r.promoted_at is not None
        and in_channel(r, channel)
        and version_key(r.version) < floor
    ]
    return max(candidates, key=lambda r: version_key(r.version), default=None)


def _approved_base(
    rings: list[ReleaseRing],
    ring: ReleaseRing,
    arch: str,
    candidate: AgentRelease,
    states: dict[tuple[str, str], ReleaseRingState],
    by_id: dict[uuid.UUID, AgentRelease],
) -> AgentRelease | None:
    """The release an empty ring may start from at once: the one the nearest later ring already serves (it went
    through every gate up to there, this ring's place included). A pinned ring is an exception of its own, not a
    base; neither is a release newer than the predecessor's candidate (the ring would start ahead of the ring that
    feeds it)."""
    ceiling = version_key(candidate.version)
    for later in rings[rings.index(ring) + 1 :]:
        st = states.get((later.name, arch))
        release = by_id.get(st.release_id) if st is not None and st.release_id and not st.pinned else None
        if release is not None and release.withdrawn_at is None and version_key(release.version) <= ceiling:
            return release
    return None


def target_hosts(arch: str) -> ColumnElement[bool]:
    """The devices of a release target (the Linux architecture, or the Windows hosts of ``windows-x86_64``): the SQL
    twin of ``agent_release.device_target``."""
    if arch == WINDOWS_TARGET:
        return and_(Device.os == "windows", Device.arch.in_(("x86_64", "amd64", "x64", WINDOWS_TARGET)))
    return and_(Device.os != "windows", Device.arch == arch)


def _fleet_has_hosts(db: Session, arch: str) -> bool:
    """Whether any active host of this target exists on the platform (if none does, a release has nothing to be
    staged against: the first one reaches every ring, as on a platform that is being set up)."""
    query = select(Device.id).where(Device.state == "active", target_hosts(arch)).limit(1)
    return db.execute(query).first() is not None


def resolve(
    db: Session,
    *,
    apply: bool = True,
    now: datetime | None = None,
    sels: dict[str, Selection] | None = None,
    ip: str | None = None,
    fresh: bool = False,
) -> Resolution:
    """Every (arch, ring)'s release now; with ``apply`` the moves (first ring following the selection, the
    withdrawal kill switch, automatic progressions, expired downgrade authorisations) are written and
    audited. Callers that apply hold the catalog lock (``agent_updates.refresh_catalogs``)."""
    now = now or utc_now()
    rings = ordered(db)
    sels = sels if sels is not None else selections(db)
    rows = list(db.execute(select(AgentRelease)).scalars())
    by_id = {r.id: r for r in rows}
    query = select(ReleaseRingState)
    if apply:
        query = query.with_for_update()
    states = {(s.ring, s.arch): s for s in db.execute(query).scalars()}
    res = Resolution(rings, {})
    assign: Assignments | None = None
    for arch in ARCHES:
        sel = sels.get(arch) or Selection(arch=arch)
        prev: RingRelease | None = None
        for ring in rings:
            st = states.get((ring.name, arch))
            if st is None:
                st = ReleaseRingState(ring=ring.name, arch=arch, release_id=None, since=now, pinned=False)
                if apply:
                    db.add(st)
            current = by_id.get(st.release_id) if st.release_id else None
            rr = RingRelease(ring, arch, current, st.since if st.release_id else None, st.pinned, st.downgrade_until)
            if st.downgrade_until is not None and to_utc(st.downgrade_until) <= now:
                rr.downgrade_until = None
                res.downgrade_changed = True
                if apply:
                    clear_downgrade(st)
            elif (
                st.downgrade_until is None
                and st.downgrade_requested_at is not None
                and to_utc(st.downgrade_requested_at) + DOWNGRADE_REQUEST_TTL <= now
            ):
                if apply:  # nobody approved it in time: it lapses (nothing was ever authorised)
                    clear_downgrade(st)
            else:
                rr.downgrade_request = request_view(st)
            move: tuple[AgentRelease | None, str] | None = None
            if prev is None and not st.pinned:
                if (sel.release.id if sel.release else None) != st.release_id:
                    move = (sel.release, "selection")
            elif current is not None and current.withdrawn_at is not None:
                move = (_below(rows, arch, current, sel.channel), "withdrawn")
            elif st.pinned:
                if current is None:
                    rr.notes.append("pinned_missing")
            elif prev is not None and prev.release is not None:
                cand = prev.release
                base = None
                if current is None:
                    # An empty ring (just created, or its state was lost) starts from a release that is already
                    # approved for it, never from the predecessor's candidate while that one is still being
                    # judged: the release a later ring already serves, or (nothing installed yet for this
                    # target: there is nothing to stage against) the predecessor's. Otherwise it waits for the
                    # predecessor's gate like any progression, and says so (``awaiting_base``).
                    base = _approved_base(rings, ring, arch, cand, states, by_id)
                    if base is None and not _fleet_has_hosts(db, arch):
                        base = cand
                if base is not None:
                    move = (base, "initial")
                elif current is None or (
                    cand.id != current.id and version_key(cand.version) > version_key(current.version)
                ):
                    if assign is None:
                        assign = assignments(db)
                    gate = evaluate_gate(db, assign, prev.ring, arch, cand, prev.since or now, now, fresh=fresh)
                    if gate.hosts == 0 and prev.ring.min_hosts == 0:
                        rr.notes.append("empty_ring")
                    if gate.passed and prev.ring.auto_progress:
                        move = (cand, "initial" if current is None else "progression")
                    else:
                        rr.gate = gate
                        if current is None:
                            rr.notes.append("awaiting_base")
                        rr.notes.append("awaiting_promotion" if gate.passed else "gate_blocked")
            if move is not None:
                target, reason = move
                detail: dict[str, Any] = {}
                if reason == "withdrawn" and st.pinned:
                    # A2: the authorisation was given for the pinned release, not for whatever is below it.
                    detail["pinned"] = True
                    if rr.downgrade_until is not None or st.downgrade_until is not None:
                        detail["downgrade_revoked"] = iso(st.downgrade_until)
                        res.downgrade_changed = True
                    elif st.downgrade_requested_at is not None:
                        detail["downgrade_request_dropped"] = True
                    rr.downgrade_until, rr.downgrade_request = None, None
                    if apply:
                        clear_downgrade(st)
                if apply:
                    _move(
                        db, st, target, reason, now, actor_type="system", actor_id="release-rings", ip=ip, detail=detail
                    )
                rr.release, rr.since = target, now
            res.by_key[(arch, ring.name)] = rr
            prev = rr
    if apply:
        db.flush()
    return res


def clear_downgrade(st: ReleaseRingState) -> None:
    """No downgrade authorisation, active or requested, on this (ring, arch)."""
    st.downgrade_until = None
    st.downgrade_hours = st.downgrade_reason = None
    st.downgrade_requested_by = st.downgrade_requested_at = st.downgrade_approved_by = None


def request_view(st: ReleaseRingState) -> dict[str, Any] | None:
    if st.downgrade_requested_at is None:
        return None
    return {
        "hours": st.downgrade_hours,
        "reason": st.downgrade_reason,
        "requested_by": str(st.downgrade_requested_by) if st.downgrade_requested_by else None,
        "requested_at": iso(st.downgrade_requested_at),
        "expires_at": iso(to_utc(st.downgrade_requested_at) + DOWNGRADE_REQUEST_TTL)
        if st.downgrade_until is None
        else None,
        "approved_by": str(st.downgrade_approved_by) if st.downgrade_approved_by else None,
    }


def _move(
    db: Session,
    st: ReleaseRingState,
    target: AgentRelease | None,
    reason: str,
    now: datetime,
    *,
    actor_type: str,
    actor_id: str | None,
    ip: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    before = db.get(AgentRelease, st.release_id) if st.release_id else None
    st.release_id = target.id if target else None
    st.since = now
    st.updated_at = now
    audit.record(
        db,
        action="release_ring.advance",
        actor_type=actor_type,
        actor_id=actor_id,
        tenant_id=None,
        target_type="release_ring",
        target_id=f"{st.ring}/{st.arch}",
        ip=ip,
        detail={
            "ring": st.ring,
            "arch": st.arch,
            "reason": reason,
            "from": before.version if before else None,
            "to": target.version if target else None,
            **(detail or {}),
        },
    )


# ------------------------------------------------------------------------------ what agents get


@dataclass
class RingContext:
    """What the policy compiler needs per device: its ring and the active downgrade authorisations."""

    assign: Assignments
    downgrades: dict[tuple[str, str], tuple[str, int]]  # (ring, arch) -> (version, until unix)

    def updating_fields(self, device: Device) -> dict[str, Any]:
        """The schema-2 fields of this device's ``updating`` chunk (contract §16, §8.8)."""
        ring = self.assign.ring_of(device)
        out: dict[str, Any] = {"ring": ring}
        dg = self.downgrades.get((ring, device_target(device.os, device.arch) or ""))
        if dg is not None:
            out["allow_downgrade_to"], out["allow_downgrade_until"] = dg
        return out

    def key(self, device: Device) -> tuple[Any, ...]:
        ring = self.assign.ring_of(device)
        return (ring, self.downgrades.get((ring, device_target(device.os, device.arch) or "")))


def ring_context(db: Session, tenant_id: uuid.UUID | None = None, now: datetime | None = None) -> RingContext:
    now = now or utc_now()
    rows = db.execute(
        select(ReleaseRingState, AgentRelease.version)
        .join(AgentRelease, AgentRelease.id == ReleaseRingState.release_id)
        .where(ReleaseRingState.pinned.is_(True), ReleaseRingState.downgrade_until.is_not(None))
    ).all()
    downgrades = {
        (st.ring, st.arch): (version, int(to_utc(st.downgrade_until).timestamp()))
        for st, version in rows
        if st.downgrade_until is not None and to_utc(st.downgrade_until) > now
    }
    return RingContext(assignments(db, tenant_id), downgrades)


def updating_schema(device: Device) -> int:
    """The highest ``updating`` schema the device's agent accepts (``<update updatingSchema>``; absent = 1)."""
    up = (device.status_snapshot or {}).get("update")
    raw = up.get("updatingSchema") if isinstance(up, dict) else None
    return int(raw) if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 3 else 1


def reported_ring(device: Device) -> str | None:
    """The ring whose catalog the agent says it read (``<update ring>``), if any."""
    up = (device.status_snapshot or {}).get("update")
    raw = up.get("ring") if isinstance(up, dict) else None
    return raw if valid_ring(raw) else None


# Why a ring offers no release for a target (``Planned.reason``), most specific first.
_MISSING_NOTES = ("pinned_missing", "awaiting_base")
NO_RELEASE = "no_release"


@dataclass(frozen=True)
class Planned:
    """One target of an install plan: the release the ring's catalog offers for it, or why there is none
    (``pinned_missing``: the ring is pinned to a release that no longer exists; ``awaiting_base``: a new ring that
    waits for its predecessor's gate; ``no_release``: nothing usable is selected, or it was withdrawn with nothing
    below it)."""

    target: str
    release: AgentRelease | None
    pinned: bool = False
    reason: str | None = None

    def view(self) -> dict[str, Any]:
        r = self.release
        return {
            "target": self.target,
            "release": (
                {"id": str(r.id), "version": r.version, "channel": r.channel, "sha256": r.sha256, "size": r.size}
                if r is not None
                else None
            ),
            "pinned": self.pinned,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class InstallPlan:
    """What a host installs and then follows: its ring and, per release target, the release that ring's update
    catalog offers. One answer for the preview, the install scripts, the Windows MSI, the provisioning document
    and the catalog itself, so a host is never installed on a release its own updater would not be offered."""

    ring: str
    is_default: bool
    source: str  # device | group | default: how the ring was chosen
    targets: dict[str, Planned]

    @property
    def url_ring(self) -> str | None:
        """The ring an installer writes into the updater's URL: None for the default ring (the ring-less URL)."""
        return None if self.is_default else self.ring

    @property
    def linux(self) -> list[AgentRelease]:
        """The Linux releases of the plan, by architecture (what an install script lists)."""
        return [p.release for t, p in sorted(self.targets.items()) if t in LINUX_ARCHES and p.release is not None]

    @property
    def windows(self) -> AgentRelease | None:
        planned = self.targets.get(WINDOWS_TARGET)
        return planned.release if planned is not None else None

    def missing(self, targets: tuple[str, ...] = ARCHES) -> list[Planned]:
        return [p for t, p in sorted(self.targets.items()) if t in targets and p.release is None]

    def problem(self, targets: tuple[str, ...]) -> str:
        """Why the ring has nothing to install for ``targets`` (the message of a ``not_ready`` answer)."""
        why = ", ".join(f"{p.target}: {p.reason}" for p in self.missing(targets)) or NO_RELEASE
        return f"the {self.ring} ring offers no agent release ({why})"

    def view(self) -> dict[str, Any]:
        return {
            "ring": self.ring,
            "is_default": self.is_default,
            "source": self.source,
            "targets": [p.view() for _, p in sorted(self.targets.items())],
        }

    def audit(self) -> dict[str, Any]:
        """The plan as an audit record keeps it: the ring and, per target, the version and digest."""
        return {
            "ring": self.ring,
            "ring_source": self.source,
            "plan": {
                t: ({"version": p.release.version, "sha256": p.release.sha256} if p.release else {"reason": p.reason})
                for t, p in sorted(self.targets.items())
            },
        }


def _planned(target: str, rr: RingRelease | None) -> Planned:
    release = rr.release if rr is not None and rr.release is not None and rr.release.withdrawn_at is None else None
    if release is not None:
        return Planned(target, release, pinned=bool(rr and rr.pinned))
    notes = rr.notes if rr is not None else []
    reason = next((n for n in _MISSING_NOTES if n in notes), NO_RELEASE)
    return Planned(target, None, pinned=bool(rr and rr.pinned), reason=reason)


def install_plan(
    db: Session,
    tenant_id: uuid.UUID,
    group: str | None = None,
    *,
    device: Device | None = None,
    res: Resolution | None = None,
) -> InstallPlan:
    """The install plan of a host of ``tenant_id``: a known ``device``'s own ring (device > group > default), else
    the ring of ``group`` (None: the default ring). The releases are the ring's own, with one ring as with many: a
    pinned ring installs its pin, and a ring that offers nothing says why instead of borrowing the selection (a
    host installed above its ring's release could not be brought back: the updater refuses downgrades)."""
    res = res if res is not None else resolve(db, apply=False)
    assign = assignments(db, tenant_id)
    if device is not None:
        ring, source = assign.source_of(device)
    else:
        ring = assign.group_ring(tenant_id, group)
        source = "group" if assign.groups.get((tenant_id, group or "")) == ring else "default"
    return InstallPlan(
        ring=ring,
        is_default=ring == res.default,
        source=source,
        targets={t: _planned(t, res.get(t, ring)) for t in ARCHES},
    )


@dataclass
class Usage:
    """Where each release stands, three different facts the console must never mix: the release the per-target
    **selection** resolves to (what the first ring is fed), the **rings** whose catalog offers it, and the hosts
    that **report running** it (with the denominator and the newest report, so a count is never read without its
    base)."""

    selected: set[uuid.UUID]
    rings: dict[uuid.UUID, list[str]]
    installed: dict[tuple[str, str], tuple[int, datetime | None]]  # (target, version) -> hosts, newest status
    hosts: dict[str, int]  # target -> active hosts
    reporting: dict[str, int]  # target -> active hosts that report a version

    def view(self, release: AgentRelease) -> dict[str, Any]:
        hosts, newest = self.installed.get((release.arch, release.version), (0, None))
        return {
            "selected": release.id in self.selected,
            "rings": self.rings.get(release.id, []),
            "installed": {
                "hosts": hosts,
                "of": self.hosts.get(release.arch, 0),
                "reporting": self.reporting.get(release.arch, 0),
                "last_reported_at": iso(newest),
            },
        }


def usage(db: Session, tenant_id: uuid.UUID | None = None, res: Resolution | None = None) -> Usage:
    """``tenant_id``: the host counts are that tenant's (a tenant administrator, audit M2); None: the platform's."""
    res = res if res is not None else resolve(db, apply=False)
    rings: dict[uuid.UUID, list[str]] = {}
    for ring in res.rings:
        for arch in ARCHES:
            rr = res.get(arch, ring.name)
            if rr is not None and rr.release is not None and rr.release.withdrawn_at is None:
                rings.setdefault(rr.release.id, []).append(ring.name)
    selected = {s.release.id for s in selections(db).values() if s.release is not None}
    version = func.coalesce(func.nullif(_snap_text("update", "agentVersion"), ""), Device.agent_version)
    target = case(*((target_hosts(arch), literal(arch)) for arch in ARCHES), else_=None)
    query = select(target, version, func.count(), func.max(Device.last_status_at)).where(Device.state == "active")
    if tenant_id is not None:
        query = query.where(Device.tenant_id == tenant_id)
    installed: dict[tuple[str, str], tuple[int, datetime | None]] = {}
    hosts: dict[str, int] = {}
    reporting: dict[str, int] = {}
    for arch, ver, n, newest in db.execute(query.group_by(target, version)).all():
        if arch is None:
            continue
        hosts[arch] = hosts.get(arch, 0) + n
        if ver:
            reporting[arch] = reporting.get(arch, 0) + n
            installed[(arch, ver)] = (n, newest)
    return Usage(selected, rings, installed, hosts, reporting)


# ------------------------------------------------------------------------------ administration


def _recompile_all(db: Session) -> None:
    """Recompile every tenant's active devices (a ring's downgrade or assignments changed)."""
    from openedr.policy.compiler import compile_tenant

    for (tenant_id,) in db.execute(select(Device.tenant_id).where(Device.state == "active").distinct()).all():
        compile_tenant(db, tenant_id)


def _audit(
    db: Session,
    action: str,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID | None,
    target: str,
    ip: str | None,
    detail: dict[str, Any],
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(user_id),
        tenant_id=tenant_id,
        target_type="release_ring",
        target_id=target,
        ip=ip,
        detail=detail,
    )


def _renumber(db: Session, rings: list[ReleaseRing]) -> None:
    """Positions 0..n-1 in list order (two passes: ``position`` is unique)."""
    for i, r in enumerate(rings):
        r.position = 2000 + i
    db.flush()
    for i, r in enumerate(rings):
        r.position = i
    db.flush()


def lock(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('release_ring'))"))


def create_ring(
    db: Session,
    *,
    name: str,
    position: int | None,
    soak_hours: int,
    min_healthy_pct: int,
    auto_progress: bool,
    description: str | None,
    user_id: uuid.UUID,
    min_hosts: int = 1,
    tenant_id: uuid.UUID | None,
    ip: str | None,
) -> ReleaseRing:
    if not valid_ring(name):
        raise RingError("invalid_request", "ring name: [a-z0-9][a-z0-9_-]{0,31}")
    lock(db)
    rings = ordered(db)
    if any(r.name == name for r in rings):
        raise RingError("conflict", f"ring {name} already exists")
    if len(rings) >= MAX_RINGS:
        raise RingError("conflict", f"at most {MAX_RINGS} rings")
    at = len(rings) if position is None else max(0, min(position, len(rings)))
    ring = ReleaseRing(
        name=name,
        position=1000 + len(rings),
        is_default=False,
        soak_hours=soak_hours,
        min_healthy_pct=min_healthy_pct,
        min_hosts=min_hosts,
        auto_progress=auto_progress,
        description=description,
        updated_by=user_id,
    )
    db.add(ring)
    db.flush()
    rings.insert(at, ring)
    _renumber(db, rings)
    _audit(
        db,
        "release_ring.create",
        user_id,
        tenant_id,
        name,
        ip,
        {
            "position": at,
            "soak_hours": soak_hours,
            "min_healthy_pct": min_healthy_pct,
            "min_hosts": min_hosts,
            "auto_progress": auto_progress,
        },
    )
    return ring


def update_ring(
    db: Session,
    name: str,
    changes: dict[str, Any],
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID | None,
    ip: str | None,
) -> ReleaseRing:
    lock(db)
    rings = ordered(db)
    ring = next((r for r in rings if r.name == name), None)
    if ring is None:
        raise RingError("not_found", "unknown ring")
    keys = ("position", "is_default", "soak_hours", "min_healthy_pct", "min_hosts", "auto_progress", "description")
    before = {k: getattr(ring, k) for k in keys}
    for key in ("soak_hours", "min_healthy_pct", "min_hosts", "auto_progress", "description"):
        if key in changes and changes[key] is not None:
            setattr(ring, key, changes[key])
    if changes.get("is_default") is True and not ring.is_default:
        db.execute(update(ReleaseRing).where(ReleaseRing.is_default.is_(True)).values(is_default=False))
        db.flush()
        ring.is_default = True
    elif changes.get("is_default") is False and ring.is_default:
        raise RingError("conflict", "make another ring the default instead")
    if changes.get("position") is not None and changes["position"] != ring.position:
        rings.remove(ring)
        rings.insert(max(0, min(int(changes["position"]), len(rings))), ring)
        _renumber(db, rings)
    ring.updated_by, ring.updated_at = user_id, utc_now()
    db.flush()
    after = {k: getattr(ring, k) for k in before}
    _audit(db, "release_ring.update", user_id, tenant_id, name, ip, {"before": before, "after": after})
    if before["is_default"] != after["is_default"]:
        _recompile_all(db)
    return ring


def delete_ring(db: Session, name: str, *, user_id: uuid.UUID, tenant_id: uuid.UUID | None, ip: str | None) -> None:
    lock(db)
    rings = ordered(db)
    ring = next((r for r in rings if r.name == name), None)
    if ring is None:
        raise RingError("not_found", "unknown ring")
    if ring.is_default:
        raise RingError("conflict", "the default ring cannot be deleted (make another ring the default first)")
    devices = db.execute(select(Device.id).where(Device.release_ring == name)).all()
    db.delete(ring)
    db.flush()
    rings.remove(ring)
    _renumber(db, rings)
    _audit(db, "release_ring.delete", user_id, tenant_id, name, ip, {"devices_moved_to_default": len(devices)})
    _recompile_all(db)


def pin(
    db: Session,
    ring: str,
    arch: str,
    release_id: uuid.UUID,
    *,
    downgrade_hours: int | None,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID | None,
    ip: str | None,
    reason: str | None = None,
    now: datetime | None = None,
) -> None:
    """Pin ``ring``/``arch`` to a release. With ``downgrade_hours`` it also **requests** the downgrade
    authorisation (contract §8.8): nothing reaches the agents until another platform administrator approves it
    (:func:`approve_downgrade`). A new pin replaces any authorisation, requested or active."""
    now = now or utc_now()
    lock(db)
    if db.get(ReleaseRing, ring) is None:
        raise RingError("not_found", "unknown ring")
    release = db.get(AgentRelease, release_id)
    if release is None or release.arch != arch:
        raise RingError("invalid_request", f"needs the id of a {arch} release")
    if release.withdrawn_at is not None:
        raise RingError("withdrawn", "a withdrawn release cannot be pinned")
    if downgrade_hours is not None and not 1 <= downgrade_hours <= MAX_DOWNGRADE_HOURS:
        raise RingError("invalid_request", f"downgrade_hours: 1 to {MAX_DOWNGRADE_HOURS}")
    st = db.get(ReleaseRingState, (ring, arch), with_for_update=True)
    if st is None:
        st = ReleaseRingState(ring=ring, arch=arch, since=now)
        db.add(st)
    before = db.get(AgentRelease, st.release_id) if st.release_id else None
    had_downgrade = st.downgrade_until is not None
    st.pinned = True
    clear_downgrade(st)
    if downgrade_hours:
        st.downgrade_hours, st.downgrade_reason = downgrade_hours, reason
        st.downgrade_requested_by, st.downgrade_requested_at = user_id, now
    st.updated_by, st.updated_at = user_id, now
    if st.release_id != release.id:
        st.release_id, st.since = release.id, now
    db.flush()
    _audit(
        db,
        "release_ring.pin",
        user_id,
        tenant_id,
        f"{ring}/{arch}",
        ip,
        {
            "ring": ring,
            "arch": arch,
            "from": before.version if before else None,
            "to": release.version,
            "downgrade_requested_hours": downgrade_hours,
            "reason": reason,
            "downgrade_revoked": had_downgrade,
        },
    )
    if had_downgrade:
        _recompile_all(db)


def approve_downgrade(
    db: Session,
    ring: str,
    arch: str,
    *,
    approver: Any,
    tenant_id: uuid.UUID | None,
    ip: str | None,
    now: datetime | None = None,
) -> None:
    """Four eyes on a downgrade (audit M1): an administrator independent of the requester
    (``security.require_independent_approver``) turns the pending request into ``downgrade_until`` = now +
    the requested hours; the ring's capable agents' ``updating`` chunks then carry it."""
    from openedr.api.security import require_independent_approver

    now = now or utc_now()
    lock(db)
    st = db.get(ReleaseRingState, (ring, arch), with_for_update=True)
    if st is None or not st.pinned or st.downgrade_requested_at is None or st.downgrade_until is not None:
        raise RingError("not_found", "no downgrade request waits for approval on this ring and architecture")
    if to_utc(st.downgrade_requested_at) + DOWNGRADE_REQUEST_TTL <= now:
        raise RingError("conflict", "the downgrade request lapsed: pin again to ask for a new one")
    release = db.get(AgentRelease, st.release_id) if st.release_id else None
    if release is None or release.withdrawn_at is not None:
        raise RingError("withdrawn", "the pinned release is gone or withdrawn")
    require_independent_approver(db, approver, st.downgrade_requested_by, st.downgrade_requested_at)
    hours = min(st.downgrade_hours or DEFAULT_DOWNGRADE_HOURS, MAX_DOWNGRADE_HOURS)
    st.downgrade_until = now + timedelta(hours=hours)
    st.downgrade_approved_by = approver.id
    st.updated_by, st.updated_at = approver.id, now
    db.flush()
    _audit(
        db,
        "release_ring.downgrade_approve",
        approver.id,
        tenant_id,
        f"{ring}/{arch}",
        ip,
        {
            "ring": ring,
            "arch": arch,
            "to": release.version,
            "hours": hours,
            "requested_by": str(st.downgrade_requested_by),
            "reason": st.downgrade_reason,
            "downgrade_until": iso(st.downgrade_until),
        },
    )
    _recompile_all(db)


def cancel_downgrade(
    db: Session, ring: str, arch: str, *, user_id: uuid.UUID, tenant_id: uuid.UUID | None, ip: str | None
) -> None:
    """Reject a pending downgrade request or revoke an approved authorisation (the pin stays)."""
    lock(db)
    st = db.get(ReleaseRingState, (ring, arch), with_for_update=True)
    if st is None or (st.downgrade_requested_at is None and st.downgrade_until is None):
        raise RingError("not_found", "no downgrade authorisation on this ring and architecture")
    was_active = st.downgrade_until is not None
    clear_downgrade(st)
    st.updated_by, st.updated_at = user_id, utc_now()
    db.flush()
    _audit(
        db,
        "release_ring.downgrade_revoke" if was_active else "release_ring.downgrade_reject",
        user_id,
        tenant_id,
        f"{ring}/{arch}",
        ip,
        {"ring": ring, "arch": arch},
    )
    if was_active:
        _recompile_all(db)


def unpin(
    db: Session, ring: str, arch: str, *, user_id: uuid.UUID, tenant_id: uuid.UUID | None, ip: str | None
) -> None:
    lock(db)
    st = db.get(ReleaseRingState, (ring, arch), with_for_update=True)
    if st is None or not st.pinned:
        raise RingError("not_found", "the ring is not pinned for this architecture")
    had_downgrade = st.downgrade_until is not None
    clear_downgrade(st)
    st.pinned, st.updated_by, st.updated_at = False, user_id, utc_now()
    db.flush()
    _audit(db, "release_ring.unpin", user_id, tenant_id, f"{ring}/{arch}", ip, {"ring": ring, "arch": arch})
    if had_downgrade:
        _recompile_all(db)


def promote(
    db: Session,
    ring: str,
    arch: str,
    *,
    force: bool,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID | None,
    ip: str | None,
    reason: str | None = None,
    now: datetime | None = None,
) -> Gate:
    """Manual progression: the previous ring's release moves into ``ring`` if the previous ring passed its
    gate (``force``: anyway, audited with the gate)."""
    now = now or utc_now()
    lock(db)
    res = resolve(db, apply=True, now=now, ip=ip, fresh=True)
    names = [r.name for r in res.rings]
    if ring not in names:
        raise RingError("not_found", "unknown ring")
    i = names.index(ring)
    if i == 0:
        raise RingError("conflict", "the first ring follows the release selection")
    st = db.get(ReleaseRingState, (ring, arch), with_for_update=True)
    if st is None or st.pinned:
        raise RingError("conflict", "the ring is pinned for this architecture: unpin it first")
    prev, cur = res.get(arch, names[i - 1]), res.get(arch, ring)
    assert prev is not None and cur is not None
    cand = prev.release
    if cand is None or (cur.release is not None and version_key(cand.version) <= version_key(cur.release.version)):
        raise RingError("conflict", "nothing newer to promote from the previous ring")
    gate = evaluate_gate(db, assignments(db), prev.ring, arch, cand, prev.since or now, now, fresh=True)
    if not gate.passed and not force:
        raise RingError(
            "gate_blocked", f"the {prev.ring.name} ring has not passed its gate: {', '.join(gate.blockers)}", gate
        )
    _move(
        db,
        st,
        cand,
        "manual_forced" if not gate.passed else "manual",
        now,
        actor_type="user",
        actor_id=str(user_id),
        ip=ip,
        detail={"gate": gate.view(), "forced": force, "operator_reason": reason},
    )
    db.flush()
    return gate


def set_device_ring(db: Session, device: Device, ring: str | None) -> None:
    if ring is not None and db.get(ReleaseRing, ring) is None:
        raise RingError("invalid_request", "unknown ring")
    device.release_ring = ring
    db.flush()


def set_group_ring(db: Session, tenant_id: uuid.UUID, group: str, ring: str | None) -> None:
    row = db.get(ReleaseRingGroup, (tenant_id, group), with_for_update=True)
    if ring is None:
        if row is not None:
            db.delete(row)
    else:
        if db.get(ReleaseRing, ring) is None:
            raise RingError("invalid_request", "unknown ring")
        if row is None:
            db.add(ReleaseRingGroup(tenant_id=tenant_id, group_name=group, ring=ring))
        else:
            row.ring, row.updated_at = ring, utc_now()
    db.flush()


# ------------------------------------------------------------------------------ views


def ring_view(
    ring: ReleaseRing,
    res: Resolution,
    counts: dict[str, int],
    following: dict[str, int] | None = None,
    platform: bool = True,
) -> dict[str, Any]:
    return {
        "name": ring.name,
        "position": ring.position,
        "is_default": ring.is_default,
        "soak_hours": ring.soak_hours,
        "min_healthy_pct": ring.min_healthy_pct,
        "min_hosts": ring.min_hosts,
        "auto_progress": ring.auto_progress,
        "description": ring.description,
        "devices": counts.get(ring.name, 0),
        # Of those, the ones whose agent really reads this ring's catalog (audit M3).
        "devices_following": (following or {}).get(ring.name, 0),
        "arches": [rr.view(platform) for a in ARCHES if (rr := res.get(a, ring.name)) is not None],
    }


def device_counts(db: Session, tenant_id: uuid.UUID | None = None) -> tuple[dict[str, int], dict[str, int]]:
    """Active devices per assigned ring and per ring they really follow (audit M3), in SQL (audit M4)."""
    rings = ordered(db)
    default, names = default_name(rings), {r.name for r in rings}
    assigned = func.coalesce(Device.release_ring, ReleaseRingGroup.ring, literal(default))
    effective = effective_ring_expr(default, names)
    query = _with_group(select(assigned, effective, func.count()).select_from(Device)).where(Device.state == "active")
    if tenant_id is not None:
        query = query.where(Device.tenant_id == tenant_id)
    counts: dict[str, int] = {}
    following: dict[str, int] = {}
    for ring, real, n in db.execute(query.group_by(assigned, effective)).all():
        ring = ring if ring in names else default
        counts[ring] = counts.get(ring, 0) + n
        if real == ring:
            following[ring] = following.get(ring, 0) + n
    return counts, following


def status(db: Session, tenant_id: uuid.UUID | None = None, *, platform: bool = True) -> dict[str, Any]:
    """The rings for the console. ``platform`` False (a tenant administrator, audit M2): device counts are his
    tenant's, and the gates' platform-wide host counts are left out."""
    res = resolve(db, apply=False)
    counts, following = device_counts(db, tenant_id)
    groups = []
    if tenant_id is not None:
        groups = [
            {"group": g.group_name, "ring": g.ring}
            for g in db.execute(
                select(ReleaseRingGroup)
                .where(ReleaseRingGroup.tenant_id == tenant_id)
                .order_by(ReleaseRingGroup.group_name)
            ).scalars()
        ]
    return {
        "default": res.default,
        "max_downgrade_hours": MAX_DOWNGRADE_HOURS,
        "items": [ring_view(r, res, counts, following, platform) for r in res.rings],
        "groups": groups,
    }
