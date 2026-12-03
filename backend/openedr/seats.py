"""Seat admission: how many endpoints this installation may enroll, and the decision to admit a NEW one.

The one rule of this module: the license (or its absence) may only decide whether a NEW identity is enrolled.
It never revokes a session, never sends a shutdown, never blocks refresh, policy, telemetry or signed actions, and
a commercial refusal is never an answer an agent can read as removal (409 / 503, see below). Expired, absent,
revoked, clock-skewed or downgraded license: the enrolled fleet is untouched.

Seat definition (the same in admission, console, audit and report: :func:`used_seats`)
    Installation-wide (every tenant), PostgreSQL is the authority. A device occupies a seat while it is enrolled and
    still in service: state ``active`` (online OR offline, deregister-pending included: the agent asked to leave
    but an administrator has not confirmed) and ``blocked`` (a temporary block keeps the seat until an explicit
    retirement). ``deregistered``, ``revoked`` and ``superseded`` are terminal: they free the seat (history stays).

Capacity (:func:`capacity`)
    Valid or in-grace EDR license: the entitlement of :func:`openedr.licensing.entitlement` (free = 50; a new EDR
    license = exactly the signed seats; explicit legacy floor). No license, invalid, expired past grace, another
    product's token, ambiguous token: 0 seats for NEW identities. Inconsistent clock: unavailable.

Decision (:func:`decide`), taken inside the ``/enroll`` transaction under the installation lock
    admit            used < seats, or the enrollment REPLACES at least one device of its own host (one for one).
    seat_limit       used >= seats                                  -> 409 ``seat_limit_reached``
    license_required no usable EDR license                          -> 409 ``license_required``
    unavailable      the clock is inconsistent / cannot decide      -> 503 ``enrollment_unavailable`` + Retry-After
    In ``observe`` mode (the default of the release that introduced it) the verdict is computed and audited as
    ``seat.would_refuse`` and NOTHING is refused. In ``enforce`` mode the refusal rolls the transaction back (grant
    still usable, ``token.uses``, sessions and inventory unchanged) and only the audit and the counters are committed.

HTTP codes (evidence in docs/features/license-seats.md): the agents (crates 09, 13) classify 401/403 as a refused
token (exit 52 / "token recusado"), 410 as device removal, 408/425/429/5xx as TRANSIENT (backoff + Retry-After), and
every other 4xx as a PERMANENT enrollment failure (exit 51 on Linux, ``state: failed`` on Windows) that never wipes
credentials or an identity. So 409 (permanent, not removal, not credential) for a commercial refusal and 503 for
"try again", and never 401/403/410.

Retry after commit (the answer was lost)
    A grant is single use: the retry meets the spent grant (403, as before) and takes no seat; the platform never hands
    back an earlier bearer without proof. A direct (multi-use) token retried by the same host meets the first record:
    while it is still within the presence window the request cannot be told from a clone, so it needs a seat of its
    own (at the cap: 409, nothing changes); once that record went quiet the retry REPLACES it one for one. Merging
    the two on the strength of the request alone would let a clone cut off a running device. An administrator can
    always retire the orphan (revoke) to free the seat at once.

Lock order (every path takes locks in this order, never the reverse; ``audit.record`` takes a per-chain advisory
lock, so NO audit may be written before the installation lock in the same transaction):

    install grant -> install link -> enrollment token -> machine advisory lock (tenant, machine_id)
    -> device rows of that host -> INSTALLATION LOCK (``platform_license`` row id 1, FOR UPDATE)
    -> actions / terminal sessions of the superseded devices -> new device, session, grant binding -> audit chain

The installation lock is the same row ``licensing.install`` / ``licensing.remove`` / ``licensing.check_limit`` lock,
so a license swap, the import or removal of a license and every admission are serialized: an admission sees either
the old license or the new one, never a mix. Retirement (revoke, deregister, supersede) only FREES seats and takes no
installation lock; a race with it is conservative (an admission may count a seat that is being freed and refuse; it
never admits above the cap). Unblock does not change occupancy (blocked devices already hold their seat) and goes
through :func:`check_transition`, which takes the lock and would run the decision for any transition that does
increase occupancy.
"""

import logging
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import psycopg.errors
from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from openedr import audit, licensing
from openedr.http import ApiError
from openedr.metrics import SEAT_DECISIONS
from openedr.models import Device, DeviceState, PlatformLicense
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso, to_utc, utc_now

logger = logging.getLogger("openedr.seats")

#: Device states that hold a seat. Everything else is terminal and frees it.
OCCUPYING_STATES = (DeviceState.ACTIVE.value, DeviceState.BLOCKED.value)
MODES = ("observe", "enforce")
#: A license installed this far in the future (by this clock) means the clock went backwards: admission pauses.
CLOCK_TOLERANCE = timedelta(days=1)
LOCK_TIMEOUT_MS = 5000
RETRY_AFTER_S = 30
PREFLIGHT_RETRY_AFTER_S = 5

ADMIT, SEAT_LIMIT, LICENSE_REQUIRED, UNAVAILABLE = "admit", "seat_limit", "license_required", "unavailable"
#: HTTP answer of each refusing verdict: (status, code, message).
REFUSALS = {
    SEAT_LIMIT: (
        409,
        "seat_limit_reached",
        "this installation has no free endpoint seat; retire an endpoint or add capacity",
    ),
    LICENSE_REQUIRED: (409, "license_required", "this installation has no usable SEGARK EDR license for new endpoints"),
    UNAVAILABLE: (503, "enrollment_unavailable", "enrollment is temporarily unavailable, retry later"),
}


# ---------------------------------------------------------------------------------------------- occupancy


@dataclass(frozen=True)
class Occupancy:
    used: int  # seats in use: active + blocked
    active: int  # the pre-0046 count (active only), shown next to ``used`` in observe mode
    blocked: int
    deregister_pending: int  # active devices whose agent asked to leave (still hold the seat)


def occupancy(db: Session) -> Occupancy:
    row = db.execute(
        select(
            func.count().filter(Device.state.in_(OCCUPYING_STATES)),
            func.count().filter(Device.state == DeviceState.ACTIVE.value),
            func.count().filter(Device.state == DeviceState.BLOCKED.value),
            func.count().filter(Device.state == DeviceState.ACTIVE.value, Device.deregister_requested_at.is_not(None)),
        ).select_from(Device)
    ).one()
    return Occupancy(used=int(row[0]), active=int(row[1]), blocked=int(row[2]), deregister_pending=int(row[3]))


def used_seats(db: Session) -> int:
    return int(db.scalar(select(func.count()).select_from(Device).where(Device.state.in_(OCCUPYING_STATES))) or 0)


# ---------------------------------------------------------------------------------------------- capacity


@dataclass(frozen=True)
class Capacity:
    state: str  # none | valid | grace | expired | invalid  (the license's own state)
    cause: str  # ok | absent | invalid | expired | other_product | ambiguous | seats_missing | clock
    seats: int  # endpoints NEW identities may fill (0 unless cause == ok)
    kind: str | None
    reissue_recommended: bool
    license: licensing.License | None
    error: str | None

    @property
    def grace(self) -> bool:
        return self.state == "grace"


def capacity(row: PlatformLicense | None, settings: Settings, now: datetime) -> Capacity:
    """Effective capacity from the stored license. Pure with respect to the database (the row is passed in)."""
    if row is None or not row.token:
        return Capacity("none", "absent", 0, None, False, None, None)
    try:
        lic = licensing.verify(row.token, keys=licensing.keyring(settings), now=now, accept_expired=True)
    except licensing.LicenseError as exc:
        cause = "clock" if exc.kind == "not_yet_valid" else "invalid"
        return Capacity("invalid", cause, 0, None, False, None, exc.kind)
    state = lic.state(now)
    ent = licensing.entitlement(lic)
    if state == "expired":
        return Capacity(state, "expired", 0, ent.kind, ent.reissue_recommended, lic, None)
    if row.installed_at is not None and to_utc(row.installed_at) > now + CLOCK_TOLERANCE:
        return Capacity(state, "clock", 0, ent.kind, ent.reissue_recommended, lic, None)
    if licensing.bound_to_other(lic, row):
        # Contract v2 §2: a license of another installation opens no new seat; the fleet is untouched.
        return Capacity(state, "bound_elsewhere", 0, ent.kind, ent.reissue_recommended, lic, None)
    if ent.seats < 1 and not (lic.version == 2 and ent.reason == "ok"):
        return Capacity(state, ent.reason, 0, ent.kind, ent.reissue_recommended, lic, None)
    return Capacity(state, "ok", ent.seats, ent.kind, ent.reissue_recommended, lic, None)


# ---------------------------------------------------------------------------------------------- lock


class LockUnavailable(Exception):
    """The installation lock could not be taken within :data:`LOCK_TIMEOUT_MS`."""


def lock_installation(db: Session, *, timeout_ms: int | None = None) -> PlatformLicense:
    """The installation-wide transactional lock: the ``platform_license`` row (id 1) FOR UPDATE. The row is created
    when missing. Raises :class:`LockUnavailable` when it is not granted within ``timeout_ms`` (the caller decides:
    enforce answers 503, observe goes on). The row comes back fresh (populate_existing), so the license read after
    the lock is the committed one."""
    db.execute(pg_insert(PlatformLicense).values(id=1, updated_at=utc_now()).on_conflict_do_nothing())
    try:
        with db.begin_nested():
            db.execute(text(f"SET LOCAL lock_timeout = {int(timeout_ms or LOCK_TIMEOUT_MS)}"))
            row = db.execute(
                select(PlatformLicense)
                .where(PlatformLicense.id == 1)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one()
            db.execute(text("SET LOCAL lock_timeout = 0"))
    except DBAPIError as exc:
        if isinstance(exc.orig, psycopg.errors.LockNotAvailable):
            raise LockUnavailable from exc
        raise
    return row


# ---------------------------------------------------------------------------------------------- mode


def effective_mode(row: PlatformLicense | None, now: datetime) -> str:
    """``enforce`` when the switch says so, or when the observation window (``seat_enforce_from``) is over."""
    if row is None:
        return "enforce"  # no row yet = a new installation (migration 0047: new installations enforce)
    if row.seat_mode == "enforce":
        return "enforce"
    if row.seat_enforce_from is not None and to_utc(row.seat_enforce_from) <= now:
        return "enforce"
    return "observe"


# ---------------------------------------------------------------------------------------------- decision


@dataclass(frozen=True)
class Decision:
    verdict: str  # admit | seat_limit | license_required | unavailable
    mode: str  # observe | enforce
    used: int
    seats: int
    replaces: int
    cause: str
    kind: str | None

    @property
    def would_refuse(self) -> bool:
        return self.verdict != ADMIT

    @property
    def refuse(self) -> bool:
        return self.would_refuse and self.mode == "enforce"

    @property
    def reason(self) -> str:
        return "replacement" if self.verdict == ADMIT and self.replaces else self.verdict if self.would_refuse else "ok"

    def error(self, retry_after: int = RETRY_AFTER_S) -> ApiError:
        """The ApiError of a refusing verdict."""
        status, code, message = REFUSALS[self.verdict]
        headers = {"Retry-After": str(retry_after)} if status == 503 else None
        return ApiError(status, code, message, headers=headers)


def verdict_for(cap: Capacity, used: int, replaces: int) -> str:
    if replaces >= 1:
        return ADMIT  # one for one: the new record takes the seat of the one it replaces (net change <= 0)
    if cap.cause == "clock":
        return UNAVAILABLE
    if cap.seats < 1 and cap.cause != "ok":
        return LICENSE_REQUIRED
    if used >= cap.seats:
        return SEAT_LIMIT
    return ADMIT


def decide(db: Session, row: PlatformLicense | None, *, replaces: int = 0, now: datetime | None = None) -> Decision:
    """The verdict for ONE new identity. The caller holds the installation lock when the answer is definitive
    (``/enroll``); preflights call it without the lock (indicative)."""
    now = now or utc_now()
    cap = capacity(row, get_settings(), now)
    used = used_seats(db)
    return Decision(
        verdict=verdict_for(cap, used, replaces),
        mode=effective_mode(row, now),
        used=used,
        seats=cap.seats,
        replaces=replaces,
        cause=cap.cause,
        kind=cap.kind,
    )


def count(path: str, decision: Decision) -> None:
    outcome = "admitted" if decision.verdict == ADMIT else "refused" if decision.refuse else "would_refuse"
    if outcome == "admitted" and decision.replaces:
        outcome = "replaced"
    SEAT_DECISIONS.labels(path, decision.mode, outcome, decision.reason).inc()


def audit_detail(decision: Decision, path: str) -> dict[str, Any]:
    return {
        "verdict": decision.verdict,
        "mode": decision.mode,
        "used": decision.used,
        "seats": decision.seats,
        "replaces": decision.replaces,
        "cause": decision.cause,
        "license_kind": decision.kind,
        "path": path,
    }


def record_refusal(
    db: Session, decision: Decision, *, tenant_id: uuid.UUID | None, ip: str | None, path: str = "enroll"
) -> None:
    """Commit-side record of a decision that did NOT admit: counters + audit (``seat.refused`` in enforce,
    ``seat.would_refuse`` in observe). The counters update the installation row FIRST (installation lock before any
    audit chain lock). No identity, hostname or token is recorded. The caller commits."""
    now = utc_now()
    if decision.cause in ("lock", "error"):
        # The installation row is the thing that is in trouble: write nothing to it (the audit chain would wait on
        # it too); the metric and the log carry the decision.
        logger.warning(
            "seat decision %s (%s) in %s mode: not recorded in the database",
            decision.verdict,
            decision.cause,
            decision.mode,
        )
        count(path, decision)
        return
    column = "seat_refused" if decision.refuse else "seat_observed"
    db.execute(
        update(PlatformLicense)
        .where(PlatformLicense.id == 1)
        .values(
            {
                f"{column}_total": getattr(PlatformLicense, f"{column}_total") + 1,
                f"{column}_last_at": now,
            }
        )
    )
    audit.record(
        db,
        action="seat.refused" if decision.refuse else "seat.would_refuse",
        actor_type="system",
        actor_id="seats",
        tenant_id=tenant_id,
        outcome="denied" if decision.refuse else "success",
        target_type="platform_license",
        target_id="installation",
        ip=ip,
        detail=audit_detail(decision, path),
    )
    count(path, decision)


def admit(db: Session, *, replaces: int) -> Decision:
    """The DEFINITIVE decision of ``POST /enroll``: takes the installation lock, then decides with the license, the
    occupancy and the impact (``replaces``) of the same transaction. Trouble with the lock or the count never raises:
    it is the ``unavailable`` verdict (cause ``lock`` / ``error``), which enforce answers with 503 and observe ignores.
    The lock stays held until the caller's transaction ends."""
    now = utc_now()
    try:
        with db.begin_nested():
            row = lock_installation(db)
            return decide(db, row, replaces=replaces, now=now)
    except LockUnavailable:
        cause = "lock"
    except SQLAlchemyError:
        logger.exception("seat admission could not decide")
        cause = "error"
    try:
        mode = effective_mode(db.get(PlatformLicense, 1), now)
    except SQLAlchemyError:
        mode = "enforce"
    verdict = ADMIT if replaces else UNAVAILABLE  # a one-for-one replacement needs no free seat
    return Decision(verdict, mode, 0, 0, replaces, cause, None)


def check_transition(db: Session, *, occupies_before: bool, occupies_after: bool, path: str) -> Decision | None:
    """Every state transition of an existing device goes through here. One that increases occupancy takes the
    installation lock and is decided like an admission; one that does not (unblock: blocked devices already hold a
    seat) is allowed without a decision, after the lock, so it is serialized with admissions all the same."""
    row = lock_installation(db)
    if occupies_after and not occupies_before:
        decision = decide(db, row)
        count(path, decision)
        return decision
    SEAT_DECISIONS.labels(path, effective_mode(row, utc_now()), "admitted", "ok").inc()
    return None


MAX_POSTPONE_DAYS = 60
MAX_OBSERVATION_DAYS = 120


def postpone_enforcement(
    db: Session,
    *,
    days: int,
    actor: uuid.UUID,
    tenant_id: uuid.UUID | None,
    ip: str | None,
    now: datetime | None = None,
) -> PlatformLicense:
    """The console's "postpone" action (legacy cohort rollout): push the observation window's end ``days`` further,
    counted from the current ``enforce_from`` when it is still ahead, else from now; never more than
    :data:`MAX_OBSERVATION_DAYS` from now. Back to ``observe`` when the cap was already being enforced. Audited
    (``license.enforcement_postponed``); changes no device, session or policy. Raises ``ValueError`` on a bad ``days``
    or a postponement past the maximum."""
    if not 1 <= days <= MAX_POSTPONE_DAYS:
        raise ValueError(f"days must be from 1 to {MAX_POSTPONE_DAYS}")
    now = now or utc_now()
    row = lock_installation(db)
    before = {"mode": row.seat_mode, "enforce_from": iso(row.seat_enforce_from)}
    base = now
    if row.seat_mode == "observe" and row.seat_enforce_from is not None and to_utc(row.seat_enforce_from) > now:
        base = to_utc(row.seat_enforce_from)
    target = base + timedelta(days=days)
    if target > now + timedelta(days=MAX_OBSERVATION_DAYS):
        raise ValueError(f"the observation window cannot go past {MAX_OBSERVATION_DAYS} days from now")
    row.seat_mode, row.seat_enforce_from = "observe", target
    row.updated_at = utc_now()
    db.flush()
    audit.record(
        db,
        action="license.enforcement_postponed",
        actor_type="user",
        actor_id=str(actor),
        tenant_id=tenant_id,
        target_type="platform_license",
        target_id="installation",
        ip=ip,
        detail={"before": before, "after": {"mode": "observe", "enforce_from": iso(target)}, "days": days},
    )
    return row


# ---------------------------------------------------------------------------------------------- preflight


def could_replace(db: Session, tenant_id: uuid.UUID, machine_id: str | None, now: datetime) -> bool:
    """Preflight only: may an enrollment from this tenant be a one-for-one replacement? True when the tenant has an
    active device that has gone quiet (a reinstall), or (with ``machine_id``) any active device of that
    host. Over-approximates on purpose: the preflight must never refuse a legitimate reinstall; ``/enroll`` decides."""
    window = get_settings().presence_timeout_s
    cutoff = now - timedelta(seconds=window)
    query = select(Device.id).where(Device.tenant_id == tenant_id, Device.state == DeviceState.ACTIVE.value)
    if machine_id and db.execute(query.where(Device.machine_id_hash == machine_id).limit(1)).first() is not None:
        return True
    quiet = query.where((Device.last_seen_at.is_(None)) | (Device.last_seen_at < cutoff)).limit(1)
    return db.execute(quiet).first() is not None


def preflight(db: Session, tenant_id: uuid.UUID, machine_id: str | None, path: str) -> Decision | None:
    """Indicative decision for the installers (no lock, nothing written but a metric). Returns the decision when it
    REFUSES (enforce mode), else None. Any failure to decide lets the installer go on: ``/enroll`` is the authority."""
    try:
        now = utc_now()
        row = db.get(PlatformLicense, 1)
        replaces = 1 if could_replace(db, tenant_id, machine_id, now) else 0
        decision = decide(db, row, replaces=replaces, now=now)
    except SQLAlchemyError:
        logger.warning("seat preflight could not decide; the installer goes on")
        return None
    count(path, decision)
    return decision if decision.refuse else None


# ---------------------------------------------------------------------------------------------- metrics


class DecisionCollector:
    """Scrape-time collector of the installation's PostgreSQL-backed seat series (bounded labels: no tenant, device,
    host, token or identity ever):

    * ``openedr_seat_decisions_pg_total{decision="would_refuse"|"refused"}``: the cumulative counters kept in
      ``platform_license`` (``seat_observed_total`` / ``seat_refused_total``), the same on every replica and across
      restarts (the in-process ``openedr_seat_decisions_total`` restarts from 0 with the process);
    * ``openedr_seat_used`` and ``openedr_seat_capacity``: occupancy and effective capacity now.

    A database that cannot be read yields nothing (a scrape never fails because of it)."""

    def describe(self) -> list[Any]:
        return []

    def collect(self) -> Iterator[Any]:
        from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

        from openedr.db import session_scope

        now = utc_now()
        try:
            with session_scope() as db:
                row = db.get(PlatformLicense, 1)
                observed = int(row.seat_observed_total) if row is not None else 0
                refused = int(row.seat_refused_total) if row is not None else 0
                used = used_seats(db)
                cap = capacity(row, get_settings(), now)
                enforcing = 1 if effective_mode(row, now) == "enforce" else 0
        except SQLAlchemyError:
            logger.warning("seat metrics: the database could not be read")
            return
        decisions = CounterMetricFamily(
            "openedr_seat_decisions_pg",
            "Seat decisions that did not admit, kept in PostgreSQL (decision: would_refuse|refused)",
            labels=["decision"],
        )
        decisions.add_metric(["would_refuse"], observed)
        decisions.add_metric(["refused"], refused)
        yield decisions
        yield GaugeMetricFamily("openedr_seat_used", "Endpoint seats in use (installation-wide)", value=used)
        yield GaugeMetricFamily(
            "openedr_seat_capacity", "Seats the effective license gives new enrollments", value=cap.seats
        )
        yield GaugeMetricFamily(
            "openedr_seat_enforcing", "1 when the cap refuses new enrollments, 0 in observe mode", value=enforcing
        )


# ---------------------------------------------------------------------------------------------- console view

#: The visible states of spec section 3: (id, new enrollment, fleet and administrative action).
STATES: tuple[tuple[str, str, str], ...] = (
    ("open", "accepted", "capacity_and_remaining"),
    ("full", "refused_limit", "retire_replace_or_add"),
    ("grace", "accepted_within_capacity", "renew_or_import"),
    ("paused", "paused", "register_renew_or_import"),
    ("unavailable", "paused_recoverable", "check_clock_or_service"),
)


def admission_state(cap: Capacity, used: int) -> str:
    if cap.cause == "clock":
        return "unavailable"
    if cap.seats < 1 and cap.cause != "ok":
        return "paused"
    if used >= cap.seats:
        return "full"
    return "grace" if cap.grace else "open"


def view(db: Session, row: PlatformLicense | None, cap: Capacity, now: datetime) -> dict[str, Any]:
    """The seat section of the license status API (``licensing.status``): occupancy, capacity, admission state, the
    table of visible states, the enforcement switch and its local counters. Never a token or an identity."""
    occ = occupancy(db)
    mode = effective_mode(row, now)
    state = admission_state(cap, occ.used)
    verdict = verdict_for(cap, occ.used, 0)
    enforce_from = row.seat_enforce_from if row is not None else None
    return {
        "used": occ.used,
        "used_before_0046": occ.active,
        "blocked": occ.blocked,
        "deregister_pending": occ.deregister_pending,
        "seats": cap.seats,
        "remaining": max(0, cap.seats - occ.used),
        "over_by": max(0, occ.used - cap.seats),
        "license_kind": cap.kind,
        "cause": cap.cause,
        "reissue_recommended": cap.reissue_recommended,
        "admission": {
            "state": state,
            "verdict": verdict,
            "new_enrollment": dict((i, n) for i, n, _ in STATES)[state],
            "refuses_now": verdict != ADMIT and mode == "enforce",
            "would_refuse": verdict != ADMIT,
        },
        "states": [{"id": i, "new_enrollment": n, "fleet": f, "current": i == state} for i, n, f in STATES],
        "enforcement": {
            "mode": row.seat_mode if row is not None else "enforce",
            "effective": mode,
            "enforce_from": iso(enforce_from),
            "days_until_enforce": (
                max(0, -(-int((to_utc(enforce_from) - now).total_seconds()) // 86400))
                if enforce_from is not None and mode == "observe"
                else None
            ),
            "cohort": row.seat_cohort if row is not None else "new",
            "baseline_devices": row.seat_baseline_devices if row is not None else None,
            "baseline_at": iso(row.seat_baseline_at) if row is not None else None,
            "would_refuse_total": int(row.seat_observed_total) if row is not None else 0,
            "would_refuse_last_at": iso(row.seat_observed_last_at) if row is not None else None,
            "refused_total": int(row.seat_refused_total) if row is not None else 0,
            "refused_last_at": iso(row.seat_refused_last_at) if row is not None else None,
        },
    }


def set_enforcement(
    db: Session,
    *,
    mode: str,
    enforce_from: datetime | None,
    actor: uuid.UUID,
    tenant_id: uuid.UUID | None,
    ip: str | None,
) -> PlatformLicense:
    """Change the switch (installation lock held first, then the audit). ``enforce`` clears the window; ``observe``
    with ``enforce_from`` schedules the switch (the cohort's observation period). Rollback = ``observe`` with no date:
    the data stays, nothing is refused."""
    row = lock_installation(db)
    before = {"mode": row.seat_mode, "enforce_from": iso(row.seat_enforce_from)}
    row.seat_mode = mode
    row.seat_enforce_from = None if mode == "enforce" else enforce_from
    row.updated_at = utc_now()
    db.flush()
    audit.record(
        db,
        action="license.enforcement",
        actor_type="user",
        actor_id=str(actor),
        tenant_id=tenant_id,
        target_type="platform_license",
        target_id="installation",
        ip=ip,
        detail={"before": before, "after": {"mode": mode, "enforce_from": iso(row.seat_enforce_from)}},
    )
    return row
