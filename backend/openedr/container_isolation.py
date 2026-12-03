"""Network isolation of ONE container of a Linux host: capability gate, state machine and reconciliation.

Agent contract ``sensor_wire::container_isolation`` (22/11/2026), action ``ISOLATION``/``ContainerIsolation``. The
agent attaches a ``cgroup_skb`` program to the container's cgroup v2: the container loses its network (except its
loopback and the signed exceptions); the host and the other containers keep theirs.

The console only shows what the agent confirmed, like the host isolation (``openedr.actions``):

* creating the action moves the container's row to ``isolation_pending``/``release_pending`` (``prior_state``
  keeps the last confirmed state); a succeeded action confirms it, a failed, rejected, expired or cancelled one
  returns it to ``prior_state`` (unless a newer action for the same container took over);
* the result's ``data.containerId`` is the full id: a row created from a 12+ hex prefix is renamed to it;
* every status carries ``<containerIsolation>`` (the source of truth): a reported container is ``isolated`` (also
  the automatic containment of the policies, ``source="policy"``, which has no action); an ``isolated`` row the
  agent no longer lists becomes ``not_isolated`` with ``ended_reason`` = ``expired`` (its deadline passed) or
  ``container_gone``. Pending rows are never moved by a status. The ``container_events`` timeline rows
  (``isolated``, ``released``, ``isolation_expired``, ``isolation_container_gone``) only refine ``ended_reason``
  and fill the name and image: they arrive late and out of order, so they never change the state.
"""

import json
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr.gateway.status_xml import (
    CONTAINER_PERSISTENCE,
    CONTAINER_RUNTIME,
    ContainerIsolationReport,
    ReportedContainer,
    container_id_ok,
)
from openedr.http import ApiError
from openedr.models import TERMINAL_ACTION_STATES, Action, ActionState, ContainerIsolation, Device, IsolationState
from openedr.timeutil import iso, to_utc, utc_now

APP_ID = "ISOLATION"
KIND = "ContainerIsolation"
CAPABILITY = "containerIsolation"
# The agent's MAX_ISOLATED: containers isolated (or being isolated) at the same time on one host.
MAX_ISOLATED = 256
# The agent's MIN_ID_PREFIX.
MIN_ID_PREFIX = 12
# Tolerance for the agent's clock when an isolation's deadline passed (signed actions fail beyond 120 s).
EXPIRY_SKEW = timedelta(seconds=120)
# A status built before an action ran can arrive after its ack: a just-confirmed row is not ended by it.
STATUS_GRACE = timedelta(seconds=90)
# Bounds of the table per device: rows kept (isolated ones never go) and how long an ended one is kept.
MAX_ROWS = 1000
PRUNE_AFTER = timedelta(days=30)
# A host "runs containers" when a container_events row arrived within CONTAINER_HOST_WINDOW (or it has isolation rows):
# only then the console shows the Containers tab. The mark is written at most once per CONTAINERS_SEEN_EVERY.
CONTAINER_HOST_WINDOW = timedelta(days=30)
CONTAINERS_SEEN_EVERY = timedelta(hours=1)

log = logging.getLogger("openedr.container_isolation")

PENDING = (IsolationState.ISOLATION_PENDING.value, IsolationState.RELEASE_PENDING.value)
# Rows that count toward MAX_ISOLATED.
HOLDING = (IsolationState.ISOLATED.value, IsolationState.ISOLATION_PENDING.value)
ENDED_REASONS = ("expired", "container_gone", "released")
# ``container_events`` ``action`` values of the isolation timeline (the agent's ``op``).
TIMELINE_ACTIONS = ("isolated", "released", "isolation_expired", "isolation_container_gone")
_END_EVENTS = {"released": "released", "isolation_expired": "expired", "isolation_container_gone": "container_gone"}
RESULT_STATES = ("isolated", "released", "not_isolated")

_OCI = re.compile(r"[0-9a-f]{12,64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def is_container_action(action: Action) -> bool:
    return (action.app_id, action.kind) == (APP_ID, KIND)


def selector_error(value: Any) -> str | None:
    """``container_isolation::parse_selector``: an OCI id (12 to 64 lowercase hex, unique prefix on the host) or an
    LXC/nspawn name ``[A-Za-z0-9][A-Za-z0-9_.-]{0,127}``. Short hex is refused (not unique, ambiguous as a name)."""
    if not isinstance(value, str) or not value or len(value) > 128:
        return "containerId empty or above 128 characters"
    if _OCI.fullmatch(value):
        return None
    if not _NAME.fullmatch(value):
        return "containerId with characters outside [A-Za-z0-9_.-]"
    if re.fullmatch(r"[0-9a-f]+", value):
        return f"hexadecimal id shorter than {MIN_ID_PREFIX} characters"
    return None


def _is_prefix(short: str, full: str) -> bool:
    """``short`` is an OCI prefix of the longer OCI id ``full``."""
    return (
        bool(_OCI.fullmatch(short)) and bool(_OCI.fullmatch(full)) and len(short) < len(full) and full.startswith(short)
    )


# ---------------------------------------------------------------------------- capability and host support


def capability_announced(device: Device) -> bool:
    """The Linux agent announces ``<capabilities schema="1" containerIsolation="true"/>``."""
    if (device.os or "linux") != "linux":
        return False
    caps = (device.status_snapshot or {}).get("capabilities")
    return isinstance(caps, dict) and caps.get("schema") == "1" and caps.get(CAPABILITY) == "true"


def capability_in(os_name: str | None, capabilities: dict[str, Any] | None) -> bool:
    """``capability_announced`` from a platform and an announcement (``actions.supported_on``). Unknown capabilities
    (``None``, the catalog's platform list) read as supported on Linux."""
    if (os_name or "linux") != "linux":
        return False
    if capabilities is None:
        return True
    return (
        isinstance(capabilities, dict) and capabilities.get("schema") == "1" and capabilities.get(CAPABILITY) == "true"
    )


def host_support(device: Device) -> tuple[bool, str | None]:
    """What the last ``<containerIsolation>`` said: ``supported="false"`` (no cgroup v2, object not loadable...)
    with its reason. Absent element: supported as far as the platform knows (the capability decides)."""
    summary = (device.status_snapshot or {}).get("containerIsolation")
    if isinstance(summary, dict) and summary.get("supported") == "false":
        reason = summary.get("reason")
        return False, reason if isinstance(reason, str) else None
    return True, None


def host_locked(device: Device) -> tuple[bool, str | None]:
    """``locked="true"``: the sensor's state file is unreadable (``reason``); it refuses to isolate or release until
    it is fixed."""
    summary = (device.status_snapshot or {}).get("containerIsolation")
    if isinstance(summary, dict) and summary.get("locked") == "true":
        reason = summary.get("reason")
        return True, reason if isinstance(reason, str) else None
    return False, None


def mark_container_host(device: Device, now: datetime) -> None:
    """A container_events row arrived: the host runs containers (written at most once per CONTAINERS_SEEN_EVERY)."""
    seen = to_utc(device.containers_seen_at) if device.containers_seen_at else None
    if seen is None or now - seen >= CONTAINERS_SEEN_EVERY:
        device.containers_seen_at = now


def is_container_host(device: Device, isolated_count: int, now: datetime | None = None) -> bool:
    """The host ran containers recently (telemetry) or keeps one isolated: the Containers tab is worth showing."""
    if isolated_count > 0:
        return True
    seen = device.containers_seen_at
    return seen is not None and (now or utc_now()) - to_utc(seen) <= CONTAINER_HOST_WINDOW


def summary(device: Device) -> dict[str, Any]:
    """``device_view`` field: the capability, the host's support, whether it runs containers and how many containers
    the agent keeps isolated (its last status)."""
    capability = capability_announced(device)
    supported, reason = host_support(device)
    locked, locked_reason = host_locked(device)
    snap = (device.status_snapshot or {}).get("containerIsolation")
    raw = snap.get("count") if isinstance(snap, dict) else None
    count = int(raw) if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 6 else 0
    return {
        # Containers seen on this host in the last 30 days (container_events), or one kept isolated. A host that never
        # ran a container does not get the Containers tab (like a host without a container runtime elsewhere).
        "container_host": (device.os or "linux") == "linux" and is_container_host(device, count if capability else 0),
        "containers_seen_at": iso(device.containers_seen_at) if device.containers_seen_at else None,
        "capability": capability,
        "supported": capability and supported,
        "reason": reason or locked_reason,
        # The sensor's state file is unreadable: it refuses isolate and release until it is fixed (an error).
        "locked": capability and locked,
        "isolated_count": count if capability else 0,
    }


# ---------------------------------------------------------------------------- rows


def _rows(db: Session, device_id: uuid.UUID, *, lock: bool = True) -> list[ContainerIsolation]:
    query = select(ContainerIsolation).where(ContainerIsolation.device_id == device_id)
    if lock:
        query = query.with_for_update()
    return list(db.execute(query.order_by(ContainerIsolation.id)).scalars())


def _row(db: Session, device_id: uuid.UUID, container_id: str) -> ContainerIsolation | None:
    return db.execute(
        select(ContainerIsolation)
        .where(ContainerIsolation.device_id == device_id, ContainerIsolation.container_id == container_id)
        .with_for_update()
    ).scalar_one_or_none()


def _insert_row(db: Session, device: Device, container_id: str, source: str, now: datetime) -> ContainerIsolation:
    """The row of ``container_id``, created if missing: ``INSERT … ON CONFLICT DO NOTHING`` then ``SELECT … FOR
    UPDATE``, so two requests creating it at once never fail on the unique (device, container)."""
    db.execute(
        pg_insert(ContainerIsolation)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            container_id=container_id,
            state=IsolationState.NOT_ISOLATED.value,
            source=source,
            exclusions=[],
            enforced=True,
            changed_at=now,
            created_at=now,
        )
        .on_conflict_do_nothing(constraint="uq_container_isolation_device_container")
    )
    row = _row(db, device.id, container_id)
    if row is None:  # removed by a concurrent transaction between the two statements
        raise ApiError(409, "container_isolation_conflict", "the container's row changed concurrently, retry")
    return row


_ENDED = (IsolationState.NOT_ISOLATED.value, IsolationState.UNKNOWN.value)


def _prune(db: Session, rows: list[ContainerIsolation], now: datetime, room: int = 0) -> list[ContainerIsolation]:
    """Drop ended rows older than ``PRUNE_AFTER``, then the oldest ended ones beyond ``MAX_ROWS - room``. Isolated
    and pending rows are never dropped. Returns the rows kept."""
    keep: list[ContainerIsolation] = []
    for r in rows:
        if r.state in _ENDED and to_utc(r.changed_at) < now - PRUNE_AFTER:
            db.delete(r)
        else:
            keep.append(r)
    over = len(keep) - (MAX_ROWS - room)
    if over > 0:
        oldest = sorted((r for r in keep if r.state in _ENDED), key=lambda r: to_utc(r.changed_at))[:over]
        for r in oldest:
            db.delete(r)
        gone = {id(r) for r in oldest}
        keep = [r for r in keep if id(r) not in gone]
    return keep


def resolve_key(db: Session, device: Device, requested: str) -> str:
    """The row a requested id names: itself, or the one full id the platform already knows that starts with the
    requested prefix. Two known ids with that prefix: refused (the agent would refuse it as ambiguous too)."""
    if not _OCI.fullmatch(requested) or len(requested) == 64:
        return requested
    known = [r.container_id for r in _rows(db, device.id, lock=False)]
    if requested in known:
        return requested
    longer = [k for k in known if _is_prefix(requested, k)]
    if len(longer) > 1:
        raise ApiError(409, "container_ambiguous", f"containerId {requested} matches more than one container")
    return longer[0] if longer else requested


def require_ready(db: Session, device: Device, payload: dict[str, Any]) -> None:
    """Route-level gate: the agent announces the capability, the host supports it, and an isolation does not
    exceed the agent's ceiling of isolated containers."""
    if not capability_announced(device):
        raise ApiError(
            400,
            "container_isolation_unsupported",
            "container isolation requires a Linux agent that announces containerIsolation",
        )
    supported, reason = host_support(device)
    if not supported:
        raise ApiError(
            409,
            "container_isolation_unsupported",
            "the host does not support container isolation" + (f": {reason}" if reason else ""),
        )
    locked, why = host_locked(device)
    if locked:
        raise ApiError(
            409,
            "container_isolation_locked",
            "the agent refuses container isolation until its state file is fixed" + (f": {why}" if why else ""),
        )
    key = resolve_key(db, device, payload["containerId"])  # refuses an ambiguous prefix before queueing
    if not payload.get("enabled"):
        return
    current = next((r for r in _rows(db, device.id, lock=False) if r.container_id == key), None)
    if current is not None and current.state in HOLDING:
        return  # updating exceptions or deadline of one already isolated
    holding = db.execute(
        select(func.count())
        .select_from(ContainerIsolation)
        .where(ContainerIsolation.device_id == device.id, ContainerIsolation.state.in_(HOLDING))
    ).scalar_one()
    if holding >= MAX_ISOLATED:
        raise ApiError(409, "container_isolation_limit", f"at most {MAX_ISOLATED} isolated containers per host")


# ---------------------------------------------------------------------------- action state machine


def _target(action: Action) -> bool:
    return bool(action.payload.get("enabled"))


def _key(action: Action) -> str | None:
    key = (action.result or {}).get("container_key") or action.payload.get("containerId")
    return key if isinstance(key, str) and key else None


def _row_for_action(db: Session, action: Action) -> ContainerIsolation | None:
    """The action's row, also after a status renamed its prefix row to the full id."""
    key = _key(action)
    if key is None:
        return None
    row = _row(db, action.device_id, key)
    if row is None and _OCI.fullmatch(key):
        longer = [r for r in _rows(db, action.device_id) if _is_prefix(key, r.container_id)]
        if len(longer) == 1:
            row = longer[0]
            action.result = {**action.result, "container_key": row.container_id}
    return row


def on_created(db: Session, action: Action, device: Device) -> None:
    """The action was queued (or requested): the container's row goes pending, remembering what to return to."""
    key = resolve_key(db, device, action.payload["containerId"])
    row = _row(db, device.id, key)
    now = utc_now()
    if row is None:
        kept = _prune(db, _rows(db, device.id), now, room=1)
        if len(kept) >= MAX_ROWS:
            raise ApiError(
                409,
                "container_isolation_limit",
                f"at most {MAX_ROWS} containers tracked per host; release some before isolating another",
            )
        row = _insert_row(db, device, key, "console", now)
    prior = (row.prior_state or IsolationState.UNKNOWN.value) if row.state in PENDING else row.state
    action.result = {**action.result, "container_key": key, "prior_container_state": prior}
    row.prior_state = prior
    row.state = (IsolationState.ISOLATION_PENDING if _target(action) else IsolationState.RELEASE_PENDING).value
    row.last_action_id = action.id
    row.changed_at = now
    db.flush()


def _newer_in_flight(db: Session, action: Action, key: str) -> bool:
    return (
        db.execute(
            select(Action.id).where(
                Action.device_id == action.device_id,
                Action.app_id == APP_ID,
                Action.kind == KIND,
                Action.created_at > action.created_at,
                Action.state.notin_([s.value for s in TERMINAL_ACTION_STATES]),
                Action.result["container_key"].astext == key,
            )
        ).first()
        is not None
    )


def _dt(value: Any) -> datetime | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 253402300799:
        return datetime.fromtimestamp(value, UTC)
    return None


def _older_than_last(db: Session, action: Action, row: ContainerIsolation) -> bool:
    """The row's ``last_action_id`` is another action created after this one (results arrive out of order)."""
    if row.last_action_id is None or row.last_action_id == action.id:
        return False
    last = db.get(Action, row.last_action_id)
    return last is not None and to_utc(last.created_at) > to_utc(action.created_at)


def apply_transition(db: Session, action: Action, to_state: ActionState) -> None:
    """``actions.transition`` hook: confirm on success, roll back otherwise."""
    if not is_container_action(action) or to_state not in TERMINAL_ACTION_STATES:
        return
    row = _row_for_action(db, action)
    if row is None:
        return
    now = utc_now()
    if _older_than_last(db, action, row):
        # A newer action took the row over: this outcome stays in the action's history only. With that one still in
        # flight, a success here is what it returns to if it fails (the state before it is no longer the prior).
        if row.state in PENDING and to_state == ActionState.SUCCEEDED:
            row.prior_state = (IsolationState.ISOLATED if _target(action) else IsolationState.NOT_ISOLATED).value
        return
    if to_state == ActionState.SUCCEEDED:
        if _target(action):
            if row.state != IsolationState.ISOLATED.value and row.prior_state != IsolationState.ISOLATED.value:
                row.since = now
            row.state = IsolationState.ISOLATED.value
            row.source = "console"
            row.ended_reason = None
            row.expires_at = _dt(action.payload.get("expiresAt"))
            row.exclusions = sorted(set(action.payload.get("exclusions") or []))
        else:
            row.state = IsolationState.NOT_ISOLATED.value
            row.ended_reason = "released"
            row.expires_at = None
        row.enforced = True
        row.waiting_since = None
        row.prior_state = None
        row.last_action_id = action.id
        row.changed_at = now
        _apply_data(db, action, row)
        return
    if _newer_in_flight(db, action, row.container_id):
        return
    if row.state in PENDING and row.last_action_id in (action.id, None):
        row.state = row.prior_state or action.result.get("prior_container_state") or IsolationState.UNKNOWN.value
        row.prior_state = None
        row.changed_at = now


def result_summary(raw: str) -> dict[str, Any] | None:
    """The ``data`` of a ``ContainerIsolation`` result (``container_isolation::ActionData``), recognised fields only."""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    out: dict[str, Any] = {}
    cid = data.get("containerId")
    if isinstance(cid, str) and len(cid) <= 128 and container_id_ok(cid):
        out["containerId"] = cid
    if data.get("state") in RESULT_STATES:
        out["state"] = data["state"]
    if isinstance(data.get("changed"), bool):
        out["changed"] = data["changed"]
    runtime = data.get("runtime")
    if isinstance(runtime, str) and CONTAINER_RUNTIME.fullmatch(runtime):
        out["runtime"] = runtime
    cgroup = data.get("cgroup")
    if isinstance(cgroup, str) and cgroup.startswith("/") and re.fullmatch(r"[\x21-\x7e]{1,512}", cgroup):
        out["cgroup"] = cgroup
    if data.get("persistence") in CONTAINER_PERSISTENCE:
        out["persistence"] = data["persistence"]
    for key in ("since", "expiresAt", "exclusions"):
        value = data.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 253402300799:
            out[key] = value
    return out or None


def on_result(db: Session, action: Action) -> None:
    """``actions.apply_action_results`` hook, after the result row was merged into the action: the metadata of a
    succeeded action (full id, runtime, cgroup, persistence), whichever came first, the ack or the result."""
    if not is_container_action(action) or action.state != ActionState.SUCCEEDED.value:
        return
    row = _row_for_action(db, action)
    if row is not None and row.last_action_id == action.id:
        _apply_data(db, action, row)


def _apply_data(db: Session, action: Action, row: ContainerIsolation) -> None:
    data = (action.result or {}).get("container")
    if not isinstance(data, dict):
        return
    for column, field in (("runtime", "runtime"), ("cgroup", "cgroup"), ("persistence", "persistence")):
        if isinstance(data.get(field), str):
            setattr(row, column, data[field])
    if row.state == IsolationState.ISOLATED.value and (since := _dt(data.get("since"))) is not None:
        row.since = since
    full = data.get("containerId")
    if isinstance(full, str) and _is_prefix(row.container_id, full):
        _adopt_full_id(db, action, row, full)


def _adopt_full_id(db: Session, action: Action, row: ContainerIsolation, full: str) -> None:
    """The row was created from a prefix: it becomes the full id. If a status already created the full id's row,
    the newer of the two states wins and the prefix row goes."""
    other = _row(db, row.device_id, full)
    if other is None:
        row.container_id = full
    else:
        newer_report = other.reported_at is not None and to_utc(other.reported_at) > to_utc(row.changed_at)
        if not newer_report:
            for column in ("state", "source", "since", "expires_at", "exclusions", "prior_state", "ended_reason"):
                setattr(other, column, getattr(row, column))
            other.changed_at = row.changed_at
        other.last_action_id = row.last_action_id
        for column in ("container_name", "image", "runtime", "cgroup", "persistence"):
            if getattr(other, column) is None:
                setattr(other, column, getattr(row, column))
        db.delete(row)
    action.result = {**action.result, "container_key": full}
    db.flush()


# ---------------------------------------------------------------------------- reconciliation from the status


def _apply_report(row: ContainerIsolation, c: ReportedContainer, now: datetime) -> None:
    row.runtime = c.runtime or row.runtime
    row.cgroup = c.cgroup or row.cgroup
    row.persistence = c.persistence or row.persistence
    row.rule = c.rule if c.source == "policy" else row.rule
    if c.since is not None:
        row.since = datetime.fromtimestamp(c.since, UTC)
    row.expires_at = datetime.fromtimestamp(c.expires_at, UTC) if c.expires_at is not None else None
    row.exclusions = list(c.exclusions)
    if c.dropped_egress is not None:
        row.dropped_egress = c.dropped_egress
    if c.dropped_ingress is not None:
        row.dropped_ingress = c.dropped_ingress
    row.enforced = c.enforced
    row.waiting_since = datetime.fromtimestamp(c.waiting, UTC) if c.waiting is not None else None
    row.reported_at = now


def sync_from_status(
    db: Session, device: Device, report: ContainerIsolationReport | None, now: datetime | None = None
) -> list[dict[str, Any]]:
    """Follow the agent's ``<containerIsolation>``. Returns the state changes (for the audit). Idempotent: the same
    report twice changes nothing the second time."""
    if (device.os or "linux") != "linux" or report is None or report.supported is False or report.locked:
        return []
    now = now or utc_now()
    rows = _prune(db, _rows(db, device.id), now)
    by_id = {r.container_id: r for r in rows}
    holding = sum(1 for r in rows if r.state in HOLDING)
    changes: list[dict[str, Any]] = []
    listed: set[int] = set()
    refused: list[str] = []
    for c in report.containers:
        row = by_id.get(c.container_id)
        if row is None:
            prefixed = [r for r in rows if _is_prefix(r.container_id, c.container_id) and id(r) not in listed]
            if len(prefixed) == 1:
                row = prefixed[0]
                by_id.pop(row.container_id, None)
                row.container_id = c.container_id
                by_id[row.container_id] = row
        new = row is None
        if row is None:
            # Never more isolated rows than the agent can hold, nor more rows than the table keeps per device.
            if holding >= MAX_ISOLATED:
                refused.append(c.container_id)
                continue
            if len(rows) >= MAX_ROWS:
                rows = _prune(db, rows, now, room=1)
                by_id = {r.container_id: r for r in rows}
                if len(rows) >= MAX_ROWS:
                    refused.append(c.container_id)
                    continue
            row = _insert_row(db, device, c.container_id, c.source, now)
            rows.append(row)
            by_id[row.container_id] = row
        listed.add(id(row))
        recent = not new and to_utc(row.changed_at) > now - STATUS_GRACE
        if recent and row.state not in (IsolationState.ISOLATED.value, *PENDING):
            continue  # just released by a confirmed action: a status built before it does not undo it
        _apply_report(row, c, now)
        if row.state in PENDING:
            continue
        if row.state != IsolationState.ISOLATED.value:
            changes.append({"container_id": row.container_id, "from": row.state, "to": "isolated", "source": c.source})
            holding += 1
            row.state = IsolationState.ISOLATED.value
            row.prior_state = None
            row.changed_at = now
            if c.action_id is not None:
                action = db.get(Action, uuid.UUID(c.action_id))
                if action is not None and action.device_id == device.id and is_container_action(action):
                    row.last_action_id = action.id
        row.source = c.source
        row.ended_reason = None
    if report.complete:
        for row in rows:
            if id(row) in listed or row.state != IsolationState.ISOLATED.value:
                continue
            if to_utc(row.changed_at) > now - STATUS_GRACE:
                continue
            expired = row.expires_at is not None and to_utc(row.expires_at) <= now + EXPIRY_SKEW
            reason = "expired" if expired else (row.ended_reason or "container_gone")
            changes.append(
                {"container_id": row.container_id, "from": row.state, "to": "not_isolated", "reason": reason}
            )
            row.state = IsolationState.NOT_ISOLATED.value
            row.ended_reason = reason
            row.enforced = True
            row.waiting_since = None
            row.prior_state = None
            row.changed_at = now
    if refused:
        from openedr.logs import log_event  # local import: keeps the import graph flat

        log_event(
            log,
            logging.WARNING,
            "container isolation rows refused (per-device limits)",
            device=str(device.id),
            refused=len(refused),
            max_isolated=MAX_ISOLATED,
            max_rows=MAX_ROWS,
        )
    db.flush()
    return changes


def observe_events(db: Session, device: Device, rows: list[dict[str, str]]) -> int:
    """``container_events`` rows of a feed batch: the isolation timeline refines why an isolation ended (a row the
    status already ended, or a hint the next status uses) and fills the name and image. Never the state."""
    relevant = [r for r in rows if isinstance(r.get("container_id"), str) and r.get("container_id")]
    if not relevant:
        return 0
    mark_container_host(device, utc_now())
    known = _rows(db, device.id)
    if not known:
        return 0
    touched = 0
    for columns in relevant[:2000]:
        cid = columns["container_id"]
        row = next((r for r in known if r.container_id == cid or _is_prefix(r.container_id, cid)), None)
        if row is None:
            continue
        name, image = (columns.get("name") or "")[:128], (columns.get("image") or "")[:256]
        if name and not row.container_name:
            row.container_name = name
        if image and not row.image:
            row.image = image
        runtime = columns.get("runtime") or ""
        if not row.runtime and CONTAINER_RUNTIME.fullmatch(runtime):
            row.runtime = runtime
        reason = _END_EVENTS.get(columns.get("action") or "")
        if reason is not None and row.state not in PENDING and row.ended_reason != "released":
            row.ended_reason = reason
        touched += 1
    db.flush()
    return touched


# ---------------------------------------------------------------------------- views


def row_view(row: ContainerIsolation) -> dict[str, Any]:
    return {
        "container_id": row.container_id,
        "name": row.container_name,
        "image": row.image,
        "runtime": row.runtime,
        "cgroup": row.cgroup,
        "state": row.state,
        "source": row.source,
        "rule": row.rule,
        "since": iso(row.since),
        "expires_at": iso(row.expires_at),
        "exclusions": list(row.exclusions or []),
        "persistence": row.persistence,
        "dropped_egress": row.dropped_egress,
        "dropped_ingress": row.dropped_ingress,
        # false: the registry says isolate but the attachment is not in the kernel now (the sensor is reapplying)
        "enforced": row.enforced is not False,
        # the container stopped then; the isolation comes back if the same id restarts (the sensor waits 10 min)
        "waiting_since": iso(row.waiting_since),
        "last_action_id": str(row.last_action_id) if row.last_action_id else None,
        "changed_at": iso(row.changed_at),
        "ended_reason": row.ended_reason,
        "reported_at": iso(row.reported_at),
    }


def device_rows(db: Session, device: Device) -> list[ContainerIsolation]:
    return _rows(db, device.id, lock=False)


# ---------------------------------------------------------------------------- inventory (GET /devices/{id}/containers)

INVENTORY_MAX = 500
INVENTORY_DAYS = 7
# ``container_events`` lifecycle ops that mean the container ended (the sensor's ``stop``).
_STOPPED = ("stop",)


def seen_containers(tenant_id: str, device_id: str, days: int, limit: int) -> tuple[list[dict[str, Any]], bool]:
    """Per container id of the device's ``container_events`` in the window: the latest name, image, runtime, pod and
    namespace, first and last seen, its last lifecycle op, its last op overall and its detections; newest first, at
    most ``limit`` (``True`` when more exist). Pod and namespace of an agent that does not send them come from the
    device's detections of those containers (``container_inventory.scan``)."""
    from openedr import container_inventory  # local import: container_inventory builds on this module

    return container_inventory.scan(tenant_id, days, device_ids=[device_id], limit=limit)


def _running(item: dict[str, Any] | None) -> bool | None:
    if item is None:
        return None
    if item.get("last_action") == "isolation_container_gone":
        return False
    lifecycle = item.get("lifecycle")
    return None if lifecycle is None else lifecycle not in _STOPPED


def inventory(
    rows: list[ContainerIsolation], seen: list[dict[str, Any]], *, state: str | None = None, running: bool | None = None
) -> list[dict[str, Any]]:
    """Pure: the containers seen in the window joined with the isolation rows (every isolation row is listed, also
    outside the window). ``state="isolated"``: isolated or in flight; ``running``: by the last lifecycle op."""
    items: list[dict[str, Any]] = []
    used: set[int] = set()
    for s in seen:
        cid = s["container_id"]
        row = next(
            (
                r
                for r in rows
                if id(r) not in used
                and (r.container_id == cid or _is_prefix(r.container_id, cid) or _is_prefix(cid, r.container_id))
            ),
            None,
        )
        if row is not None:
            used.add(id(row))
        items.append(_item(row, s))
    items += [_item(r, None) for r in rows if id(r) not in used]
    if state == "isolated":
        items = [
            i for i in items if i["state"] not in (IsolationState.NOT_ISOLATED.value, IsolationState.UNKNOWN.value)
        ]
    if running is not None:
        items = [i for i in items if i["running"] is running]
    # isolated first (what the operator came for), then the most recently seen
    rank = {
        IsolationState.ISOLATED.value: 0,
        IsolationState.ISOLATION_PENDING.value: 1,
        IsolationState.RELEASE_PENDING.value: 1,
    }
    items.sort(key=lambda i: (rank.get(i["state"], 2), -(_ts(i["last_seen"]))))
    return items


def _ts(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _item(row: ContainerIsolation | None, seen: dict[str, Any] | None) -> dict[str, Any]:
    cid = (
        row.container_id
        if row is not None and (seen is None or len(row.container_id) >= len(seen["container_id"]))
        else (seen or {}).get("container_id", "")
    )
    return {
        "container_id": cid,
        "short_id": cid[:12] if _OCI.fullmatch(cid) else cid,
        "name": (seen or {}).get("name") or (row.container_name if row is not None else None),
        "image": (seen or {}).get("image") or (row.image if row is not None else None),
        # The agent's telemetry (22/11/2026 on), else what its status said of an isolated container.
        "runtime": (seen or {}).get("runtime") or (row.runtime if row is not None else None),
        "pod": (seen or {}).get("pod"),
        "namespace": (seen or {}).get("namespace"),
        "first_seen": iso((seen or {}).get("first_seen")),
        "last_seen": iso((seen or {}).get("last_seen")) or (iso(row.reported_at) if row is not None else None),
        "running": _running(seen),
        # Detections of the container in the window (``feed='detections'`` rows with its id).
        "detections": (seen or {}).get("detections") or 0,
        "state": row.state if row is not None else IsolationState.NOT_ISOLATED.value,
        "isolation": row_view(row) if row is not None else None,
    }
