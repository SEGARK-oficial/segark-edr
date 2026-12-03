"""What a device's agent lost, and when (table ``device_loss``, migration 0053).

Every ``computerStatus`` carries the agent's loss counters, and all of them are totals: since the sensor started
(``<sensorHealth>``), since the queue was created on disk (``<datafeed queue*>``, agent contract
``telemetria-perdas`` §1) or since the daemon started (``droppedRows``). A total cannot answer the question an
investigation asks: *was anything lost in the window I am looking at?* So the gateway hands every status to
:func:`observe`, which records what that status **added** to the counters and the interval the addition covers.

Two kinds of loss, with different reach in time:

* **collection** (sensor samples, events and alerts the sensor dropped, rows the daemon dropped before the queue): lost
  when they happened, so between the previous status and this one (``since`` .. ``at``);
* **queue** (batches that left the queue without the server's ack: TTL, disk quota, corrupt, oversized): the batch was
  dropped in that interval, but what it held is older. A batch dropped by TTL or quota was already waiting, so its
  content is at most as old as the oldest batch pending at the previous status (``oldestPendingAgeSecs``; for an agent
  that does not send it, the queue TTL). ``reach_from`` is that bound: the loss can affect telemetry observed from
  ``reach_from`` to ``at``.

The bookkeeping lives in the device's status snapshot under ``lossHistory`` (a platform-owned key, ignored if the
agent sends an element of that name): when the history starts (``since``), the last counters accepted and the
``<meta timestamp>`` of that status. A status written before the last accepted one (delivered late) changes nothing.
A counter lower than the accepted one in a newer status restarted from zero (queue recreated, daemon restarted): what
it shows now was lost since. The first status only sets the base: a total does not say when.

Only losses are written (a healthy fleet adds no rows), and consecutive lossy statuses of a device are merged into one
row per :data:`MERGE_SPAN`, so a device that loses on every status cannot grow the table without bound. The merge
widens the interval, never narrows it: the answer stays an honest upper bound.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from openedr.gateway.status_xml import TelemetryLossReport
from openedr.loss_window import WINDOW as LOSS_WINDOW
from openedr.models import Device, DeviceLoss, DeviceLossGap
from openedr.timeutil import iso, to_utc, utc_now

STATE = "lossHistory"
# The longest telemetry retention of the data lake (detections: 365 days). Older windows cannot be investigated.
RETENTION = timedelta(days=365)
MERGE_SPAN = timedelta(hours=1)
# The agent's queue TTL (``telemetry.queue_ttl_secs``, 14 days): the reach of a queue loss when the agent does not
# say how old its oldest pending batch was.
QUEUE_TTL = timedelta(days=14)
MAX_ROWS = 1000

# <datafeed> attribute -> column. ``droppedRows`` never entered the queue: a collection loss.
QUEUE_COUNTERS = (
    ("queueLostBatches", "queue_batches"),
    ("queueLostItems", "queue_items"),
    ("queueDropsTtl", "queue_ttl"),
    ("queueDropsQuota", "queue_quota"),
    ("queueDropsCorrupt", "queue_corrupt"),
    ("queueDropsTooLarge", "queue_too_large"),
    # Agent contract telemetria-perdas §1: rows pruned from the local journal before the queue. Older than the status
    # interval, like what a dropped batch held: the reach of a queue loss.
    ("rowsLostPruned", "rows_pruned"),
)
DATAFEED_COUNTERS = (*QUEUE_COUNTERS, ("droppedRows", "dropped_rows"))
COLLECTION = ("sensor_samples", "sensor_events", "sensor_alerts", "dropped_rows", "gaps_evicted")
# What the sensor's gaps (``<telemetryLoss><gap>``) describe with their own intervals: for a window the gaps cover,
# these coarse sums would say the same thing twice.
SENSOR_COLLECTION = ("sensor_samples", "sensor_events", "sensor_alerts", "sensor_restarts")
MAX_GAPS = 200
QUEUE = tuple(column for _, column in QUEUE_COUNTERS)
COUNTERS = (*COLLECTION, *QUEUE)


def _count(value: Any) -> int | None:
    """A counter attribute as a non-negative integer, or None when absent or not a number."""
    try:
        n = int(str(value))
    except (TypeError, ValueError):
        return None
    return n if 0 <= n < 2**62 else None


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError:
        return None


def _section(snapshot: dict[str, Any], name: str) -> dict[str, Any]:
    section = snapshot.get(name)
    return section if isinstance(section, dict) else {}


def _sensor_added(before: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, int]:
    """What ``sensorWindow`` (the sensor's drops since the previous status, :mod:`openedr.sensor_window`) adds. A
    window the gateway kept from the previous status (a retry, a status delivered late) was already counted."""
    window = _section(snapshot, "sensorWindow")
    since = str(window.get("since") or "")
    if not since or window.get("first") == "true" or since == str(_section(before, "sensorWindow").get("since") or ""):
        return {}
    split = window.get("split") == "true"
    added = {
        "sensor_samples": _count(window.get("lostSamples")) or 0,
        # Without the split only the sum of alert and event drops is known (older agents): counted as events.
        "sensor_events": _count(window.get("eventsDropped" if split else "exportDropped")) or 0,
        "sensor_alerts": (_count(window.get("alertsDropped")) or 0) if split else 0,
        "sensor_restarts": 1 if window.get("restarted") == "true" else 0,
    }
    return {k: v for k, v in added.items() if v > 0}


def _loss_added(before: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, int]:
    """What ``lossWindow`` (:mod:`openedr.loss_window`) adds: losses the agent counted without a gap record."""
    window = _section(snapshot, LOSS_WINDOW)
    since = str(window.get("since") or "")
    if not since or window.get("first") == "true" or since == str(_section(before, LOSS_WINDOW).get("since") or ""):
        return {}
    evicted = _count(window.get("gapsEvicted")) or 0
    return {"gaps_evicted": evicted} if evicted > 0 else {}


def observe(
    db: Session,
    device: Device,
    before: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    previous_at: datetime | None,
    now: datetime,
    timestamp: Any = None,
) -> DeviceLoss | None:
    """Records what the new status adds to the device's loss counters and sets ``snapshot[STATE]``. ``before`` is the
    previous snapshot, ``snapshot`` the new one (with its ``sensorWindow`` already set), ``previous_at`` when the
    previous status arrived and ``timestamp`` the new status's ``<meta timestamp>``. Returns the row written, if any."""
    state = _section(before, STATE)
    datafeed = _section(snapshot, "datafeed")
    current = {attr: _count(datafeed.get(attr)) for attr, _ in DATAFEED_COUNTERS}
    written, accepted = _timestamp(timestamp), _timestamp(state.get("ts"))
    if state and written is not None and accepted is not None and written < accepted:
        snapshot[STATE] = dict(state)  # a status delivered late: the accepted base stands
        return None
    new_state: dict[str, str] = {"since": str(state.get("since") or iso(now) or "")}
    if written is not None:
        new_state["ts"] = str(timestamp)[:64]
    elif state.get("ts"):
        new_state["ts"] = str(state["ts"])
    # Since when the sensor reports its gaps: from then on they say when the sensor lost. Only a sensor of the contract
    # sends them (``readyAt`` present); a newer agentd with an older sensor sends the element without gaps (§4.1), and
    # a sensor that stops sending them ends the tracking, so "no gap" never hides a loss.
    loss = snapshot.get("telemetryLoss")
    if isinstance(loss, dict) and loss.get("readyAt"):
        new_state["gapsSince"] = str(state.get("gapsSince") or iso(now) or "")[:64]
    backlog = _count(datafeed.get("oldestPendingAgeSecs"))
    if backlog is not None:
        new_state["backlog"] = str(backlog)
    added: dict[str, int] = {}
    for attr, column in DATAFEED_COUNTERS:
        value = current[attr]
        if value is None:
            if attr in state:  # the agent stopped sending it: keep the base for when it comes back
                new_state[attr] = str(state[attr])
            continue
        new_state[attr] = str(value)
        base = _count(state.get(attr))
        if not state or base is None:
            continue  # the first sight of this counter: a total does not say when
        gained = value - base if value >= base else value  # lower in a newer status: it restarted from zero
        if gained > 0:
            added[column] = gained
    snapshot[STATE] = new_state
    if state and previous_at is not None:
        added.update(_sensor_added(before, snapshot))
        added.update(_loss_added(before, snapshot))
    if not added or previous_at is None:
        return None
    since = to_utc(previous_at)
    reach = since
    if any(added.get(column) for column in QUEUE):
        age = _count(state.get("backlog"))
        reach = since - (timedelta(seconds=age) if age is not None else QUEUE_TTL)
    return _record(db, device, since, to_utc(now), reach, added)


def _record(
    db: Session, device: Device, since: datetime, at: datetime, reach: datetime, added: dict[str, int]
) -> DeviceLoss:
    last = (
        db.execute(
            select(DeviceLoss)
            .where(DeviceLoss.device_id == device.id)
            .order_by(DeviceLoss.at.desc(), DeviceLoss.id.desc())
        )
        .scalars()
        .first()
    )
    # The next status after the one that closed the last row, within the span: the same episode.
    if last is not None and to_utc(last.at) >= since and at - to_utc(last.since) <= MERGE_SPAN:
        row = last
        row.at = at
        row.reach_from = min(to_utc(row.reach_from), reach)
    else:
        row = DeviceLoss(
            tenant_id=device.tenant_id,
            device_id=device.id,
            since=since,
            at=at,
            reach_from=reach,
            **dict.fromkeys((*COUNTERS, "sensor_restarts"), 0),
        )
        db.add(row)
    for column, value in added.items():
        setattr(row, column, int(getattr(row, column) or 0) + value)
    return row


def record_gaps(db: Session, device: Device, report: TelemetryLossReport | None, now: datetime) -> int:
    """Stores the ``<gap>`` children of a status, once per device and id (the agent delivers them at least once and
    re-sends the same id with the same values). Returns how many were new."""
    if report is None or not report.gaps:
        return 0
    rows = [
        {
            "tenant_id": device.tenant_id,
            "device_id": device.id,
            "gap_id": gap.gap_id,
            "source": gap.source,
            "detail": gap.detail,
            "scope": gap.scope,
            "start_at": datetime.fromtimestamp(gap.start_ms / 1000, tz=UTC),
            "end_at": datetime.fromtimestamp(gap.end_ms / 1000, tz=UTC),
            "count": gap.count,
            "received_at": now,
        }
        for gap in report.gaps
    ]
    stmt = insert(DeviceLossGap).values(rows).on_conflict_do_nothing(constraint="uq_device_loss_gap_device_gap")
    return db.execute(stmt).rowcount or 0


def _gap_view(gap: DeviceLossGap) -> dict[str, Any]:
    return {
        "source": gap.source,
        "detail": gap.detail,
        "scope": gap.scope,
        "from": iso(to_utc(gap.start_at)),
        "to": iso(to_utc(gap.end_at)),
        "count": int(gap.count or 0),
    }


def gaps_window(db: Session, device: Device, lo: datetime, hi: datetime) -> dict[str, Any]:
    """The sensor's gaps that cross ``[lo, hi)``, oldest first (at most :data:`MAX_GAPS`). ``tracked_since``: since
    when the agent reports gaps (None: never); ``covers_window``: it did for the whole window, so "no gap" means the
    sensor reported no loss in it."""
    state = _section(device.status_snapshot or {}, STATE)
    tracked = _timestamp(state.get("gapsSince"))
    rows = (
        db.execute(
            select(DeviceLossGap)
            .where(
                DeviceLossGap.device_id == device.id,
                DeviceLossGap.tenant_id == device.tenant_id,
                DeviceLossGap.end_at >= lo,
                DeviceLossGap.start_at < hi,
            )
            .order_by(DeviceLossGap.start_at, DeviceLossGap.id)
            .limit(MAX_GAPS + 1)
        )
        .scalars()
        .all()
    )
    return {
        "tracked_since": iso(tracked) if tracked is not None else None,
        "covers_window": tracked is not None and tracked <= lo,
        "items": [_gap_view(g) for g in rows[:MAX_GAPS]],
        "truncated": len(rows) > MAX_GAPS,
    }


def _empty(names: tuple[str, ...]) -> dict[str, Any]:
    return {**dict.fromkeys(names, 0), "from": None, "to": None}


def _add(group: dict[str, Any], row: DeviceLoss, names: tuple[str, ...], start: datetime) -> None:
    if not any(int(getattr(row, n) or 0) for n in names):
        return
    for n in names:
        group[n] += int(getattr(row, n) or 0)
    first, last = iso(start), iso(to_utc(row.at))
    group["from"] = first if group["from"] is None else min(group["from"], first)
    group["to"] = last if group["to"] is None else max(group["to"], last)


def window(db: Session, device: Device, lo: datetime, hi: datetime, now: datetime | None = None) -> dict[str, Any]:
    """The losses recorded for the device that can affect telemetry observed in ``[lo, hi)``.

    ``tracked_since`` is when the history of this device starts (None: no status handled yet) and ``covers_window``
    whether it starts at or before ``lo``: without that, "nothing recorded" only speaks for the part of the window
    after it. ``collection`` and ``queue`` sum what was lost, with the bounds of the intervals involved (``from``,
    ``to``): a merged or late status makes an interval wider than the loss, never narrower."""
    now = now or utc_now()
    lo, hi = to_utc(lo), to_utc(hi)
    state = _section(device.status_snapshot or {}, STATE)
    tracked = _timestamp(state.get("since"))
    if tracked is not None:
        tracked = max(tracked, now - RETENTION)
    rows = (
        db.execute(
            select(DeviceLoss)
            .where(
                DeviceLoss.device_id == device.id,
                DeviceLoss.tenant_id == device.tenant_id,
                DeviceLoss.at > lo,
                DeviceLoss.reach_from < hi,
            )
            .order_by(DeviceLoss.at)
            .limit(MAX_ROWS + 1)
        )
        .scalars()
        .all()
    )
    gaps = gaps_window(db, device, lo, hi)
    # With the gaps covering the window, the sensor's own losses are told by them, with their intervals; the coarse
    # sums of the same losses are left out (rows dropped before the queue and unrecorded losses stay).
    names = tuple(n for n in (*COLLECTION, "sensor_restarts") if not (gaps["covers_window"] and n in SENSOR_COLLECTION))
    collection = _empty((*COLLECTION, "sensor_restarts"))
    queue = _empty(QUEUE)
    for row in rows[:MAX_ROWS]:
        if to_utc(row.since) < hi:
            _add(collection, row, names, to_utc(row.since))
        _add(queue, row, QUEUE, to_utc(row.reach_from))
    return {
        "tracked_since": iso(tracked) if tracked is not None else None,
        "covers_window": tracked is not None and tracked <= lo,
        "collection": collection,
        "queue": queue,
        "gaps": gaps,
        "truncated": len(rows) > MAX_ROWS,
    }


def purge(db: Session, now: datetime | None = None) -> int:
    """Drops rows older than any window that can still be investigated."""
    cutoff = (now or utc_now()) - RETENTION
    gone = db.execute(delete(DeviceLossGap).where(DeviceLossGap.end_at < cutoff)).rowcount or 0
    return gone + (db.execute(delete(DeviceLoss).where(DeviceLoss.at < cutoff)).rowcount or 0)
