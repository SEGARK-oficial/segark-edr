"""The sensor's drops since the previous ``computerStatus`` of the same device (contract §12.2).

The agent reports lifetime counters (since the sensor started): ``alertsDropped``, ``alertsDroppedHigh``,
the three ``eventsDropped*``, ``exportDropped`` (their sum, kept for older platforms) and ``lostSamples``.
Judged as they come, one burst would keep the device degraded until the sensor restarts (the field
finding of 2026-10-23: ``exportDropped > 0`` stayed yellow for hours). So the gateway compares each
``<sensorHealth>`` with the one of the previous status and stores the difference in the snapshot as
``sensorWindow`` (string attributes, like the agent's own, so ``device_health`` reads them the same way
in Python and in SQL).

* **First observation** (no previous ``<sensorHealth>``: the first status, or the previous one came without
  the element): an empty window (``first=true``). Lifetime counters do not say *when* the drops happened, so
  they never turn the device red on their own.
* **Restart** (the base is zero): only for a status **newer** than the previous one (``<meta timestamp>``;
  unknown = arrival order) whose sensor ran again: ``bootId`` changed or ``uptimeSeconds`` went down.
* **Out of order**: lower counters without that evidence, or a "restart" carried by an older status, is a
  status delivered late, never a restart: the previous window is kept.
* **Retry**: the same counters again less than ``RETRY_WINDOW_S`` after the previous status (the agent
  re-sending a status whose answer it lost) keep the previous window, so a zero never erases the drop the
  first delivery found.
"""

from datetime import datetime
from typing import Any

from openedr.gateway.status_xml import SensorCounters, parse_sensor_counters
from openedr.timeutil import iso, to_utc, utc_now

WINDOW = "sensorWindow"
RETRY_WINDOW_S = 60
WINDOW_KEYS = (
    "split",
    "alertsDropped",
    "alertsDroppedHigh",
    "eventsDropped",
    "exportDropped",
    "lostSamples",
    "restarted",
    "first",
    "since",
)


def _timestamp(value: Any) -> datetime | None:
    """``<meta timestamp>`` (ISO 8601) as an aware UTC datetime, or None."""
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError:
        return None


def _newer(previous_ts: Any, current_ts: Any) -> bool:
    """Whether the current status was not written before the previous one (the agent's timestamps have one
    second of resolution; unknown = arrival order)."""
    prev, cur = _timestamp(previous_ts), _timestamp(current_ts)
    if prev is None or cur is None:
        return True
    return cur >= prev


def _ran_again(prev: SensorCounters, cur: SensorCounters) -> bool:
    if prev.boot_id and cur.boot_id and prev.boot_id != cur.boot_id:
        return True
    return prev.uptime is not None and cur.uptime is not None and cur.uptime < prev.uptime


def _window(cur: SensorCounters, base: SensorCounters, *, restarted: bool, first: bool, since: str) -> dict[str, str]:
    return {
        # The agent splits alert and event drops (contract §12.2); without it only exportDropped counts.
        "split": "true" if cur.split else "false",
        "alertsDropped": str(cur.alerts_dropped - base.alerts_dropped),
        "alertsDroppedHigh": str(cur.alerts_dropped_high - base.alerts_dropped_high),
        "eventsDropped": str(cur.events_dropped - base.events_dropped),
        "exportDropped": str(cur.export_dropped - base.export_dropped),
        "lostSamples": str(cur.lost_samples - base.lost_samples),
        "restarted": "true" if restarted else "false",
        "first": "true" if first else "false",
        "since": since,
    }


def _kept(previous_window: Any) -> dict[str, str] | None:
    """The previous ``sensorWindow`` (its own keys only, as bounded text), or None."""
    if not isinstance(previous_window, dict) or not previous_window:
        return None
    return {k: str(previous_window[k])[:64] for k in WINDOW_KEYS if k in previous_window}


def sensor_window(
    previous: Any,
    current: Any,
    previous_at: datetime | None,
    *,
    previous_window: Any = None,
    previous_timestamp: Any = None,
    current_timestamp: Any = None,
    now: datetime | None = None,
) -> dict[str, str] | None:
    """``sensorWindow`` for a new status. ``previous``/``current``: the ``sensorHealth`` attributes of the
    previous and the new snapshot; ``previous_window``: the previous snapshot's ``sensorWindow``; the
    timestamps: their ``<meta timestamp>``. ``None`` when the new status has no ``<sensorHealth>``."""
    cur = parse_sensor_counters(current)
    if cur is None:
        return None
    prev = parse_sensor_counters(previous)
    if prev is None:
        return _window(cur, cur, restarted=False, first=True, since="")
    since = iso(previous_at) or ""
    if _ran_again(prev, cur):
        if _newer(previous_timestamp, current_timestamp):
            return _window(cur, SensorCounters(), restarted=True, first=False, since=since)
        # A late status of the sensor's previous run.
        return _kept(previous_window) or _window(cur, cur, restarted=False, first=False, since=since)
    if any(c < p for c, p in zip(cur.counters(), prev.counters(), strict=True)):
        # Delivered out of order (no bootId/uptime evidence of a restart): never read as a restart.
        return _kept(previous_window) or _window(cur, cur, restarted=False, first=False, since=since)
    if cur.counters() == prev.counters() and previous_at is not None:
        kept = _kept(previous_window)
        age = ((now or utc_now()) - to_utc(previous_at)).total_seconds()
        if kept is not None and age < RETRY_WINDOW_S:
            return kept  # the same status again: what the first delivery found stays
    return _window(cur, prev, restarted=False, first=False, since=since)
