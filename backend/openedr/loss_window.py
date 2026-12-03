"""The ``<telemetryLoss>`` drops since the previous ``computerStatus`` of the same device (agent contract
``telemetria-perdas`` §4.1, §6.2).

``<telemetryLoss>`` counters are totals since the sensor started, like ``<sensorHealth>``; judged as they come, one
burst would keep the device degraded until the sensor restarts. So, as :mod:`openedr.sensor_window` does for
``<sensorHealth>``, the gateway stores what each status added in the snapshot as ``lossWindow`` (string attributes,
read the same way by ``device_health`` in Python and in SQL), with the same rules:

* **first observation** (no previous ``<telemetryLoss>``): an empty window (``first=true``): a total does not say when;
* **restart**: ``bootId`` changed in a status not older than the previous one: the base is zero;
* **out of order**: a lower counter without a new ``bootId``, or a new ``bootId`` in an older status, keeps the
  previous window;
* **retry**: the same counters again within ``RETRY_WINDOW_S`` keep the previous window.

The window groups the counters by what they mean for the analyst (§6.2): events that never reached the detection
engine (``engineQueueDropped``), process creation or exit lost (the process tree may miss nodes), telemetry the sensor
chose not to collect at the origin (``kernelRateDropped`` + ``kernelPressureDropped``), rows cut by the table caps or
refused by agentd (``tablesRateLimited`` + ``eventsNacked``) and losses without a gap record (``gapsEvicted``).
"""

from datetime import datetime
from typing import Any

from openedr.timeutil import iso, to_utc, utc_now

WINDOW = "lossWindow"
RETRY_WINDOW_S = 60
COUNTERS = (
    "engineQueueDropped",
    "forkLost",
    "execLost",
    "exitLost",
    "lifecycleRingDropped",
    "kernelRateDropped",
    "kernelPressureDropped",
    "tablesRateLimited",
    "eventsNacked",
    "gapsEvicted",
)
GROUPS = {
    "engineDropped": ("engineQueueDropped",),
    # forkLost/execLost/exitLost (sensor_bhv) and lifecycleRingDropped (sensor_probe) are different channels.
    "processLost": ("forkLost", "execLost", "exitLost", "lifecycleRingDropped"),
    "originLimited": ("kernelRateDropped", "kernelPressureDropped"),
    "telemetryCut": ("tablesRateLimited", "eventsNacked"),
    "gapsEvicted": ("gapsEvicted",),
}
WINDOW_KEYS = (*GROUPS, "restarted", "first", "since")


def _count(value: Any) -> int:
    text = str(value if value is not None else "").strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 18 else 0


def _counters(attrs: Any) -> tuple[str, dict[str, int]] | None:
    if not isinstance(attrs, dict) or str(attrs.get("schema") or "") != "1":
        return None
    return str(attrs.get("bootId") or ""), {k: _count(attrs.get(k)) for k in COUNTERS}


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError:
        return None


def _newer(previous_ts: Any, current_ts: Any) -> bool:
    prev, cur = _timestamp(previous_ts), _timestamp(current_ts)
    return prev is None or cur is None or cur >= prev


def _window(cur: dict[str, int], base: dict[str, int], *, restarted: bool, first: bool, since: str) -> dict[str, str]:
    out = {group: str(sum(max(0, cur[k] - base.get(k, 0)) for k in names)) for group, names in GROUPS.items()}
    out.update({"restarted": "true" if restarted else "false", "first": "true" if first else "false", "since": since})
    return out


def _kept(previous_window: Any) -> dict[str, str] | None:
    if not isinstance(previous_window, dict) or not previous_window:
        return None
    return {k: str(previous_window[k])[:64] for k in WINDOW_KEYS if k in previous_window}


def loss_window(
    previous: Any,
    current: Any,
    previous_at: datetime | None,
    *,
    previous_window: Any = None,
    previous_timestamp: Any = None,
    current_timestamp: Any = None,
    now: datetime | None = None,
) -> dict[str, str] | None:
    """``lossWindow`` for a new status. ``previous``/``current``: the ``telemetryLoss`` snapshots; ``None`` when the
    new status has no ``<telemetryLoss>``."""
    parsed = _counters(current)
    if parsed is None:
        return None
    boot, cur = parsed
    before = _counters(previous)
    if before is None:
        return _window(cur, cur, restarted=False, first=True, since="")
    prev_boot, prev = before
    since = iso(previous_at) or ""
    if boot and prev_boot and boot != prev_boot:
        if _newer(previous_timestamp, current_timestamp):
            return _window(cur, {}, restarted=True, first=False, since=since)
        return _kept(previous_window) or _window(cur, cur, restarted=False, first=False, since=since)
    if any(cur[k] < prev[k] for k in COUNTERS):
        return _kept(previous_window) or _window(cur, cur, restarted=False, first=False, since=since)
    if cur == prev and previous_at is not None:
        kept = _kept(previous_window)
        age = ((now or utc_now()) - to_utc(previous_at)).total_seconds()
        if kept is not None and age < RETRY_WINDOW_S:
            return kept
    return _window(cur, prev, restarted=False, first=False, since=since)
