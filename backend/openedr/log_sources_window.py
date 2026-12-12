"""The log lines the agent's log sources dropped since the previous ``computerStatus`` (contract §12.3).

``<logSources dropped>`` is a lifetime counter (since the agentd started): the rate limit of a source
(``max_events_per_sec``, burst 5x) counts each line it drops. Judged as it comes, one burst keeps the device
yellow until the agentd restarts: on 2026-12-11 the lab's ubuntu24 dropped 790 syslog lines in the boot minute
and ``log_sources_dropped`` stayed on for as long as the agent ran. So the gateway stores, like
``sensorWindow`` (:mod:`openedr.sensor_window`), what each status added: ``logSourcesWindow``, string
attributes read the same way by ``device_health`` in Python and in SQL.

* **First observation** (no previous ``<logSources>``): an empty window (``first=true``); a total does not say
  when the lines were dropped.
* **Restart**: ``<logSources>`` carries no boot id or uptime, so a lower counter in a status written **after** the
  previous one (``<meta timestamp>``; unknown = arrival order) is the agentd that started again: what it shows
  now was dropped since. A lower counter in an older status is a late delivery: the previous window is kept.
* **Retry**: the same counter again less than ``RETRY_WINDOW_S`` after the previous status keeps the previous
  window, so a re-sent status never erases the drop the first delivery found.
"""

from datetime import datetime
from typing import Any

from openedr.sensor_window import RETRY_WINDOW_S, _newer
from openedr.timeutil import iso, to_utc, utc_now

WINDOW = "logSourcesWindow"
WINDOW_KEYS = ("dropped", "restarted", "first", "since")


def _dropped(element: Any) -> int | None:
    """``<logSources dropped>`` as a non-negative int; None without the element (garbage counts as zero)."""
    if not isinstance(element, dict):
        return None
    raw = element.get("dropped")
    try:
        value = int(str(raw)) if raw is not None else 0
    except ValueError:
        return 0
    return max(0, value)


def _window(dropped: int, *, restarted: bool, first: bool, since: str) -> dict[str, str]:
    return {
        "dropped": str(dropped),
        "restarted": "true" if restarted else "false",
        "first": "true" if first else "false",
        "since": since,
    }


def _kept(previous_window: Any) -> dict[str, str] | None:
    if not isinstance(previous_window, dict) or not previous_window:
        return None
    return {k: str(previous_window[k])[:64] for k in WINDOW_KEYS if k in previous_window}


def log_sources_window(
    previous: Any,
    current: Any,
    previous_at: datetime | None,
    *,
    previous_window: Any = None,
    previous_timestamp: Any = None,
    current_timestamp: Any = None,
    now: datetime | None = None,
) -> dict[str, str] | None:
    """``logSourcesWindow`` for a new status. ``previous``/``current``: the ``logSources`` attributes of the
    previous and the new snapshot; ``previous_window``: the previous snapshot's ``logSourcesWindow``. ``None``
    when the new status has no ``<logSources>``."""
    cur = _dropped(current)
    if cur is None:
        return None
    prev = _dropped(previous)
    if prev is None:
        return _window(0, restarted=False, first=True, since="")
    since = iso(previous_at) or ""
    if cur < prev:
        if _newer(previous_timestamp, current_timestamp):
            return _window(cur, restarted=True, first=False, since=since)
        return _kept(previous_window) or _window(0, restarted=False, first=False, since=since)
    if cur == prev and previous_at is not None:
        kept = _kept(previous_window)
        age = ((now or utc_now()) - to_utc(previous_at)).total_seconds()
        if kept is not None and age < RETRY_WINDOW_S:
            return kept
    return _window(cur - prev, restarted=False, first=False, since=since)
