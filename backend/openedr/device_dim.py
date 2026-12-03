"""The device names of the hunting views (``device_dim`` in ClickHouse, datalake migration 0017).

Every hunting view joins ``device_dim`` to bring ``device_name`` and ``device_os``. PostgreSQL stays the source of
truth; the copy is written:

* by the gateway when a device enrolls and when a status report changes its hostname or system
  (:func:`record`, best effort: the request never fails because of it; ``openedr_ingest`` has INSERT on the table);
* by ``openedr sync-device-dim`` (also run by ``openedr migrate``): every device whose copy is missing or differs
  (:func:`sync`, owner credentials).

The table is a ``ReplacingMergeTree(updated_at)``; the views read the latest row per device with ``argMax``.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select

from openedr import clickhouse
from openedr.logs import log_event
from openedr.models import Device
from openedr.timeutil import utc_now

logger = logging.getLogger("openedr.device_dim")

COLUMNS = ["tenant_id", "device_id", "hostname", "os", "os_name", "updated_at"]


def _row(device: Device) -> list[Any]:
    return [
        str(device.tenant_id),
        str(device.id),
        device.hostname or "",
        device.os or "",
        device.os_name or "",
        utc_now(),
    ]


def identity(device: Device) -> tuple[str, str, str]:
    """What the copy holds: a change of any of these is written again."""
    return (device.hostname or "", device.os or "", device.os_name or "")


def record(devices: list[Device]) -> None:
    """Write the current names of ``devices`` (best effort, logged on failure; :func:`sync` repairs later)."""
    if not devices:
        return
    try:
        clickhouse.client().insert("device_dim", [_row(d) for d in devices], column_names=COLUMNS)
    except Exception as exc:  # noqa: BLE001 - never fails the agent's request; the sync job catches up
        log_event(logger, logging.WARNING, "device_dim not written", error=type(exc).__name__, devices=len(devices))


def sync(batch: int = 5000) -> int:
    """Copy every device whose row in ``device_dim`` is missing or stale; returns how many were written."""
    from openedr.db import session_scope

    ch = clickhouse.client()
    # A row dated in the future (a host with a wrong clock) would win argMax in the views and replace every later
    # row in the merges: it is deleted, and the device rewritten below (audit B6).
    future = "updated_at > now64(3) + INTERVAL 5 MINUTE"
    if ch.query(f"SELECT count() FROM device_dim WHERE {future}").result_rows[0][0]:  # noqa: S608 - constant
        ch.command(f"ALTER TABLE device_dim DELETE WHERE {future}", settings={"mutations_sync": 2})
    current = {
        (str(t), str(d)): (h, o, n)
        for t, d, h, o, n in ch.query(
            "SELECT tenant_id, device_id, argMax(hostname, updated_at), argMax(os, updated_at), "
            "argMax(os_name, updated_at) FROM device_dim GROUP BY tenant_id, device_id"
        ).result_rows
    }
    written = 0
    pending: list[list[Any]] = []
    with session_scope() as db:
        for device in db.execute(select(Device).execution_options(include_deleted=True)).scalars():
            if current.get((str(device.tenant_id), str(device.id))) == identity(device):
                continue
            pending.append(_row(device))
            if len(pending) >= batch:
                clickhouse.client().insert("device_dim", pending, column_names=COLUMNS)
                written += len(pending)
                pending = []
    if pending:
        clickhouse.client().insert("device_dim", pending, column_names=COLUMNS)
        written += len(pending)
    return written
