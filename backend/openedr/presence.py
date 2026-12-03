"""Device presence (agent contract §10.3) in the narrow table ``device_presence`` (migration 0020).

What the gateway learns about an agent's command channel lives here, not in the wide ``device`` row (status
snapshot JSONB, inventory, isolation): the frequent writes then neither rewrite that row nor wait on its row
lock (the status report holds it while it stores a snapshot).

* ``polled_at``: the agent's last ``GET …/commands/…``, written by the poll itself (granularity
  ``POLL_MARK_S``);
* ``stream_*``: the device's current push stream (contract §9, ``openedr/gateway/push.py``): its token, when it
  opened (PostgreSQL's clock), when the gateway worker holding it last saw it open (``stream_seen_at``,
  refreshed by that worker's sweep: one statement per worker and cycle, only for the rows that are due), and
  the replacement budget that stops two machines sharing one credential from taking the stream from each
  other in a loop.

**Command contact** = the latest of ``polled_at`` and ``stream_seen_at``: what the API calls
``last_command_poll_at`` and what gates Live Response (present = within ``command_presence_window_s``).
**Contact** adds ``device.last_seen_at`` (any authenticated request: status, feeds, policy): the enrollment and
the deferred replacement use it to tell a reinstall (the old record went quiet) from a clone or a forged
``machine_id`` (the old record is still talking), see ``openedr/gateway/app.py``.
"""

import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr.models import Device, DevicePresence
from openedr.timeutil import to_utc

POLL_MARK_S = 15  # granularity of polled_at: presence is a 300 s window


def command_contact(row: DevicePresence | None) -> datetime | None:
    """The agent's last command poll or the last time its push stream was seen open."""
    if row is None:
        return None
    return max((to_utc(v) for v in (row.polled_at, row.stream_seen_at) if v is not None), default=None)


def contact(device: Device, row: DevicePresence | None) -> datetime | None:
    """The last time the device's agent was heard from in any way."""
    values = [to_utc(device.last_seen_at)] if device.last_seen_at is not None else []
    last = command_contact(row)
    if last is not None:
        values.append(last)
    return max(values, default=None)


def seen_within(device: Device, row: DevicePresence | None, now: datetime, window_s: float) -> bool:
    last = contact(device, row)
    return last is not None and (now - last).total_seconds() <= window_s


def rows(db: Session, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, DevicePresence]:
    wanted = list(ids)
    if not wanted:
        return {}
    found = db.execute(select(DevicePresence).where(DevicePresence.device_id.in_(wanted))).scalars()
    return {row.device_id: row for row in found}


def mark_polled(db: Session, device: Device, now: datetime) -> None:
    """Contract §10.3: the agent is fetching its commands right now. One statement; the row is rewritten
    only when its value is older than ``POLL_MARK_S``."""
    stmt = pg_insert(DevicePresence).values(device_id=device.id, tenant_id=device.tenant_id, polled_at=now)
    db.execute(
        stmt.on_conflict_do_update(
            index_elements=[DevicePresence.device_id],
            set_={"polled_at": now},
            where=or_(
                DevicePresence.polled_at.is_(None),
                DevicePresence.polled_at < now - timedelta(seconds=POLL_MARK_S),
            ),
        )
    )
