"""What an agent lost, and when (openedr.loss_history, table device_loss): the gateway records what each status adds
to the agent's loss counters with the interval it covers, so an investigation over a window is told what was lost in
it, instead of "this device has lost telemetry at some point"."""

import re
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select

from openedr import loss_history
from openedr.db import session_scope
from openedr.models import Device, DeviceLoss
from openedr.timeutil import to_utc, utc_now
from tests.conftest import enroll, make_enrollment_token, make_tenant
from tests.test_gateway_status import agent_status_xml


@pytest.fixture
def dev(gw):
    return enroll(gw, make_enrollment_token(make_tenant()))


def _status(gw, dev, *, lost=0, queue="", timestamp=None):
    xml = (
        agent_status_xml(dev["device_id"], dev["tenant_id"])
        .replace('lostSamples="0" ', f'lostSamples="{lost}" ')
        .replace('droppedRows="0"/>', f"{queue}/>" if "droppedRows" in queue else f'droppedRows="0" {queue}/>')
    )
    if timestamp is not None:
        xml = re.sub(r'<meta timestamp="[^"]+"', f'<meta timestamp="{timestamp:%Y-%m-%dT%H:%M:%SZ}"', xml)
    r = gw.post(
        f"/devices/{dev['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {dev['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def _rows(dev):
    with session_scope() as db:
        rows = db.execute(
            select(DeviceLoss).where(DeviceLoss.device_id == uuid.UUID(dev["device_id"])).order_by(DeviceLoss.at)
        )
        return [
            {c: getattr(r, c) for c in (*loss_history.COUNTERS, "sensor_restarts", "since", "at", "reach_from")}
            for r in rows.scalars()
        ]


def _state(dev):
    with session_scope() as db:
        return dict(db.get(Device, uuid.UUID(dev["device_id"])).status_snapshot[loss_history.STATE])


def _queue(batches, items, *, ttl=0, quota=0, age=None, dropped=0):
    text = (
        f'droppedRows="{dropped}" queueLostBatches="{batches}" queueLostItems="{items}" queueDropsTtl="{ttl}" '
        f'queueDropsQuota="{quota}" queueDropsCorrupt="0" queueDropsTooLarge="0"'
    )
    return text if age is None else f'{text} oldestPendingAgeSecs="{age}"'


def test_the_first_status_is_only_a_base_and_what_later_ones_add_is_kept_with_its_interval(gw, dev):
    # Totals the agent already had when the history starts say nothing about when: no row.
    _status(gw, dev, lost=10, queue=_queue(3, 120, ttl=3, age=1500))
    assert _rows(dev) == []
    state = _state(dev)
    assert state["since"] and state["queueLostBatches"] == "3" and state["backlog"] == "1500"

    _status(gw, dev, lost=50, queue=_queue(5, 200, ttl=4, quota=1, age=60, dropped=7))
    (row,) = _rows(dev)
    assert (row["sensor_samples"], row["dropped_rows"]) == (40, 7)
    assert (row["queue_batches"], row["queue_items"], row["queue_ttl"], row["queue_quota"]) == (2, 80, 1, 1)
    assert to_utc(row["since"]) < to_utc(row["at"])
    # A batch the queue dropped was already waiting: it can hold telemetry as old as the oldest batch pending at the
    # previous status (1500 s), not only what happened between the two statuses.
    assert to_utc(row["since"]) - to_utc(row["reach_from"]) == timedelta(seconds=1500)

    # The next lossy status is the same episode: one row, a wider interval, the sums.
    _status(gw, dev, lost=65, queue=_queue(5, 200, ttl=4, quota=1, age=60, dropped=7))
    (merged,) = _rows(dev)
    assert merged["sensor_samples"] == 55 and merged["queue_batches"] == 2
    assert to_utc(merged["since"]) == to_utc(row["since"]) and to_utc(merged["at"]) > to_utc(row["at"])
    assert to_utc(merged["reach_from"]) == to_utc(row["reach_from"])


def test_a_retry_a_late_status_and_a_counter_that_restarted_are_not_counted_twice(gw, dev):
    _status(gw, dev, queue=_queue(3, 120, age=0))
    _status(gw, dev, lost=5, queue=_queue(4, 150, age=0))
    assert [(r["sensor_samples"], r["queue_batches"], r["queue_items"]) for r in _rows(dev)] == [(5, 1, 30)]
    # The agent sends the same status again (it lost the answer): nothing new.
    _status(gw, dev, lost=5, queue=_queue(4, 150, age=0))
    # A status written before the last accepted one arrives late with LOWER counters: not a restart, not a loss.
    _status(gw, dev, lost=5, queue=_queue(3, 120, age=0), timestamp=utc_now() - timedelta(minutes=5))
    assert [(r["sensor_samples"], r["queue_batches"], r["queue_items"]) for r in _rows(dev)] == [(5, 1, 30)]
    assert _state(dev)["queueLostBatches"] == "4"  # the accepted base stands
    # And the next real one counts from that base, not from the late status.
    _status(gw, dev, lost=5, queue=_queue(4, 150, age=0), timestamp=utc_now() + timedelta(seconds=2))
    assert sum(r["queue_batches"] for r in _rows(dev)) == 1
    # The queue was recreated (reinstall): its counters restart from zero, and what they show now was lost since.
    _status(gw, dev, lost=5, queue=_queue(1, 9, age=0), timestamp=utc_now() + timedelta(seconds=4))
    rows = _rows(dev)
    assert sum(r["queue_batches"] for r in rows) == 2 and sum(r["queue_items"] for r in rows) == 39


def test_an_agent_that_does_not_say_how_old_its_backlog_is_gets_the_queue_ttl_as_the_reach(gw, dev):
    _status(gw, dev, queue=_queue(0, 0))
    _status(gw, dev, queue=_queue(1, 10))
    (row,) = _rows(dev)
    assert to_utc(row["since"]) - to_utc(row["reach_from"]) == loss_history.QUEUE_TTL
    # An agent older than the queue counters adds nothing and breaks nothing.
    _status(gw, dev)
    assert len(_rows(dev)) == 1 and _state(dev)["queueLostBatches"] == "1"


def test_the_agent_cannot_write_the_platforms_bookkeeping(gw, dev):
    _status(gw, dev, queue=_queue(3, 120) + '/><lossHistory since="2020-01-01T00:00:00Z" queueLostBatches="0"')
    state = _state(dev)
    assert state["queueLostBatches"] == "3" and not state["since"].startswith("2020")


def test_a_window_is_told_what_can_reach_it_and_whether_the_history_covers_it(gw, dev):
    _status(gw, dev)  # the history of this device starts now
    now = utc_now()
    t0 = now - timedelta(days=2)
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        zero = dict.fromkeys((*loss_history.COUNTERS, "sensor_restarts"), 0)
        base = {"tenant_id": device.tenant_id, "device_id": device.id}
        db.add_all(
            [
                # the sensor lost samples between t0 and t0+1min
                DeviceLoss(**base, **{**zero, "sensor_samples": 9, "sensor_restarts": 1},
                           since=t0, at=t0 + timedelta(minutes=1), reach_from=t0),
                # the queue dropped a batch then, which could hold telemetry from two hours before
                DeviceLoss(**base, **{**zero, "queue_batches": 1, "queue_items": 700, "queue_ttl": 1},
                           since=t0 + timedelta(minutes=5), at=t0 + timedelta(minutes=6),
                           reach_from=t0 - timedelta(hours=2)),
                # long gone: older than anything that can still be investigated
                DeviceLoss(**base, **{**zero, "sensor_samples": 1}, since=now - timedelta(days=401),
                           at=now - timedelta(days=400), reach_from=now - timedelta(days=401)),
            ]
        )  # fmt: skip
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        # A window an hour before the losses: the sensor's cannot reach it, the queue's can.
        early = loss_history.window(db, device, t0 - timedelta(hours=1), t0 - timedelta(minutes=30))
        assert early["collection"]["sensor_samples"] == 0 and early["collection"]["from"] is None
        assert (early["queue"]["queue_batches"], early["queue"]["queue_items"]) == (1, 700)
        assert early["queue"]["from"] < early["queue"]["to"]
        # The history started today: it cannot speak for a window two days ago.
        assert early["covers_window"] is False and early["tracked_since"] is not None
        # A window around the losses holds both.
        around = loss_history.window(db, device, t0 - timedelta(minutes=10), t0 + timedelta(minutes=10))
        assert (around["collection"]["sensor_samples"], around["collection"]["sensor_restarts"]) == (9, 1)
        assert around["queue"]["queue_ttl"] == 1 and around["truncated"] is False
        # After everything, inside the tracked time: nothing recorded, and that is a statement.
        after = loss_history.window(db, device, now + timedelta(seconds=1), now + timedelta(hours=1))
        assert after["covers_window"] is True
        assert not any(after["collection"][k] for k in loss_history.COLLECTION)
        assert not any(after["queue"][k] for k in loss_history.QUEUE)
        assert loss_history.purge(db) == 1
    assert len(_rows(dev)) == 2


def test_a_device_without_a_status_has_no_history_to_speak_of(gw, dev):
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        now = utc_now()
        answer = loss_history.window(db, device, now - timedelta(hours=1), now)
    assert answer["tracked_since"] is None and answer["covers_window"] is False
