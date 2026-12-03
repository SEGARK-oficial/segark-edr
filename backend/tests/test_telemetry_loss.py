"""Agent contract telemetria-perdas §4–§9: ``<telemetryLoss>`` with its gaps. The platform reads the counters per
status (``lossWindow``, judged by device_health in Python and in SQL), keeps each gap once per id
(``device_loss_gap``) and tells an investigation window which sensor losses cross it."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import func, select

from openedr import device_health, loss_history
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_status, parse_telemetry_loss
from openedr.loss_window import loss_window
from openedr.models import Device, DeviceLoss, DeviceLossGap
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import enroll, make_enrollment_token, make_tenant
from tests.test_device_health import ONLINE, _device, snap
from tests.test_gateway_status import agent_status_xml

BOOT = "18f0c2a9b1e4d3c21a2b"


def _ms(at: datetime) -> int:
    return int(at.timestamp() * 1000)


def _loss(counters: str = "", children: str = "", boot: str = BOOT) -> str:
    return f'<telemetryLoss schema="1" bootId="{boot}" readyAt="1763900000" {counters}>{children}</telemetryLoss>'


def _gap(seq: int, source: str, start: datetime, end: datetime, count: int, extra: str = "", boot: str = BOOT) -> str:
    return (
        f'<gap id="{boot}:{seq}" source="{source}" startMs="{_ms(start)}" endMs="{_ms(end)}" count="{count}"{extra}/>'
    )


# ------------------------------------------------------------------------------ the parser (pure)


def test_the_contract_example_is_read_with_its_tables_limits_and_gaps():
    xml = agent_status_xml("d", "t").replace(
        "</cs:computerStatus>",
        _loss(
            'ringbufDropped="812" ringbufRecords="4310077" perfLost="96" perfRecords="22871340" forkLost="0" '
            'execLost="3" exitLost="1" engineQueueDropped="0" tablesRateLimited="15230" eventsNacked="0" '
            'eventsDroppedSampling="0" gapsClosed="4" gapsEvicted="0" gapsPending="2" kernelRateDropped="26411" '
            'kernelPressureDropped="0" kernelLimitTableFull="0" fileFiltered="0"',
            '<table name="file_events" rateLimited="15198"/><table name="dns_events" rateLimited="32"/>'
            '<limit type="connect" ratePerSec="5000" procRatePerSec="3000" rateDropped="26411" pressureDropped="0"/>'
            f'<gap id="{BOOT}:1" source="restart" detail="stop" startMs="1763899990412" endMs="1763900000007" '
            'count="37"/>'
            f'<gap id="{BOOT}:7" source="kernel_rate" detail="connect" startMs="1763900412250" endMs="1763900414731" '
            'count="26411" scope="/system.slice/docker-3c60d3f2440c.scope"/>'
            f'<gap id="{BOOT}:8" source="kernel_rate" detail="dns" startMs="1763900412250" endMs="1763900414731" '
            'count="5" scope="pid:4242@/system.slice/nginx.service"/>',
        )
        + "</cs:computerStatus>",
    )
    report = parse_status(xml.encode())
    loss = report.telemetry_loss
    assert loss is not None and loss.boot_id == BOOT
    assert loss.counters["execLost"] == 3 and loss.counters["kernelRateDropped"] == 26411
    assert loss.tables == (("file_events", 15198), ("dns_events", 32))
    assert loss.limits == (("connect", 5000, 3000, 26411, 0),)
    restart, limited, proc = loss.gaps
    assert (restart.source, restart.detail, restart.count, restart.scope) == ("restart", "stop", 37, None)
    assert limited.scope == "/system.slice/docker-3c60d3f2440c.scope" and limited.end_ms == 1763900414731
    assert proc.scope == "pid:4242@/system.slice/nginx.service"
    # The snapshot keeps the counters and a summary, never the gaps (they go to their own table).
    kept = report.snapshot()["telemetryLoss"]
    assert kept["tablesRateLimited"] == "15230" and kept["tables"] == "file_events:15198,dns_events:32"
    assert kept["limits"] == "connect:5000:3000:26411:0" and "startMs" not in str(kept)


def test_a_malformed_gap_is_dropped_and_the_rest_of_the_element_still_counts():
    start = datetime(2026, 11, 24, 12, tzinfo=UTC)
    el = parse_status(
        agent_status_xml("d", "t")
        .replace(
            "</cs:computerStatus>",
            _loss(
                'engineQueueDropped="abc" eventsNacked="4"',
                _gap(1, "ringbuf", start, start + timedelta(seconds=2), 9)
                + _gap(1, "ringbuf", start, start + timedelta(seconds=9), 99)  # same id: the first wins
                + _gap(2, "perf", start + timedelta(seconds=5), start, 1)  # ends before it starts
                + '<gap id="nothex:3" source="perf" startMs="1" endMs="2" count="1"/>'
                + _gap(4, "Ringbuf; DROP", start, start, 1)  # not a source token
                + _gap(5, "future_source", start, start, 3, ' scope="a b"'),  # unknown source kept, bad scope dropped
            )
            + "</cs:computerStatus>",
        )
        .encode()
    ).telemetry_loss
    assert el is not None and "engineQueueDropped" not in el.counters and el.counters["eventsNacked"] == 4
    assert [(g.gap_id.split(":")[1], g.source, g.count, g.scope) for g in el.gaps] == [
        ("1", "ringbuf", 9, None),
        ("5", "future_source", 3, None),
    ]


def test_another_schema_or_no_element_reads_as_absent_and_the_agent_cannot_pose_as_the_window():
    assert parse_telemetry_loss(None) is None
    xml = agent_status_xml("d", "t").replace(
        "</cs:computerStatus>",
        '<telemetryLoss schema="2" bootId="ab"/><lossWindow engineDropped="9"/></cs:computerStatus>',
    )
    report = parse_status(xml.encode())
    assert report.telemetry_loss is None and "telemetryLoss" not in report.snapshot()
    assert "lossWindow" not in report.snapshot()


# ------------------------------------------------------------------------------ the window (pure)


def _snap(boot: str = BOOT, **counters: int) -> dict[str, str]:
    return {"schema": "1", "bootId": boot, **{k: str(v) for k, v in counters.items()}}


def test_the_window_is_what_the_status_added_with_the_sensor_window_rules():
    now = utc_now()
    before = now - timedelta(minutes=15)
    first = loss_window(None, _snap(engineQueueDropped=40), before, now=now)
    assert first is not None and first["first"] == "true" and first["engineDropped"] == "0"
    grew = loss_window(
        _snap(engineQueueDropped=40, execLost=1),
        _snap(engineQueueDropped=41, execLost=3, lifecycleRingDropped=2, kernelRateDropped=10, tablesRateLimited=5),
        before,
        now=now,
    )
    assert grew is not None
    assert (grew["engineDropped"], grew["processLost"], grew["originLimited"], grew["telemetryCut"]) == (
        "1",
        "4",
        "10",
        "5",
    )
    # The sensor ran again: the base is zero.
    again = loss_window(_snap(engineQueueDropped=40), _snap("ffee", engineQueueDropped=2), before, now=now)
    assert again is not None and again["engineDropped"] == "2" and again["restarted"] == "true"
    # Lower without a new run: delivered late, the previous window stands.
    late = loss_window(
        _snap(engineQueueDropped=40), _snap(engineQueueDropped=30), before, previous_window=grew, now=now
    )
    assert late == {k: grew[k] for k in late}
    # The same status again right away (a retry): what the first delivery found stays.
    retry = loss_window(
        _snap(engineQueueDropped=41), _snap(engineQueueDropped=41), now - timedelta(seconds=5), previous_window=grew
    )
    assert retry is not None and retry["engineDropped"] == "1"
    assert loss_window(_snap(), None, before) is None


# ------------------------------------------------------------------------------ device health, Python and SQL


def _win(**attrs: str) -> dict[str, str]:
    base = dict.fromkeys(("engineDropped", "processLost", "originLimited", "telemetryCut", "gapsEvicted"), "0")
    return {**base, "restarted": "false", "first": "false", "since": "2026-11-24T00:00:00+00:00", **attrs}


CASES: dict[str, tuple[Any, ...]] = {
    "nothing lost in the window": ("active", ONLINE, ONLINE, snap(lossWindow=_win()), "good", []),
    "events that never reached the engine": (
        "active",
        ONLINE,
        ONLINE,
        snap(lossWindow=_win(engineDropped="7")),
        "bad",
        ["sensor_engine_dropped"],
    ),
    "process tree, origin limit, cut rows, unrecorded loss": (
        "active",
        ONLINE,
        ONLINE,
        snap(lossWindow=_win(processLost="1", originLimited="900", telemetryCut="3", gapsEvicted="2")),
        "warning",
        ["sensor_process_events_lost", "sensor_origin_limited", "sensor_telemetry_cut", "sensor_loss_unrecorded"],
    ),
    "rows pruned from the local journal": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"rowsLostPruned": "12"}),
        "warning",
        ["datafeed_pruned"],
    ),
}


@pytest.fixture(scope="module")
def case_devices() -> dict[str, uuid.UUID]:
    tenant = make_tenant()
    return {name: _device(tenant, case, f"tl-{i:02d}") for i, (name, case) in enumerate(CASES.items())}


@pytest.mark.parametrize("name", list(CASES))
def test_loss_rules_and_their_sql_twin_agree(case_devices, name):
    *_, expected, reasons = CASES[name]
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, case_devices[name])
        health = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device.id)
        ).scalar_one()
    assert health.state == expected, health.checks
    assert sql_state == expected
    assert health.reasons == reasons


# ------------------------------------------------------------------------------ the gateway and the history


@pytest.fixture
def dev(gw):
    return enroll(gw, make_enrollment_token(make_tenant()))


def _status(gw, dev, loss: str = "", datafeed: str = "") -> None:
    xml = agent_status_xml(dev["device_id"], dev["tenant_id"])
    if datafeed:
        xml = xml.replace('droppedRows="0"/>', f'droppedRows="0" {datafeed}/>')
    xml = xml.replace("</cs:computerStatus>", f"{loss}</cs:computerStatus>")
    r = gw.post(
        f"/devices/{dev['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {dev['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def _gaps(dev) -> list[tuple[str, str, int]]:
    with session_scope() as db:
        rows = db.execute(
            select(DeviceLossGap)
            .where(DeviceLossGap.device_id == uuid.UUID(dev["device_id"]))
            .order_by(DeviceLossGap.gap_id)
        ).scalars()
        return [(g.gap_id, g.source, g.count) for g in rows]


def test_gaps_are_kept_once_per_id_and_tell_the_window_when_the_sensor_lost(gw, dev):
    now = utc_now()
    t = now - timedelta(hours=1)
    _status(gw, dev, _loss('engineQueueDropped="0" gapsEvicted="0"'), 'rowsLostPruned="0"')  # the bases
    gaps = (
        _gap(1, "restart", t, t + timedelta(seconds=10), 0, ' detail="crash"')
        + _gap(2, "lifecycle", t + timedelta(minutes=5), t + timedelta(minutes=5, seconds=2), 3, ' detail="exec"')
        + _gap(3, "kernel_rate", t + timedelta(minutes=20), t + timedelta(minutes=21), 900,
               ' detail="connect" scope="/system.slice/docker-3c60d3f2440c.scope"')
    )  # fmt: skip
    _status(gw, dev, _loss('engineQueueDropped="0" gapsEvicted="2"', gaps), 'rowsLostPruned="40"')
    # At least once: the same gaps again (an unanswered status) are not stored twice.
    _status(gw, dev, _loss('engineQueueDropped="0" gapsEvicted="2"', gaps), 'rowsLostPruned="40"')
    assert _gaps(dev) == [(f"{BOOT}:1", "restart", 0), (f"{BOOT}:2", "lifecycle", 3), (f"{BOOT}:3", "kernel_rate", 900)]
    with session_scope() as db:
        rows = db.execute(select(DeviceLoss).where(DeviceLoss.device_id == uuid.UUID(dev["device_id"]))).scalars()
        assert [(r.rows_pruned, r.gaps_evicted) for r in rows] == [(40, 2)]
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        # The history of gaps starts with the first <telemetryLoss>: a window before it is not covered.
        older = loss_history.window(db, device, t, t + timedelta(minutes=10))
        assert older["gaps"]["covers_window"] is False
        assert [(g["source"], g["detail"], g["count"]) for g in older["gaps"]["items"]] == [
            ("restart", "crash", 0),
            ("lifecycle", "exec", 3),
        ]
        limited = loss_history.window(db, device, t + timedelta(minutes=15), t + timedelta(minutes=30))
        (gap,) = limited["gaps"]["items"]
        assert gap["scope"] == "/system.slice/docker-3c60d3f2440c.scope" and gap["from"] < gap["to"]
        assert limited["gaps"]["truncated"] is False
        # Inside the tracked time with no gap: the sensor reported nothing lost there.
        later = loss_history.window(db, device, now + timedelta(seconds=1), now + timedelta(hours=1))
        assert later["gaps"]["covers_window"] is True and later["gaps"]["items"] == []
        assert later["collection"]["gaps_evicted"] == 0
        # Gone with the retention, like the coarse history.
        db.execute(
            DeviceLossGap.__table__.update()
            .where(DeviceLossGap.device_id == device.id, DeviceLossGap.gap_id == f"{BOOT}:1")
            .values(start_at=now - timedelta(days=401), end_at=now - timedelta(days=400))
        )
        loss_history.purge(db)
        left = db.execute(
            select(func.count()).select_from(DeviceLossGap).where(DeviceLossGap.device_id == device.id)
        ).scalar_one()
    assert left == 2


def test_an_older_sensor_behind_a_newer_agentd_sends_no_gaps_and_never_covers_a_window(gw, dev):
    # §4.1: the element without readyAt nor the ring counters, gaps* at zero.
    old = '<telemetryLoss schema="1" bootId="ab" engineQueueDropped="0" gapsClosed="0" gapsEvicted="0"/>'
    _status(gw, dev, old)
    _status(gw, dev, old)
    now = utc_now()
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        answer = loss_history.window(db, device, now + timedelta(seconds=1), now + timedelta(hours=1))
    assert answer["gaps"]["tracked_since"] is None and answer["gaps"]["covers_window"] is False


def test_with_gaps_covering_the_window_the_coarse_sensor_sums_are_not_said_twice(gw, dev):
    _status(gw, dev, _loss())  # gaps tracked from now on
    now = utc_now()
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        zero = dict.fromkeys((*loss_history.COUNTERS, "sensor_restarts"), 0)
        db.add(
            DeviceLoss(
                tenant_id=device.tenant_id,
                device_id=device.id,
                **{**zero, "sensor_samples": 9, "dropped_rows": 4},
                since=now + timedelta(minutes=1),
                at=now + timedelta(minutes=2),
                reach_from=now + timedelta(minutes=1),
            )
        )
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(dev["device_id"]))
        answer = loss_history.window(db, device, now + timedelta(seconds=30), now + timedelta(minutes=5))
    # The sensor's samples are told by its gaps (none here); rows dropped before the queue are the agentd's, kept.
    assert answer["gaps"]["covers_window"] is True
    assert answer["collection"]["sensor_samples"] == 0 and answer["collection"]["dropped_rows"] == 4
