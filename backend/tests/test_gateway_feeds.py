"""Telemetry ingestion: durable acknowledgement, idempotency, limits (contract §6, §7)."""

import json
import time
import uuid
import zlib

import pytest
from sqlalchemy import func, select

from openedr import clickhouse
from openedr.db import session_scope
from openedr.models import FeedBatch
from openedr.timeutil import utc_now
from tests.conftest import ch_count, enroll, feed_request, make_enrollment_token, make_tenant

PROC = {
    "query": "process_events",
    "timestamp": 1792384592,
    "columns": {"pid": "20294", "path": "/usr/bin/curl", "cmdline": "curl https://x", "uid": "0"},
}


@pytest.fixture
def device(gw):
    return enroll(gw, make_enrollment_token(make_tenant()))


def _post(gw, device, body, headers):
    return gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)


def _ledger(device_id: str) -> int:
    with session_scope() as db:
        return db.execute(
            select(func.count()).select_from(FeedBatch).where(FeedBatch.device_id == uuid.UUID(device_id))
        ).scalar_one()


def test_batch_is_persisted_before_the_2xx(gw, device):
    items = [
        PROC,
        {**PROC, "columns": {**PROC["columns"], "pid": "1"}},
        {"query": "detections", "timestamp": 1792384600, "columns": {"alert_id": "a-1", "rule": "x"}},
    ]
    body, headers = feed_request(device, items, batch_id=7)
    r = _post(gw, device, body, headers)
    assert r.status_code == 202 and r.json()["accepted"] == 3
    # The data is already queryable when the agent gets its 2xx (the insert is synchronous).
    assert ch_count("device_id = {d:String}", {"d": device["device_id"]}) == 3
    assert (
        ch_count(
            "device_id = {d:String} AND tenant_id = {t:String} AND feed = 'detections'",
            {"d": device["device_id"], "t": device["tenant_id"]},
        )
        == 1
    )
    assert _ledger(device["device_id"]) == 1


def test_redelivered_batch_is_idempotent(gw, device):
    body, headers = feed_request(device, [PROC, PROC], batch_id=11)
    assert _post(gw, device, body, headers).status_code == 202
    r = _post(gw, device, body, headers)
    assert r.status_code == 202 and r.json() == {"accepted": 0, "duplicate": True}
    assert ch_count("device_id = {d:String}", {"d": device["device_id"]}) == 2
    assert _ledger(device["device_id"]) == 1


def test_resent_alert_in_a_new_batch_collapses_onto_the_same_row(gw, device):
    # A recent time: one older than the 15-day window is clamped to each batch's receive time (stable across the
    # attempts of ONE batch, not across two batches), and two receive times a second apart are two rows (observed_at
    # is in the sort key). The fixed 1792384600 aged out.
    recent = int(time.time()) - 600
    alert = {"query": "detections", "timestamp": recent, "columns": {"alert_id": "dup-1", "rule": "x"}}
    for batch_id in (21, 22):
        body, headers = feed_request(device, [alert], batch_id=batch_id)
        assert _post(gw, device, body, headers).status_code == 202
    assert ch_count("device_id = {d:String} AND feed = 'detections'", {"d": device["device_id"]}) == 1


def test_sensor_row_resent_after_a_crash_collapses_on_its_eid(gw, device):
    # Agent #69: after a crash the rows sealed in its queue but not yet in the cursor go out again, in a NEW
    # batch (other id, other body), carrying the same eid.
    # Keep the identity fixture inside the accepted clock window as the calendar advances.
    timestamp = int(utc_now().timestamp())
    row = {**PROC, "timestamp": timestamp, "columns": {**PROC["columns"], "eid": "boot-1:7:0"}}
    other = {**PROC, "timestamp": timestamp, "columns": {**PROC["columns"], "pid": "5", "eid": "boot-1:7:1"}}
    first, headers = feed_request(device, [row, other], batch_id=41)
    assert _post(gw, device, first, headers).status_code == 202
    again, headers2 = feed_request(device, [row], batch_id=42)
    assert _post(gw, device, again, headers2).status_code == 202
    assert ch_count("device_id = {d:String} AND feed = 'process_events'", {"d": device["device_id"]}) == 2


def test_sensor_rows_without_eid_keep_the_batch_derived_id(gw, device):
    # An older agent: the same row in a new batch is NOT collapsed (behaviour unchanged).
    for batch_id in (51, 52):
        body, headers = feed_request(device, [PROC], batch_id=batch_id)
        assert _post(gw, device, body, headers).status_code == 202
    assert ch_count("device_id = {d:String} AND feed = 'process_events'", {"d": device["device_id"]}) == 2


def test_eid_is_the_natural_key_of_every_sensor_event_table():
    from openedr.gateway.feeds import decode_batch, event_id

    tables = [
        "process_events", "user_events", "syslog_events", "file_events", "network_connections",
        "dns_events", "account_events", "security_policy_events", "container_events",
    ]  # fmt: skip
    for table in tables:
        item = {"query": table, "timestamp": 1792384592, "columns": {"eid": "b:1:0"}}
        a = decode_batch(json.dumps({"batchId": 1, "items": [item]}).encode(), None, 10)
        b = decode_batch(json.dumps({"batchId": 2, "items": [item, item]}).encode(), None, 10)
        assert a.items[0].natural_key == "b:1:0", table
        assert event_id("dev", a, 0, a.items[0]) == event_id("dev", b, 1, b.items[1]), table
    # The same eid on two tables is two different rows.
    x = decode_batch(
        json.dumps(
            {
                "batchId": 1,
                "items": [
                    {"query": "process_events", "timestamp": 1792384592, "columns": {"eid": "b:1:0"}},
                    {"query": "file_events", "timestamp": 1792384592, "columns": {"eid": "b:1:0"}},
                ],
            }
        ).encode(),
        None,
        10,
    )
    assert event_id("dev", x, 0, x.items[0]) != event_id("dev", x, 1, x.items[1])


def test_action_result_data_takes_the_agents_128_kib_cap():
    """Agent contract §6.7: ``action_result.data`` holds up to 128 KiB (a LiveQuery cut at whole rows above that).
    Every other column, and ``data`` on any other feed, keeps the 64 KiB column cap."""
    from openedr.gateway.feeds import ACTION_RESULT_DATA_MAX, MAX_VALUE_BYTES, decode_batch

    def one(query: str, key: str, size: int) -> tuple[str, str | None]:
        item = {"query": query, "timestamp": 1792384592, "columns": {"action_id": "a", key: "x" * size}}
        decoded = decode_batch(json.dumps({"batchId": 1, "items": [item]}).encode(), None, 10)
        return decoded.items[0].feed, decoded.items[0].columns.get("error")

    assert ACTION_RESULT_DATA_MAX == 128 * 1024
    assert one("action_result", "data", 100 * 1024) == ("action_result", None)
    assert one("action_result", "data", ACTION_RESULT_DATA_MAX) == ("action_result", None)
    assert one("action_result", "data", ACTION_RESULT_DATA_MAX + 1) == ("_invalid", "column data too large")
    assert one("action_result", "message", MAX_VALUE_BYTES + 1) == ("_invalid", "column message too large")
    assert one("process_events", "data", MAX_VALUE_BYTES + 1) == ("_invalid", "column data too large")


def test_same_batch_id_with_new_content_is_kept(gw, device):
    first, headers = feed_request(device, [PROC], batch_id=31)
    assert _post(gw, device, first, headers).status_code == 202
    other_item = {**PROC, "columns": {**PROC["columns"], "pid": "999"}}
    second, headers2 = feed_request(device, [other_item], batch_id=31)
    assert _post(gw, device, second, headers2).status_code == 202
    assert ch_count("device_id = {d:String}", {"d": device["device_id"]}) == 2


def test_storage_outage_returns_503_with_retry_after_and_records_nothing(gw, device, monkeypatch):
    def broken(*_args):
        raise ConnectionError("clickhouse down")

    monkeypatch.setattr(clickhouse, "insert_events", broken)
    body, headers = feed_request(device, [PROC], batch_id=41)
    r = _post(gw, device, body, headers)
    assert r.status_code == 503 and int(r.headers["Retry-After"]) > 0
    assert _ledger(device["device_id"]) == 0
    monkeypatch.undo()
    # The agent keeps the batch and retries: the same body is accepted once storage is back.
    assert _post(gw, device, body, headers).status_code == 202
    assert ch_count("device_id = {d:String}", {"d": device["device_id"]}) == 1


def test_a_transient_clickhouse_failure_is_retried_once_on_a_new_connection(gw, device, monkeypatch):
    """A socket the server closed or a 503 from ClickHouse fails one insert, not the batch: insert_events retries
    once (idempotent: the batch's deduplication token). A second failure still answers 503 to the agent."""
    from clickhouse_connect.driver.exceptions import OperationalError

    real = clickhouse._insert_client
    failures = {"left": 1}

    class Flaky:
        def insert(self, *args, **kwargs):
            if failures["left"] > 0:
                failures["left"] -= 1
                raise OperationalError("Error RemoteDisconnected executing HTTP request attempt 1")
            return real().insert(*args, **kwargs)

        def close(self):
            pass

        def __getattr__(self, name):  # every other call goes to the real client
            return getattr(real(), name)

    monkeypatch.setattr(clickhouse, "_insert_client", Flaky)
    monkeypatch.setattr(clickhouse, "INSERT_RETRY_DELAY_S", 0)
    body, headers = feed_request(device, [PROC], batch_id=43)
    assert _post(gw, device, body, headers).status_code == 202
    assert ch_count("device_id = {d:String}", {"d": device["device_id"]}) == 1
    failures["left"] = 2
    body, headers = feed_request(device, [PROC], batch_id=44)
    assert _post(gw, device, body, headers).status_code == 503


def test_durable_insert_holds_no_database_connection_or_row_lock(gw, device, monkeypatch):
    """The ClickHouse insert waits for fsync (seconds on a slow disk). It must run with no pooled PostgreSQL
    connection checked out (before, every in-flight batch kept one idle in transaction, so a few agents catching
    up a backlog in parallel exhausted the pool and stalled the other device routes) and with the device and
    session rows free."""
    from datetime import timedelta

    from sqlalchemy import update

    from openedr.db import get_engine
    from openedr.models import Device, DeviceSession

    dev_id = uuid.UUID(device["device_id"])
    stale = utc_now() - timedelta(minutes=10)
    with session_scope() as db:  # so that authenticate() and _touch() both write
        db.execute(update(DeviceSession).where(DeviceSession.device_id == dev_id).values(last_used_at=stale))
        db.execute(update(Device).where(Device.id == dev_id).values(last_seen_at=stale))
    real = clickhouse.insert_events
    seen: dict[str, object] = {}

    def probing(rows, *args):
        seen["checked_out"] = get_engine().pool.checkedout()
        with session_scope() as db:
            # NOWAIT: raises at once if the request still held a lock on either row
            db.execute(select(DeviceSession.id).where(DeviceSession.device_id == dev_id).with_for_update(nowait=True))
            db.execute(select(Device.id).where(Device.id == dev_id).with_for_update(nowait=True))
        seen["locks_free"] = True
        real(rows, *args)

    monkeypatch.setattr(clickhouse, "insert_events", probing)
    body, headers = feed_request(device, [PROC], batch_id=43)
    r = _post(gw, device, body, headers)
    assert r.status_code == 202, r.text
    assert seen == {"checked_out": 0, "locks_free": True}
    assert _ledger(device["device_id"]) == 1
    with session_scope() as db:
        last_used = db.execute(select(DeviceSession.last_used_at).where(DeviceSession.device_id == dev_id)).scalar()
        last_seen = db.execute(select(Device.last_seen_at).where(Device.id == dev_id)).scalar()
    assert last_used > stale and last_seen > stale  # both still recorded, in the short transactions


def test_real_clickhouse_unreachable_is_503(gw, device, monkeypatch):
    from openedr.settings import get_settings

    monkeypatch.setattr(get_settings(), "clickhouse_url", "http://127.0.0.1:1")
    clickhouse.reset_client()
    try:
        body, headers = feed_request(device, [PROC], batch_id=42)
        r = _post(gw, device, body, headers)
        assert r.status_code == 503 and "Retry-After" in r.headers
    finally:
        monkeypatch.undo()
        clickhouse.reset_client()


def test_invalid_items_are_kept_not_dropped(gw, device):
    items = [PROC, {"query": "bad name!", "timestamp": 1, "columns": {}}, {"query": "x", "timestamp": "no"}]
    body, headers = feed_request(device, items, batch_id=51)
    r = _post(gw, device, body, headers)
    assert r.status_code == 202 and r.json() == {"accepted": 3, "invalid": 2}
    rows = (
        clickhouse.client()
        .query(
            "SELECT columns['error'] FROM events FINAL WHERE device_id = {d:String} AND feed = '_invalid'",
            parameters={"d": device["device_id"]},
        )
        .result_rows
    )
    assert sorted(r[0] for r in rows) == ["invalid query name", "invalid timestamp"]


@pytest.mark.parametrize(
    ("mutate", "status"),
    [
        ({"X-Uncompressed-Length": "1"}, 400),
        ({"X-Uncompressed-Length": str(64 * 1024 * 1024)}, 413),
        ({"X-Batch-Id": "999"}, 400),
        ({"Content-Encoding": "br"}, 415),
        ({"X-Device-Id": str(uuid.uuid4())}, 400),
        ({"X-Tenant-Id": str(uuid.uuid4())}, 403),
        ({"Authorization": "Bearer nope"}, 401),
    ],
)
def test_header_contract_violations(gw, device, mutate, status):
    body, headers = feed_request(device, [PROC], batch_id=61, **mutate)
    assert _post(gw, device, body, headers).status_code == status


def test_decompression_bomb_is_refused_without_inflating_it_all(gw, device):
    bomb = zlib.compress(b'{"batchId":1,"items":[' + b" " * (200 * 1024 * 1024) + b"]}", 9)
    assert len(bomb) < 1024 * 1024
    _, headers = feed_request(device, [], batch_id=1)
    headers.pop("X-Uncompressed-Length")
    assert _post(gw, device, bomb, headers).status_code == 413


def test_body_above_the_limit_is_refused(gw, device):
    _, headers = feed_request(device, [], batch_id=1)
    big = b"x" * (5 * 1024 * 1024)
    headers.pop("X-Uncompressed-Length")
    assert _post(gw, device, big, headers).status_code == 413


def test_structurally_invalid_batches_are_400(gw, device):
    for raw in (b"[]", b'{"batchId": -1, "items": []}', b'{"batchId": 1, "items": {}}', b"{oops"):
        body = zlib.compress(raw)
        _, headers = feed_request(device, [], batch_id=1)
        headers["X-Uncompressed-Length"] = str(len(raw))
        headers.pop("X-Batch-Id")
        assert _post(gw, device, body, headers).status_code == 400, raw


def test_values_must_be_text_but_scalars_are_coerced(gw, device):
    item = {"query": "process_events", "timestamp": 1792384592, "columns": {"pid": 42, "ok": True, "gone": None}}
    body, headers = feed_request(device, [item], batch_id=71)
    assert _post(gw, device, body, headers).json() == {"accepted": 1, "invalid": 0}
    cols = (
        clickhouse.client()
        .query("SELECT columns FROM events FINAL WHERE device_id = {d:String}", parameters={"d": device["device_id"]})
        .result_rows[0][0]
    )
    assert cols == {"pid": "42", "ok": "true"}


def test_feed_rows_are_stamped_with_the_credential_tenant(gw):
    tenant_a, tenant_b = make_tenant(), make_tenant()
    a = enroll(gw, make_enrollment_token(tenant_a))
    enroll(gw, make_enrollment_token(tenant_b))
    body, headers = feed_request(a, [PROC], batch_id=81)
    assert _post(gw, a, body, headers).status_code == 202
    assert ch_count("tenant_id = {t:String}", {"t": str(tenant_b)}) == 0
    assert ch_count("tenant_id = {t:String}", {"t": str(tenant_a)}) == 1


def test_identity_encoding_is_accepted(gw, device):
    raw = json.dumps({"batchId": 91, "items": [PROC]}).encode()
    _, headers = feed_request(device, [PROC], batch_id=91)
    headers["Content-Encoding"] = "identity"
    headers["X-Uncompressed-Length"] = str(len(raw))
    assert _post(gw, device, raw, headers).status_code == 202
