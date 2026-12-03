"""Feed ingestion under failure (Fase 0, production incident of 2026-11-26).

The agent contract: 2xx removes the batch from the agent's queue, 429/5xx makes it send the very same batch again,
400/413 go to its dead-letter queue. So the gateway must

* never write a batch twice, whatever failed and whenever (F1): counted WITHOUT ``FINAL``, which is what a correlator
  or any reader that skips ``FINAL`` sees;
* answer 2xx to the resend of a batch whose rows reached ClickHouse even if its first answer was lost (a client
  timeout while the server kept writing: the "ghost write");
* never answer 503 forever to one batch (F3): a batch that fails for its own content goes to quarantine with a 2xx,
  so the agent's queue moves on; a storage outage stays a 503 (nothing is lost);
* give a row whose time is clamped the same key on every attempt (F2), and an ``_invalid`` row a stable time;
* fit its whole answer inside the agent's read timeout and the proxy's (F4).
"""

import re
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from clickhouse_connect.driver.client import Client
from clickhouse_connect.driver.exceptions import OperationalError
from sqlalchemy import text

from openedr import clickhouse
from openedr.db import session_scope
from openedr.settings import get_settings
from tests.conftest import ch_count, enroll, feed_request, make_enrollment_token, make_tenant


@pytest.fixture
def device(gw):
    return enroll(gw, make_enrollment_token(make_tenant()))


@pytest.fixture(autouse=True)
def _no_retry_pause(monkeypatch):
    monkeypatch.setattr(clickhouse, "INSERT_RETRY_DELAY_S", 0)


def _recent() -> int:
    return int(time.time()) - 60


def _proc(pid: str, ts: int | None = None) -> dict:
    return {
        "query": "process_events",
        "timestamp": ts if ts is not None else _recent(),
        "columns": {"pid": pid, "path": "/usr/bin/curl", "cmdline": "curl https://x", "uid": "0"},
    }


def _post(gw, device, body, headers):
    return gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)


def _raw_rows(table: str, device_id: str) -> int:
    """Rows physically stored, no FINAL: duplicates are not hidden."""
    sql = f"SELECT count() FROM {table} WHERE device_id = {{d:String}}"  # noqa: S608 - fixed table names
    return int(clickhouse.client().query(sql, parameters={"d": device_id}).result_rows[0][0])


def _ledger(device_id: str) -> int:
    with session_scope() as db:
        return db.execute(
            text("SELECT count(*) FROM feed_batch WHERE device_id = :d"), {"d": uuid.UUID(device_id)}
        ).scalar_one()


def _quarantine(device_id: str) -> list[tuple]:
    with session_scope() as db:
        return [
            tuple(r)
            for r in db.execute(
                text(
                    "SELECT batch_id, reason, attempts, octet_length(body) FROM feed_quarantine "
                    "WHERE device_id = :d ORDER BY batch_id"
                ),
                {"d": uuid.UUID(device_id)},
            )
        ]


class _Ghost:
    """ClickHouse writes the rows, then the client loses the answer (its read timed out, the socket broke): the
    insert raises although the rows are stored. Records the rows of every events insert."""

    def __init__(self, monkeypatch):
        self.on = True
        self.batches: list[list] = []
        real = Client.insert

        def insert(client_self, table, *args, **kwargs):
            result = real(client_self, table, *args, **kwargs)
            if table == "events":
                rows = args[0] if args else kwargs.get("data")
                self.batches.append([list(r) for r in rows])
                if self.on:
                    raise OperationalError("HTTPConnectionPool: Read timed out (the server kept writing)")
            return result

        monkeypatch.setattr(Client, "insert", insert)


def test_ghost_write_then_resend_answers_2xx_and_stores_each_row_once(gw, device, monkeypatch):
    ghost = _Ghost(monkeypatch)
    body, headers = feed_request(device, [_proc("1"), _proc("2")], batch_id=61)
    r = _post(gw, device, body, headers)
    assert r.status_code == 503 and "Retry-After" in r.headers  # the agent keeps the batch
    assert len(ghost.batches) >= 1  # ... and ClickHouse has it already
    ghost.on = False
    r = _post(gw, device, body, headers)
    assert r.status_code == 202, r.text
    dev = device["device_id"]
    assert _raw_rows("events", dev) == 2
    assert _raw_rows("ev_process", dev) == 2  # the typed table fed by the view is not doubled either
    assert ch_count("device_id = {d:String}", {"d": dev}) == 2
    assert _ledger(dev) == 1


def test_batch_already_in_the_ledger_is_202_without_touching_clickhouse(gw, device, monkeypatch):
    body, headers = feed_request(device, [_proc("1")], batch_id=62)
    assert _post(gw, device, body, headers).status_code == 202
    calls = []
    real = Client.insert
    monkeypatch.setattr(Client, "insert", lambda s, table, *a, **k: calls.append(table) or real(s, table, *a, **k))
    r = _post(gw, device, body, headers)
    assert r.status_code == 202 and r.json()["duplicate"] is True
    assert calls == []
    assert _raw_rows("events", device["device_id"]) == 1


def test_resend_after_the_ledger_row_is_gone_does_not_duplicate(gw, device):
    """The ClickHouse side alone keeps a batch idempotent: the ledger row of an accepted batch is missing (a crash
    between the insert and the ledger commit, a restored database) and the agent sends it again."""
    body, headers = feed_request(device, [_proc("1"), _proc("2"), _proc("3")], batch_id=63)
    assert _post(gw, device, body, headers).status_code == 202
    with session_scope() as db:
        db.execute(text("DELETE FROM feed_batch WHERE device_id = :d"), {"d": uuid.UUID(device["device_id"])})
    assert _post(gw, device, body, headers).status_code == 202
    assert _raw_rows("events", device["device_id"]) == 3
    assert _raw_rows("ev_process", device["device_id"]) == 3


def test_poisoned_batch_is_quarantined_with_2xx_and_the_next_batch_goes_through(gw, device, monkeypatch):
    from openedr import alerts

    real = alerts.ingest

    def poisoned(db, tenant_id, device_id, rows):
        if any(row.columns.get("alert_id") == "poison" for row in rows):
            raise ValueError("an alert row the parser cannot handle")
        return real(db, tenant_id, device_id, rows)

    monkeypatch.setattr(alerts, "ingest", poisoned)
    poison = {"query": "detections", "timestamp": _recent(), "columns": {"alert_id": "poison", "rule": "x"}}
    body, headers = feed_request(device, [_proc("1"), poison], batch_id=71)
    r = _post(gw, device, body, headers)
    assert r.status_code == 202, r.text  # not 503: the agent's queue must not stop on this batch
    dev = device["device_id"]
    (row,) = _quarantine(dev)
    assert row[0] == 71 and row[1] == "deterministic" and row[3] == len(body)  # the body is kept for a replay
    # The agent sends it again (its 2xx got lost): still 2xx, nothing rewritten, nothing quarantined twice.
    r = _post(gw, device, body, headers)
    assert r.status_code == 202 and r.json()["duplicate"] is True
    assert len(_quarantine(dev)) == 1
    # The next batch of the same agent is accepted as usual.
    body2, headers2 = feed_request(device, [_proc("2")], batch_id=72)
    r = _post(gw, device, body2, headers2)
    assert r.status_code == 202 and r.json()["accepted"] == 1
    assert _raw_rows("events", dev) == 3  # the quarantined batch's telemetry is stored once, with the next one
    assert _ledger(dev) == 2


def test_a_batch_that_keeps_failing_is_quarantined_after_n_attempts(gw, device, monkeypatch):
    from psycopg.errors import QueryCanceled
    from sqlalchemy.exc import OperationalError as DbOperationalError

    from openedr import device_users

    def stuck(db, dev, rows):  # the statement timeout (SQLSTATE 57014), on every attempt
        raise DbOperationalError(
            "UPDATE device_user", {}, QueryCanceled("canceling statement due to statement timeout")
        )

    monkeypatch.setattr(device_users, "observe_batch", stuck)
    monkeypatch.setattr(get_settings(), "feed_poison_max_attempts", 3, raising=False)
    body, headers = feed_request(device, [_proc("1")], batch_id=81)
    codes = [_post(gw, device, body, headers).status_code for _ in range(3)]
    assert codes == [503, 503, 202]
    dev = device["device_id"]
    (row,) = _quarantine(dev)
    assert row[0] == 81 and row[1] == "attempts" and row[2] == 3
    assert _post(gw, device, body, headers).status_code == 202
    assert _raw_rows("events", dev) == 1  # three inserts of the same batch, one copy


def test_quarantine_is_braked_when_batches_of_many_devices_fail(gw, device, monkeypatch):
    """A fault of the whole fleet (a bad deploy that breaks every batch's alert rows) is not a poisoned batch: once
    batches of `feed_quarantine_brake_devices` devices were quarantined recently, the next one gets a 503 (the agent
    keeps it) instead of a 2xx that would drop its side effects."""
    from datetime import UTC

    from openedr import alerts
    from openedr.models import FeedQuarantine

    other = enroll(gw, make_enrollment_token(make_tenant()))
    with session_scope() as db:
        db.add(FeedQuarantine(device_id=uuid.UUID(other["device_id"]), tenant_id=uuid.UUID(other["tenant_id"]),
                              batch_id=1, body_sha256="b" * 64, reason="deterministic", stage="postgres", error="x",
                              attempts=1, body=b"x", quarantined_at=datetime.now(UTC)))  # fmt: skip

    def broken(*_a, **_k):
        raise TypeError("a regression in the alert parser: every batch fails")

    monkeypatch.setattr(alerts, "ingest", broken)
    monkeypatch.setattr(get_settings(), "feed_quarantine_brake_devices", 2)
    poison = {"query": "detections", "timestamp": _recent(), "columns": {"alert_id": "any", "rule": "x"}}
    body, headers = feed_request(device, [poison], batch_id=75)
    r = _post(gw, device, body, headers)
    assert r.status_code == 503 and "Retry-After" in r.headers
    assert _quarantine(device["device_id"]) == [] and _ledger(device["device_id"]) == 0
    monkeypatch.undo()
    r = _post(gw, device, body, headers)  # the fix is deployed: the batch the agent kept goes through
    assert r.status_code == 202 and r.json()["accepted"] == 1
    assert _raw_rows("events", device["device_id"]) == 1


def test_a_storage_outage_never_quarantines(gw, device, monkeypatch):
    """ClickHouse down for a long time: every attempt is a 503 (the agent keeps the batch), however many there are,
    and the batch is stored once ClickHouse is back."""
    real = Client.insert

    def down(client_self, table, *a, **k):
        if table == "events":
            raise OperationalError("Error HTTPConnectionPool: Max retries exceeded (Connection refused)")
        return real(client_self, table, *a, **k)

    monkeypatch.setattr(get_settings(), "feed_poison_max_attempts", 2, raising=False)
    monkeypatch.setattr(Client, "insert", down)
    body, headers = feed_request(device, [_proc("1")], batch_id=82)
    assert [_post(gw, device, body, headers).status_code for _ in range(4)] == [503] * 4
    monkeypatch.setattr(Client, "insert", real)
    assert _post(gw, device, body, headers).status_code == 202
    assert _quarantine(device["device_id"]) == []
    assert _raw_rows("events", device["device_id"]) == 1


def _later(monkeypatch, seconds: int) -> None:
    """Every clock the gateway may read jumps ``seconds`` ahead (the next attempt comes later)."""
    from openedr.gateway import app as gateway_app
    from openedr.gateway import feeds
    from openedr.timeutil import utc_now as real_now

    monkeypatch.setattr(gateway_app, "utc_now", lambda: real_now() + timedelta(seconds=seconds))

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(seconds=seconds)

    monkeypatch.setattr(feeds, "datetime", Later)


def test_a_clamped_row_has_the_same_key_on_every_attempt(gw, device, monkeypatch):
    """An agent clock far off: observed_at is clamped. The resend, 40 s later, must produce the very same row
    (observed_at is in the sort key; before, it was each attempt's receive time, a permanent duplicate)."""
    ghost = _Ghost(monkeypatch)
    off_clock = _proc("1", ts=1_000_000_000)  # 2001
    body, headers = feed_request(device, [off_clock], batch_id=91)
    assert _post(gw, device, body, headers).status_code == 503
    _later(monkeypatch, 40)
    ghost.on = False
    assert _post(gw, device, body, headers).status_code == 202
    keys = {tuple((r[3], r[4]) for r in rows) for rows in ghost.batches}  # (event_id, observed_at)
    assert len(keys) == 1, keys
    rows = (
        clickhouse.client()
        .query(
            "SELECT time_flag, observed_raw FROM events WHERE device_id = {d:String}",
            parameters={"d": device["device_id"]},
        )
        .result_rows
    )
    assert rows == [("clamped", 1_000_000_000)]


def test_an_invalid_item_without_a_valid_neighbour_has_a_stable_time(gw, device, monkeypatch):
    ghost = _Ghost(monkeypatch)
    body, headers = feed_request(device, [{"query": "not a valid name!", "timestamp": 1}], batch_id=92)
    assert _post(gw, device, body, headers).status_code == 503
    _later(monkeypatch, 40)
    ghost.on = False
    assert _post(gw, device, body, headers).status_code == 202
    keys = {tuple((r[3], r[4]) for r in rows) for rows in ghost.batches}
    assert len(keys) == 1, keys
    assert _raw_rows("events", device["device_id"]) == 1


def _devices_read_timeout() -> float:
    conf = (Path(__file__).resolve().parents[2] / "deploy" / "nginx" / "nginx.conf").read_text()
    # The server block of the agents: the `proxy_read_timeout` that every /devices/ route inherits.
    head = conf.split("location ^~ /devices/", 1)[0]
    return float(re.findall(r"proxy_read_timeout\s+(\d+)s;", head)[-1])


# crates/core/11_tls_transport (agent): each blocking read gives up after 30 s.
AGENT_READ_TIMEOUT_S = 30.0


def test_the_feed_time_budget_fits_inside_the_agent_and_the_proxy():
    s = get_settings()
    per_query = clickhouse.feed_insert_settings("device:1:" + "0" * 64)
    # The server stops waiting before the client does (before: 120 s against 30 s, the "ghost write").
    assert per_query["wait_for_async_insert_timeout"] < s.feed_insert_timeout_s
    assert per_query["async_insert"] == 0 and per_query["insert_deduplication_token"]
    # Two attempts (the internal retry) and the pause between them fit the budget...
    assert 2 * s.feed_insert_timeout_s + clickhouse.INSERT_RETRY_DELAY_S <= s.feed_time_budget_s
    # ... and the budget fits, with room for the PostgreSQL steps, inside what the agent and nginx wait.
    assert s.feed_time_budget_s + 3 <= AGENT_READ_TIMEOUT_S
    assert s.feed_time_budget_s + 3 <= _devices_read_timeout()


def test_every_table_written_by_a_feed_insert_deduplicates():
    """events and every table a materialized view over it fills keep the recent insert tokens (a non-replicated
    MergeTree deduplicates nothing with the default window of 0)."""
    db = get_settings().clickhouse_database
    admin = clickhouse.client()
    targets = {target.rsplit(".", 1)[-1] for target, _ in clickhouse._materialized_views(admin, db).values()}
    assert {"ev_process", "ioc"} <= targets
    for table in sorted(targets | {"events"}):
        ddl = admin.query(
            "SELECT create_table_query FROM system.tables WHERE database = {db:String} AND name = {t:String}",
            parameters={"db": db, "t": table},
        ).result_rows[0][0]
        window = re.search(r"non_replicated_deduplication_window = (\d+)", ddl)
        assert window and int(window.group(1)) >= 10_000, table


def test_failures_are_classified_by_cause():
    """Unit: which failures stop being a 503 (openedr/gateway/failures.py)."""
    import psycopg
    from clickhouse_connect.driver.exceptions import DatabaseError as ChDatabaseError
    from psycopg import errors as pg
    from sqlalchemy import exc as sa

    from openedr.gateway.failures import Failure, classify

    def db(cls, orig):
        return cls("SQL", {}, orig)

    unavailable = [
        OperationalError("HTTPConnectionPool: Read timed out"),
        ChDatabaseError("Code: 252. DB::Exception: Too many parts (300). (TOO_MANY_PARTS)"),
        ChDatabaseError("Code: 243. DB::Exception: Cannot reserve 1.00 MiB, not enough space. (NOT_ENOUGH_SPACE)"),
        ChDatabaseError("Code: 241. DB::Exception: Memory limit exceeded. (MEMORY_LIMIT_EXCEEDED)"),
        ChDatabaseError("Code: 497. DB::Exception: openedr_ingest: Not enough privileges. (ACCESS_DENIED)"),
        db(sa.OperationalError, psycopg.OperationalError("connection refused")),
        db(sa.OperationalError, pg.DiskFull("could not extend file")),
        db(sa.OperationalError, pg.AdminShutdown("terminating connection due to administrator command")),
        sa.TimeoutError("QueuePool limit of size 10 overflow 10 reached"),
        ChDatabaseError("HTTP driver received HTTP status 502, server response: <html>Bad Gateway</html>"),
        ChDatabaseError("Received ClickHouse exception, code: 115, server response: Code: 115. Unknown setting"),
        ConnectionResetError("reset by peer"),
    ]
    retry = [
        db(sa.OperationalError, pg.QueryCanceled("canceling statement due to statement timeout")),
        db(sa.OperationalError, pg.DeadlockDetected("deadlock detected")),
        db(sa.ProgrammingError, pg.UndefinedColumn('column "x" does not exist')),
        ChDatabaseError("Code: 1001. DB::Exception: std::exception. (STD_EXCEPTION)"),
        RuntimeError("something else"),
    ]
    poison = [
        ChDatabaseError("Code: 6. DB::Exception: Cannot parse string 'x' as UInt32. (CANNOT_PARSE_TEXT)"),
        ChDatabaseError("Code: 395. DB::Exception: Value passed to 'throwIf' is non-zero. (FUNCTION_THROW_IF...)"),
        db(sa.IntegrityError, pg.UniqueViolation("duplicate key value violates unique constraint")),
        db(sa.DataError, pg.StringDataRightTruncation("value too long for type character varying(64)")),
        ValueError("invalid literal for int()"),
        KeyError("alert_id"),
    ]
    assert [classify(e) for e in unavailable] == [Failure.UNAVAILABLE] * len(unavailable)
    assert [classify(e) for e in retry] == [Failure.RETRY] * len(retry)
    assert [classify(e) for e in poison] == [Failure.POISON] * len(poison)


def test_old_attempts_and_quarantined_batches_are_purged(gw, device):
    from datetime import UTC

    from openedr.actions import purge_feed_ledger
    from openedr.models import FeedBatchAttempt, FeedQuarantine

    dev, tenant = uuid.UUID(device["device_id"]), uuid.UUID(device["tenant_id"])
    old = datetime.now(UTC) - timedelta(days=400)
    with session_scope() as db:
        db.add(FeedBatchAttempt(device_id=dev, tenant_id=tenant, batch_id=1, body_sha256="a" * 64,
                                first_received_at=old, attempts=1, last_attempt_at=old))  # fmt: skip
        db.add(FeedQuarantine(device_id=dev, tenant_id=tenant, batch_id=1, body_sha256="a" * 64, reason="attempts",
                              stage="postgres", error="x", attempts=5, body=b"x", quarantined_at=old))  # fmt: skip
    with session_scope() as db:
        assert purge_feed_ledger(db) >= 2
    with session_scope() as db:
        for table in ("feed_batch_attempt", "feed_quarantine"):
            count = db.execute(text(f"SELECT count(*) FROM {table} WHERE device_id = :d"), {"d": dev})  # noqa: S608
            assert count.scalar_one() == 0, table
