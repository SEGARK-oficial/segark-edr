"""N-06 / R3-03 / R3-09: least-privileged ClickHouse users and the pinned tenant readers."""

import uuid

import clickhouse_connect
import pytest
from clickhouse_connect.driver.exceptions import DatabaseError

from openedr import clickhouse
from openedr.settings import get_settings

INGEST_PW = "test-only-ch-ingest-password-" + "i" * 8
READER_MASTER = "test-only-ch-reader-master-" + "r" * 8


def _client(user, password):
    s = get_settings()
    return clickhouse_connect.get_client(
        host=clickhouse._host(s.clickhouse_url),
        port=clickhouse._port(s.clickhouse_url),
        username=user,
        password=password,
        database=s.clickhouse_database,
        autogenerate_session_id=False,
    )


def _reader(tenant):
    return _client(clickhouse.tenant_reader(tenant), clickhouse.tenant_reader_password(READER_MASTER, tenant))


def _row(tenant):
    from openedr.timeutil import utc_now

    now = utc_now()
    return [
        tenant,
        str(uuid.uuid4()),
        "process_events",
        uuid.uuid4().hex + uuid.uuid4().hex,
        now.replace(tzinfo=None),
        int(now.timestamp()),
        "",
        now,
        1,
        0,
        {"pid": "1"},
    ]


@pytest.fixture(scope="module")
def tenants():
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    clickhouse.provision_users(INGEST_PW, READER_MASTER, [a, b])
    clickhouse.provision_users(INGEST_PW, READER_MASTER, [a, b])  # idempotent
    clickhouse.client().insert("events", [_row(a), _row(a), _row(b)], column_names=clickhouse.EVENT_COLUMNS)
    return a, b


def test_user_names_are_scoped_to_the_database(tenants):
    db = get_settings().clickhouse_database
    assert clickhouse.ingest_user() == f"{db}_ingest" and clickhouse.tenant_reader(tenants[0]).startswith(f"{db}_r_")


def test_ingest_can_only_insert_events(tenants):
    ingest = _client(clickhouse.ingest_user(), INGEST_PW)
    ingest.insert("events", [_row(str(uuid.uuid4()))], column_names=clickhouse.EVENT_COLUMNS)
    for sql in (
        "SELECT count() FROM events",
        "DROP TABLE events",
        "ALTER TABLE events DELETE WHERE 1",
        "SELECT * FROM system.users",
    ):
        with pytest.raises(DatabaseError):
            ingest.query(sql)


def test_tenant_reader_sees_only_its_tenant_whatever_the_sql_says(tenants):
    a, b = tenants
    reader = _reader(a)
    rows = reader.query("SELECT tenant_id, count() FROM events GROUP BY tenant_id").result_rows
    assert rows == [(a, 2)]  # tenant b is invisible although the SQL asks for every tenant
    # R3-03: the tenant cannot be switched from the SQL text or from the request parameters
    with pytest.raises(DatabaseError, match="should not be changed"):
        reader.query(f"SELECT count() FROM events SETTINGS {clickhouse.TENANT_SETTING} = '{b}'")  # noqa: S608
    with pytest.raises(DatabaseError, match="should not be changed"):
        reader.query("SELECT count() FROM events", settings={clickhouse.TENANT_SETTING: b})
    for sql in ("INSERT INTO events (tenant_id) VALUES ('x')", "DROP TABLE events", "TRUNCATE TABLE events"):
        with pytest.raises(DatabaseError):
            reader.command(sql)
    with pytest.raises(DatabaseError):
        _client(clickhouse.tenant_reader(a), clickhouse.tenant_reader_password("wrong-master-xxxxxxxxxxxx", a))


def test_the_shared_reader_is_gone(tenants):
    s = get_settings()
    users = {r[0] for r in clickhouse.client().query("SELECT name FROM system.users").result_rows}
    assert clickhouse.reader_login() not in users
    assert clickhouse.tenant_reader(tenants[0]) in users and s.clickhouse_database


def test_api_readiness_with_pinned_readers(monkeypatch):
    """The API's configured login is only the readers' base name: readiness must not log in with it."""
    s = get_settings()
    monkeypatch.setattr(s, "clickhouse_user", clickhouse.reader_login())
    monkeypatch.setattr(s, "clickhouse_password", "not-a-real-login-xxxxxxxx")
    clickhouse.ping()  # no DatabaseError: the server answers
    monkeypatch.setattr(s, "clickhouse_url", "http://127.0.0.1:1")
    with pytest.raises(OSError):
        clickhouse.ping()


def test_a_missing_tenant_reader_is_a_503_not_a_500(monkeypatch):
    """After a restore (or before provision-roles) the reader does not exist: retryable, and logged."""
    from openedr.http import ApiError

    s = get_settings()
    monkeypatch.setattr(s, "clickhouse_user", clickhouse.reader_login())
    monkeypatch.setattr(s, "clickhouse_password", READER_MASTER)
    with pytest.raises(ApiError) as err:
        clickhouse.tenant_query(str(uuid.uuid4()), "SELECT count() FROM events")  # never provisioned
    assert (err.value.status, err.value.code) == (503, "datalake_unavailable")


@pytest.mark.parametrize(
    "override",
    [
        "max_execution_time = 0",
        "max_execution_time = 3600",
        "max_result_rows = 0",
        "max_memory_usage = 0",
        "result_overflow_mode = 'throw'",
    ],
)
def test_reader_cannot_lift_its_own_limits(tenants, override):
    """R4-06: the limits are constraints; the SQL cannot remove or raise them (0 = unlimited)."""
    reader = _reader(tenants[0])
    with pytest.raises(DatabaseError, match=r"(?i)setting|constraint|should not be changed"):
        reader.query(f"SELECT count() FROM events SETTINGS {override}")  # noqa: S608
    assert reader.query("SELECT count() FROM events SETTINGS max_execution_time = 10").result_rows[0][0] >= 0
