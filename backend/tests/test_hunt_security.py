"""Hunting security against the real ClickHouse RBAC (contract §1 and the security audit of PR #151).

Every hunt runs as the tenant's pinned **hunter** (``<db>_h_<hex>``), as in production: its role reads nothing but the
views of ``<db>_hunt`` (SQL SECURITY DEFINER, filtered by the hunter's CONST tenant setting). Three layers are checked
separately: the hunter's RBAC with no validator at all, the authoritative ``EXPLAIN AST`` check, and the tokenizer."""

import threading
import time
import uuid

import clickhouse_connect
import pytest
from clickhouse_connect.driver.exceptions import DatabaseError

from openedr import clickhouse, hunt
from openedr.settings import get_settings
from tests.conftest import auth, login, make_tenant, make_user
from tests.test_hunt import seed, wait

INGEST_PW = "test-only-ch-ingest-password-" + "h" * 8
READER_MASTER = "test-only-ch-hunt-reader-master-" + "m" * 8
WINDOW = {"SQL_openedr_from": "2000-01-01T00:00:00Z", "SQL_openedr_to": "2100-01-01T00:00:00Z"}
SLOW = "SELECT count() FROM process, numbers(1000000) AS a, numbers(1000000) AS b"

# Every bypass the audit found (escaped identifiers, Unicode spaces, unchecked table positions, internal views), plus
# the plain spellings of each structural one: the API must refuse all of them.
ADVERSARIAL = [
    "SELECT e.* FROM process AS p JOIN dns AS d ON p.device_id = d.device_id, `\\x6fpenedr`.ev_process AS e",
    "SELECT x.* FROM process AS p JOIN dns AS d ON p.device_id = d.device_id, `\\x73ystem`.query_log AS x",
    "SELECT * FROM process AS array JOIN `\\x73ystem`.processes AS x ON 1=1",
    "SELECT * FROM process WHERE 1 IN openedr\u00a0.events",
    "SELECT * FROM numbers\u00a0(10000000000)",
    "SELECT sleepEachRow\u00a0(3) FROM process",
    "SELECT url\u00a0('http://127.0.0.1:8123/') FROM process",
    "SELECT * FROM process AS p JOIN dns AS d USING (device_id), `\\x6fpenedr`.events AS e",
    "SELECT * FROM process FINAL, `\\x6fpenedr`.events",
    "WITH `x5fproc_image` AS (SELECT 1) SELECT * FROM `\\x5fproc_image`",
    "SELECT * FROM process AS p JOIN dns AS d ON p.device_id = d.device_id, ev_process AS e",
    "SELECT * FROM process AS p JOIN dns AS d ON p.device_id = d.device_id, system.query_log AS x",
    "SELECT * FROM process AS array JOIN system.processes AS x ON 1 = 1",
    "SELECT * FROM process AS p JOIN dns AS d USING (device_id), events_raw AS e",
    "SELECT * FROM process FINAL, ev_process",
    "WITH _proc_image AS (SELECT 1) SELECT * FROM _proc_image",
    "SELECT * FROM process WHERE device_id IN ev_process",
    "SELECT * FROM process WHERE device_id GLOBAL NOT IN system.processes",
    "SELECT * FROM process WHERE x = system.processes.query",
    'SELECT * FROM "system"."query_log"',
    "SELECT * FROM process; SELECT * FROM system.query_log",
    "SELECT * FROM process SETTINGS SQL_openedr_tenant = 'x'",
    "SELECT * FROM process FORMAT JSONEachRow",
    "SELECT * FROM process INTO OUTFILE '/tmp/x.csv'",
    "SELECT * FROM url('http://127.0.0.1:8123/ping', 'LineAsString')",
    "SELECT * FROM remote('127.0.0.1', system.one)",
    "SELECT * FROM file('x.csv')",
    "SELECT * FROM s3('http://127.0.0.1:9000/b/x.csv')",
    "SELECT version(), hostName(), currentDatabase() FROM process",
]


def _client(user: str, password: str):
    s = get_settings()
    return clickhouse_connect.get_client(
        host=clickhouse._host(s.clickhouse_url),
        port=clickhouse._port(s.clickhouse_url),
        username=user,
        password=password,
        database=clickhouse.hunt_database(),
        autogenerate_session_id=False,
    )


def _owner():
    s = get_settings()
    return _client(s.clickhouse_user, s.clickhouse_password)


def _hunter(tenant: str):
    return _client(clickhouse.tenant_hunter(tenant), clickhouse.tenant_hunter_password(READER_MASTER, tenant))


def _reader(tenant: str):
    return _client(clickhouse.tenant_reader(tenant), clickhouse.tenant_reader_password(READER_MASTER, tenant))


@pytest.fixture(scope="module")
def tenants():
    ta, tb = make_tenant(), make_tenant()
    data = {"a": seed(str(ta), "a"), "b": seed(str(tb), "b")}
    clickhouse.provision_users(INGEST_PW, READER_MASTER, [str(ta), str(tb)])
    owner = _owner()
    _, analyst_a = make_user(ta, "analyst")
    _, analyst_b = make_user(tb, "analyst")
    yield {"ta": str(ta), "tb": str(tb), "data": data, "owner": owner, "a": analyst_a, "b": analyst_b}
    owner.close()


@pytest.fixture
def pinned(monkeypatch, tenants):
    """The API reads through the pinned per-tenant users, exactly like production (deploy/docker-compose.yml)."""
    s = get_settings()
    monkeypatch.setattr(s, "clickhouse_user", clickhouse.reader_login())
    monkeypatch.setattr(s, "clickhouse_password", READER_MASTER)
    clickhouse._hunter_checks.clear()
    return tenants


def _hunt(api, token, sql, **extra):
    r = api.post("/api/hunt/runs", json={"sql": sql, **extra}, headers=auth(token))
    assert r.status_code == 202, r.text
    return wait(api, token, r.json()["id"])


# ----------------------------------------------------------------------------- through the API


def test_hunts_through_the_pinned_hunter_see_only_their_tenant(api, pinned):
    token = login(api, pinned["a"])
    for view in hunt.VIEWS:
        body = _hunt(api, token, f"SELECT DISTINCT device_id FROM {view}")  # noqa: S608 - fixed view names
        assert body["status"] == "done", (view, body["error"])
        seen = {row[0] for row in body["rows"]}
        assert seen <= {pinned["data"]["a"]["linux"], pinned["data"]["a"]["windows"]}, view
        assert seen, view
    other = pinned["data"]["b"]["linux"]
    for sql in (
        f"SELECT count() FROM process WHERE device_id = '{other}'",  # noqa: S608 - a uuid
        "SELECT count() FROM process WHERE process_command_line LIKE '%/b.sh%' OR 1 = 1 AND device_name = 'web-b'",
        "SELECT count() FROM events WHERE columns['message'] = 'marker b'",
    ):
        body = _hunt(api, token, sql)
        assert body["status"] == "done" and body["rows"] == [[0]], (sql, body)
    names = _hunt(api, token, "SELECT groupUniqArray(device_name) FROM process")["rows"][0][0]
    assert sorted(names) == ["web-a", "win-a"]


@pytest.mark.parametrize("sql", ADVERSARIAL)
def test_the_api_refuses_every_bypass(api, pinned, sql):
    token = login(api, pinned["a"])
    r = api.post("/api/hunt/runs", json={"sql": sql}, headers=auth(token))
    assert r.status_code == 422 and r.json()["error"]["code"] == "sql_invalid", r.text
    r = api.post("/api/hunt/validate", json={"sql": sql}, headers=auth(token))
    assert r.status_code == 422, r.text


def test_variable_injection_stays_a_value(api, pinned):
    token = login(api, pinned["a"])
    sql = "SELECT count() FROM process WHERE device_name LIKE '$$Device$$' AND process_name = $$Name$$"
    for value in ("'; DROP TABLE process; --", "' OR 1=1 --", "x' OR device_name = 'web-b"):
        body = _hunt(
            api,
            token,
            sql,
            variables=[{"name": "Device", "value": "%"}, {"name": "Name", "type": "string", "value": value}],
        )
        assert body["status"] == "done" and body["rows"] == [[0]], body
    assert pinned["owner"].query(f"EXISTS TABLE {clickhouse.hunt_database()}.process").result_rows == [(1,)]


# ----------------------------------------------------------------------------- the AST layer alone


def test_the_ast_check_refuses_the_bypasses_by_itself(pinned):
    """Even with the tokenizer out of the way, what ClickHouse parses is refused (audit A1(e))."""
    owner = pinned["owner"]
    raw_cases = [
        "SELECT e.* FROM process AS p JOIN dns AS d ON p.device_id = d.device_id, `\\x6fpenedr`.ev_process AS e",
        "SELECT * FROM process AS array JOIN `\\x73ystem`.processes AS x ON 1=1",
        "SELECT * FROM process WHERE 1 IN openedr\u00a0.events",
        "SELECT * FROM numbers\u00a0(10000000000)",
        "SELECT sleepEachRow\u00a0(3) FROM process",
        "SELECT `u\\x72l`('http://x') FROM process",
        "SELECT * FROM process FINAL, `\\x6fpenedr`.events",
        "WITH c AS (SELECT 1) SELECT * FROM `\\x5fproc_image`",
        "SELECT * FROM process WHERE device_id IN ev_process",
        "SELECT * FROM process WHERE device_id GLOBAL NOT IN `\\x73ystem`.processes",
        "SELECT `\\x76ersion`() FROM process",
    ]
    for sql in raw_cases:
        text = owner.raw_query("EXPLAIN AST " + sql, fmt="TSVRaw").decode()
        fake = hunt.Analysis(sql, [], set(), views=["process", "dns"], ctes=["c"] if "WITH c" in sql else [])
        with pytest.raises(hunt.ApiError) as err:
            hunt.verify_ast(hunt.parse_ast(text), fake)
        assert err.value.status == 422, sql


def _corpus() -> list[str]:
    from tests.test_hunt import test_validator_accepts

    accepted = next(m.args[1] for m in test_validator_accepts.pytestmark if m.name == "parametrize")
    library = [q["sql"] for q in hunt.system_library()]
    examples = [
        "SELECT p.process_name, n.dst_ip FROM process AS p JOIN network AS n ON n.process_guid = p.process_guid, "
        "dns AS d WHERE d.process_guid = p.process_guid",
        "WITH t AS (SELECT device_id FROM network) SELECT * FROM process WHERE device_id IN t",
        "SELECT x.1 FROM process ARRAY JOIN [(1, 2)] AS x",
        "SELECT * FROM process AS p LEFT ARRAY JOIN [1, 2] AS a, [3, 4] AS b "
        "JOIN dns AS d ON d.device_id = p.device_id",
    ]
    return [*accepted, *library, *examples]


def test_differential_tokenizer_vs_clickhouse_parser(pinned):
    """Every SQL the validator accepts in a corpus is parsed by the real ClickHouse (as the hunter) and the tables of
    its AST are exactly the hunting views and CTEs the tokenizer found."""
    hunter = _hunter(pinned["ta"])
    settings = dict(WINDOW)
    for sql in _corpus():
        analysis = hunt.analyze(sql)
        defs = [
            hunt.VariableDef(name=n, type="int" if "N " in n or "Max" in n else "string") for n in analysis.variables
        ]
        bindings, params, _ = hunt.bind(analysis, defs, {}, sample=True)
        compiled = hunt.compile_query(analysis, bindings, 10)
        text = hunter.raw_query(
            "EXPLAIN AST " + compiled.sql, parameters=params or None, settings=settings, fmt="TSVRaw"
        )
        root = hunt.parse_ast(text.decode())
        hunt.verify_ast(root, analysis)  # raises on any divergence

        tables: set[str] = set()

        def walk(node, out=tables):
            if node.kind == "TableIdentifier":
                out.add(node.name)
            for child in node.children:
                walk(child, out)

        walk(root)
        assert tables <= set(hunt.VIEWS) | set(analysis.ctes), (sql, tables)
    hunter.close()


# ----------------------------------------------------------------------------- the hunter's RBAC alone


def test_hunter_rbac_without_any_validator(pinned):
    """What ClickHouse itself enforces on the hunter, whatever SQL reaches it (audit A1(f))."""
    a, b = pinned["ta"], pinned["tb"]
    hunter = _hunter(a)
    db = get_settings().clickhouse_database
    devices = {r[0] for r in hunter.query("SELECT DISTINCT device_id FROM process", settings=WINDOW).result_rows}
    assert devices == {pinned["data"]["a"]["linux"], pinned["data"]["a"]["windows"]}
    # Internal views are readable (they are DEFINER views of the hunt database) but scoped to the tenant too.
    internal = hunter.query("SELECT DISTINCT device_id FROM _proc_image", settings=WINDOW).result_rows
    assert {r[0] for r in internal} <= devices
    with pytest.raises(DatabaseError, match="should not be changed"):
        hunter.query("SELECT count() FROM process", settings={**WINDOW, clickhouse.TENANT_SETTING: b})
    with pytest.raises(DatabaseError, match="Unknown setting"):
        hunter.query("SELECT count() FROM process")
    for sql in (
        f"SELECT count() FROM {db}.events",  # noqa: S608 - test database
        f"SELECT count() FROM {db}.ev_process",  # noqa: S608 - test database
        f"SELECT count() FROM `\\x6f{db[1:]}`.ioc",  # noqa: S608 - test database
        f"SELECT count() FROM process WHERE device_id IN {db}.device_dim",  # noqa: S608 - test database
        "SELECT count() FROM system.query_log",
        "SELECT count() FROM `\\x73ystem`.query_log",
        "SELECT count() FROM system.query_thread_log",
        "SELECT count() FROM system.text_log",
        "SELECT name FROM system.users",
        "SELECT database, name FROM system.tables",
        "SELECT * FROM url('http://127.0.0.1:8123/ping', 'LineAsString')",
        "SELECT * FROM remote('127.0.0.1', system.one)",
        "SELECT * FROM remoteSecure('127.0.0.1', system.one)",
        "SELECT * FROM cluster('default', system.one)",
        "SELECT * FROM file('x.csv', 'CSV', 'a String')",
        "SELECT * FROM s3('http://127.0.0.1:9000/b/x.csv', 'CSV', 'a String')",
        "SELECT * FROM executable('x.sh', 'TSV', 'a String')",
        "SELECT * FROM mysql('127.0.0.1:3306', 'd', 't', 'u', 'p')",
        "SELECT * FROM postgresql('127.0.0.1:5432', 'd', 't', 'u', 'p')",
        f"INSERT INTO {db}.device_dim (tenant_id) VALUES ('x')",  # noqa: S608 - test database
        f"DROP TABLE {clickhouse.hunt_database()}.process",
        "CREATE TEMPORARY TABLE t (a String)",
    ):
        try:
            rows = hunter.query(sql, settings=WINDOW).result_rows
        except DatabaseError:
            continue
        # system.tables only lists what the user may read: the hunt views (and system constants), never the
        # platform database.
        assert sql == "SELECT database, name FROM system.tables", sql
        assert db not in {r[0] for r in rows} and {r[1] for r in rows if r[0] == clickhouse.hunt_database()} <= {
            *hunt.VIEWS,
            *hunt.INTERNAL_VIEWS,
        }
    # Its limits are constraints: the SQL cannot raise them (audit M2).
    for override in ("max_threads = 64", "max_memory_usage = 0", "max_execution_time = 3600", "max_result_bytes = 0"):
        with pytest.raises(DatabaseError, match=r"(?i)setting|constraint|should not be changed"):
            hunter.query(f"SELECT count() FROM process SETTINGS {override}", settings=WINDOW)  # noqa: S608
    hunter.close()
    # And the general reader (used by the structured search) no longer reads the hunt views at all.
    reader = _reader(a)
    with pytest.raises(DatabaseError):
        reader.query("SELECT count() FROM process", settings=WINDOW)
    reader.close()


def test_hunter_sees_and_kills_only_its_own_queries(pinned):
    a, b = pinned["ta"], pinned["tb"]
    hunter_a, hunter_b = _hunter(a), _hunter(b)
    qid = f"hunt-test-{uuid.uuid4()}"
    outcome: dict[str, str] = {}

    def slow_b() -> None:
        try:
            hunter_b.query(SLOW, settings={**WINDOW, "query_id": qid, "max_execution_time": 20})
            outcome["b"] = "finished"
        except DatabaseError as exc:
            outcome["b"] = str(exc)

    thread = threading.Thread(target=slow_b)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if (
                pinned["owner"]
                .query("SELECT count() FROM system.processes WHERE query_id = {q:String}", parameters={"q": qid})
                .result_rows[0][0]
            ):
                break
            time.sleep(0.1)
        seen_by_a = hunter_a.query("SELECT query_id, user FROM system.processes").result_rows
        assert all(user == clickhouse.tenant_hunter(a) for _, user in seen_by_a)
        assert qid not in {q for q, _ in seen_by_a}
        hunter_a.query("KILL QUERY WHERE query_id = {q:String} SYNC", parameters={"q": qid})
        time.sleep(0.5)
        still = (
            pinned["owner"]
            .query("SELECT count() FROM system.processes WHERE query_id = {q:String}", parameters={"q": qid})
            .result_rows[0][0]
        )
        assert still == 1, "tenant A killed tenant B's query"
        seen_by_b = {q for q, _ in hunter_b.query("SELECT query_id, user FROM system.processes").result_rows}
        assert qid in seen_by_b
        hunter_b.query("KILL QUERY WHERE query_id = {q:String} SYNC", parameters={"q": qid})
    finally:
        thread.join(30)
    assert "cancelled" in outcome["b"].lower() or "394" in outcome["b"]


def test_progress_and_cancel_through_the_pinned_hunter(api, pinned):
    token = login(api, pinned["a"])
    r = api.post("/api/hunt/runs", json={"sql": SLOW}, headers=auth(token))
    assert r.status_code == 202, r.text
    run_id = r.json()["id"]
    deadline = time.monotonic() + 10
    progress = None
    while time.monotonic() < deadline:
        body = api.get(f"/api/hunt/runs/{run_id}", headers=auth(token)).json()
        progress = body["progress"]
        if body["status"] == "running" and progress["read_rows"] > 0:
            break
        time.sleep(0.2)
    assert progress is not None and progress["read_rows"] > 0, progress
    r = api.delete(f"/api/hunt/runs/{run_id}", headers=auth(token))
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        left = (
            pinned["owner"]
            .query(
                "SELECT count() FROM system.processes WHERE query_id = {q:String}", parameters={"q": f"hunt-{run_id}"}
            )
            .result_rows[0][0]
        )
        if not left:
            break
        time.sleep(0.2)
    assert not left
    token_b = login(api, pinned["b"])
    assert api.get(f"/api/hunt/runs/{run_id}", headers=auth(token_b)).status_code == 404
    assert api.delete(f"/api/hunt/runs/{run_id}", headers=auth(token_b)).status_code == 404


def test_self_check_disables_hunting_when_the_query_log_is_readable(api, pinned):
    """M4: a hunter that could read system.query_log (every tenant's SQL) makes hunting answer 503."""
    owner, role = pinned["owner"], clickhouse.hunter_role()
    token = login(api, pinned["a"])
    owner.command("SYSTEM FLUSH LOGS")  # the query log table exists only after the first flush
    owner.command(f"GRANT SELECT ON system.query_log TO {role}")
    try:
        clickhouse._hunter_checks.clear()
        r = api.post("/api/hunt/runs", json={"sql": "SELECT 1 FROM process"}, headers=auth(token))
        assert r.status_code == 503 and r.json()["error"]["code"] == "hunting_unavailable"
        assert clickhouse.check_hunters(READER_MASTER, [pinned["ta"]]) == [pinned["ta"]]
    finally:
        owner.command(f"REVOKE SELECT ON system.query_log FROM {role}")  # noqa: S608 - role name
        clickhouse._hunter_checks.clear()
    assert clickhouse.check_hunters(READER_MASTER, [pinned["ta"]]) == []
    assert _hunt(api, token, "SELECT 1 FROM process LIMIT 1")["status"] == "done"


def test_saved_queries_do_not_cross_tenants(api, pinned):
    token_a, token_b = login(api, pinned["a"]), login(api, pinned["b"])
    r = api.post(
        "/api/hunt/queries",
        json={"title": f"A {uuid.uuid4().hex[:6]}", "source": "datalake", "sql": "SELECT * FROM process"},
        headers=auth(token_a),
    )
    assert r.status_code == 201
    saved = r.json()
    assert api.get(f"/api/hunt/queries/{saved['id']}", headers=auth(token_b)).status_code == 404
    lib = api.get("/api/hunt/library?category=custom", headers=auth(token_b)).json()["queries"]
    assert saved["ref"] not in {q["ref"] for q in lib}
    r = api.post(
        "/api/hunt/runs", json={"sql": "SELECT 1 FROM process", "query_ref": saved["ref"]}, headers=auth(token_b)
    )
    assert r.status_code == 404
