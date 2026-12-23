"""ClickHouse: the single canonical store for telemetry.

A feed batch is written by one synchronous INSERT (``async_insert=0``) carrying an ``insert_deduplication_token``
derived from the batch (``device:batchId:body sha256``); ``events`` and every table its materialized views fill keep
the most recent tokens (``non_replicated_deduplication_window``, datalake migration 0014). So the same batch written
twice (a resend after a lost answer, a client timeout while the server kept writing, the internal retry) is stored
once, without ``FINAL``. The agent-gateway acknowledges a batch only after this call returns.

Why not ``async_insert`` (the mode until Fase 0): on ClickHouse 24.3 an asynchronous flush runs with the settings of
the FIRST insert of the queue, its ``insert_deduplication_token`` included (``AsynchronousInsertQueue`` drops the
token from the queue key only), and a non-replicated MergeTree does not read the per-insert tokens: with a
deduplication window, a resent batch would make the whole flush, other agents' rows with it, look like a duplicate.
Without a window (the old mode) nothing is deduplicated at write time at all.
"""

import hashlib
import hmac
import logging
import re
import threading
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import clickhouse_connect
import clickhouse_connect.common
from clickhouse_connect.driver.client import Client
from clickhouse_connect.driver.exceptions import OperationalError

from openedr.settings import get_settings
from openedr.timeutil import utc_now

logger = logging.getLogger("openedr.clickhouse")

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "datalake" / "migrations"

EVENT_COLUMNS = [
    "tenant_id",
    "device_id",
    "feed",
    "event_id",
    "observed_at",
    "observed_raw",
    "time_flag",
    "received_at",
    "batch_id",
    "item_index",
    "columns",
]


def feed_dedup_token(device_id: str, batch_id: int, body_sha256: str) -> str:
    """The insert deduplication token of one batch: the same batch (same device, id and body) always maps to it."""
    return f"{device_id}:{batch_id}:{body_sha256}"


def feed_insert_settings(token: str) -> dict[str, Any]:
    """Per-query settings of a feed insert (see the module docstring)."""
    s = get_settings()
    return {
        "async_insert": 0,
        # Explicit, should an operator's profile turn asynchronous inserts back on: the server stops waiting before
        # the client gives up (the server default, 120 s, against a 30 s client caused the ghost writes).
        "wait_for_async_insert_timeout": max(1, int(s.feed_insert_timeout_s) - 2),
        "insert_deduplicate": 1,
        "insert_deduplication_token": token,
        # On 24.3 a materialized view still receives a block the source table dropped as a duplicate: each target
        # deduplicates on its own, with the token suffixed by the view's id (`ioc` is filled by three views, so the
        # bare token would make the second view's rows look like the first view's).
        "deduplicate_blocks_in_dependent_materialized_views": 1,
        "update_insert_deduplication_token_in_dependent_materialized_views": 1,
    }


_local = threading.local()

# The tenant row policy reads a custom ``SQL_*`` setting; let the server (not the client library's
# static list) decide which settings exist.
clickhouse_connect.common.set_setting("invalid_setting_action", "send")


def _new_client(database: str | None) -> Client:
    s = get_settings()
    return clickhouse_connect.get_client(
        dsn=None,
        host=_host(s.clickhouse_url),
        port=_port(s.clickhouse_url),
        secure=s.clickhouse_url.startswith("https://"),
        username=s.clickhouse_user,
        password=s.clickhouse_password,
        database=database or "default",
        connect_timeout=s.clickhouse_connect_timeout_s,
        send_receive_timeout=s.clickhouse_send_receive_timeout_s,
        compress=True,
        autogenerate_session_id=False,
    )


def _host(url: str) -> str:
    return url.split("://", 1)[-1].split(":", 1)[0].split("/", 1)[0]


def _port(url: str) -> int:
    rest = url.split("://", 1)[-1].split("/", 1)[0]
    if ":" in rest:
        return int(rest.rsplit(":", 1)[1])
    return 8443 if url.startswith("https://") else 8123


def _connection_key() -> tuple[str, str, str, str]:
    s = get_settings()
    return (s.clickhouse_url, s.clickhouse_user, s.clickhouse_password, s.clickhouse_database)


def client() -> Client:
    """A per-thread client bound to the platform database (clients are not thread-safe). A thread's
    client is rebuilt when the connection settings change (a client cached by another thread must
    never keep using the old server or credentials)."""
    c = getattr(_local, "client", None)
    if c is not None and getattr(_local, "key", None) != _connection_key():
        reset_client()
        c = None
    if c is None:
        c = _new_client(get_settings().clickhouse_database)
        _local.client, _local.key = c, _connection_key()
    return c


def reset_client() -> None:
    c = getattr(_local, "client", None)
    if c is not None:
        try:
            c.close()
        finally:
            _local.client = None


INSERT_RETRY_DELAY_S = 0.25


def _insert_client() -> Client:
    """The feed insert's own per-thread client: its read timeout is the insert budget (``feed_insert_timeout_s``),
    not the 30 s of the reads."""
    s = get_settings()
    key = (*_connection_key(), s.feed_insert_timeout_s)
    c = getattr(_local, "insert_client", None)
    if c is not None and getattr(_local, "insert_key", None) != key:
        reset_insert_client()
        c = None
    if c is None:
        c = clickhouse_connect.get_client(
            dsn=None,
            host=_host(s.clickhouse_url),
            port=_port(s.clickhouse_url),
            secure=s.clickhouse_url.startswith("https://"),
            username=s.clickhouse_user,
            password=s.clickhouse_password,
            database=s.clickhouse_database,
            connect_timeout=min(s.clickhouse_connect_timeout_s, s.feed_insert_timeout_s),
            send_receive_timeout=s.feed_insert_timeout_s,
            compress=True,
            autogenerate_session_id=False,
        )
        _local.insert_client, _local.insert_key = c, key
    return c


def reset_insert_client() -> None:
    c = getattr(_local, "insert_client", None)
    if c is not None:
        try:
            c.close()
        finally:
            _local.insert_client = None


def insert_events(rows: Sequence[Sequence[Any]], token: str, deadline: float | None = None) -> None:
    """Durable, idempotent insert of one batch's rows (see module docstring). Raises on any failure.

    A transient failure — ``OperationalError``: the connection broke (a socket the server closed, a read timeout) or
    the server answered 429/503/504 — is retried once on a fresh connection, if a whole attempt still fits before
    ``deadline`` (``time.monotonic()``). That is safe even when the failed attempt was written after all: the
    deduplication token makes the second write a no-op. A server error about the data (``DatabaseError``) is not
    retried."""
    settings = feed_insert_settings(token)
    for attempt in (1, 2):
        try:
            _insert_client().insert("events", rows, column_names=EVENT_COLUMNS, settings=settings)
            return
        except OperationalError as exc:
            reset_insert_client()  # a broken connection must not poison the next request
            late = deadline is not None and (
                time.monotonic() + INSERT_RETRY_DELAY_S + get_settings().feed_insert_timeout_s > deadline
            )
            if attempt == 2 or late:
                raise
            logger.warning("clickhouse insert failed (%s); retrying once on a new connection", type(exc).__name__)
            time.sleep(INSERT_RETRY_DELAY_S)
        except Exception:
            reset_insert_client()
            raise


def conversations_db() -> str:
    """O banco do conteúdo das conversas com IA (datalake 0025), separado da telemetria genérica."""
    return f"{get_settings().clickhouse_database}_conversas"


def conversations_table() -> str:
    return f"{conversations_db()}.ai_conversation_events"


def insert_conversations(
    rows: Sequence[Sequence[Any]], column_names: Sequence[str], token: str, deadline: float | None = None
) -> None:
    """Insert durável e idempotente no armazenamento de conteúdo (nunca em ``events``), com o mesmo token de
    deduplicação por lote e a mesma repetição única de :func:`insert_events`."""
    settings = {k: v for k, v in feed_insert_settings(token).items() if "materialized_views" not in k}
    for attempt in (1, 2):
        try:
            _insert_client().insert(
                "ai_conversation_events",
                rows,
                column_names=list(column_names),
                database=conversations_db(),
                settings=settings,
            )
            return
        except OperationalError as exc:
            reset_insert_client()
            late = deadline is not None and (
                time.monotonic() + INSERT_RETRY_DELAY_S + get_settings().feed_insert_timeout_s > deadline
            )
            if attempt == 2 or late:
                raise
            logger.warning("conversation insert failed (%s); retrying once", type(exc).__name__)
            time.sleep(INSERT_RETRY_DELAY_S)
        except Exception:
            reset_insert_client()
            raise


def ping() -> None:
    s = get_settings()
    if s.clickhouse_user == reader_login():
        # The API has no ClickHouse login of its own (one pinned reader per tenant, and none before
        # bootstrap): readiness means the server answers. Readers are checked by every read.
        import urllib.request

        scheme = "https" if s.clickhouse_url.startswith("https://") else "http"
        url = f"{scheme}://{_host(s.clickhouse_url)}:{_port(s.clickhouse_url)}/ping"
        with urllib.request.urlopen(url, timeout=3) as r:  # noqa: S310 - scheme fixed above
            if r.status != 200:
                raise RuntimeError(f"clickhouse /ping answered {r.status}")
        return
    client().command("SELECT 1")


def _materialized_views(admin: Client, db: str) -> dict[str, tuple[str, str]]:
    """name -> (target table, SELECT) for every materialized view of the database."""
    rows = admin.query(
        "SELECT name, as_select, create_table_query FROM system.tables "
        "WHERE database = {db:String} AND engine = 'MaterializedView'",
        parameters={"db": db},
    ).result_rows
    out = {}
    for name, query, ddl in rows:
        target = re.search(r"\bTO\s+([A-Za-z0-9_.`]+)", ddl)
        if target:
            out[name] = (target.group(1).replace("`", ""), query)
    return out


def _backfill(admin: Client, db: str, before: dict[str, tuple[str, str]]) -> None:
    """Feed a new view's target with the rows `events` already holds (views only see new inserts).

    Only views that did not exist before the migration: a view re-created by a migration keeps its
    target table, already filled. Rows inserted while this runs reach the target twice; the
    ReplacingMergeTree key (event_id) collapses them."""
    for name, (target, query) in _materialized_views(admin, db).items():
        if name in before:
            continue
        admin.command(f"INSERT INTO {target} {query}")  # identifiers from system.tables


HUNT_FROM_SETTING = "SQL_openedr_from"
HUNT_TO_SETTING = "SQL_openedr_to"
VIEW_ANALYSIS_SETTINGS = {
    "SQL_openedr_tenant": "",
    HUNT_FROM_SETTING: "1970-01-01T00:00:00Z",
    HUNT_TO_SETTING: "1970-01-01T00:00:00Z",
}


def hunt_database() -> str:
    """The database of the hunting views (datalake migration 0017): the hunt engine's current database."""
    return f"{get_settings().clickhouse_database}_hunt"


def migrate() -> list[str]:
    """Apply ``datalake/migrations/*.sql`` in order; returns the versions applied now."""
    s = get_settings()
    admin = _new_client(None)
    admin.command(f"CREATE DATABASE IF NOT EXISTS {s.clickhouse_database}")
    admin.command(
        f"CREATE TABLE IF NOT EXISTS {s.clickhouse_database}.schema_migrations "
        "(version String, applied_at DateTime64(3, 'UTC')) ENGINE = MergeTree ORDER BY version"
    )
    ledger_sql = f"SELECT version FROM {s.clickhouse_database}.schema_migrations"  # noqa: S608 - validated identifier
    done = {row[0] for row in admin.query(ledger_sql).result_rows}
    applied: list[str] = []
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        version = path.stem
        if version in done:
            continue
        sql = path.read_text().replace("{db}", s.clickhouse_database)
        views_before = _materialized_views(admin, s.clickhouse_database)
        # Drop full-line comments before splitting, so a ';' inside a comment cannot split a statement.
        code = "\n".join(line for line in sql.splitlines() if not line.lstrip().startswith("--"))
        for statement in [part.strip() for part in code.split(";") if part.strip()]:
            # The hunt views read their window and tenant from query settings: CREATE VIEW analyses the SELECT, so
            # those settings must exist while it runs (harmless for every other statement).
            admin.command(statement, settings=VIEW_ANALYSIS_SETTINGS)
        _backfill(admin, s.clickhouse_database, views_before)
        admin.insert(
            "schema_migrations",
            [[version, utc_now()]],
            database=s.clickhouse_database,
            column_names=["version", "applied_at"],
        )
        applied.append(version)
    admin.close()
    return applied


# Least-privileged ClickHouse users (N-06, R3-03, R3-09). Names carry the database name, so two
# installations (or test suites) on one server never share users; in production db = "openedr".
TENANT_SETTING = "SQL_openedr_tenant"


def _db() -> str:
    return get_settings().clickhouse_database


def ingest_user() -> str:
    """agent-gateway: INSERT into events, nothing else (it cannot read anything back)."""
    return f"{_db()}_ingest"


def reader_login() -> str:
    """What the API's OPENEDR_CLICKHOUSE_USER says when it reads through per-tenant users."""
    return f"{_db()}_reader"


def tenant_reader(tenant_id: str | uuid.UUID) -> str:
    """One read-only user per tenant whose profile pins the tenant (CONST): no SQL text, SETTINGS
    clause or HTTP parameter can make it read another tenant's rows."""
    return f"{_db()}_r_{uuid.UUID(str(tenant_id)).hex}"


def tenant_reader_password(master: str, tenant_id: str | uuid.UUID) -> str:
    material = f"{_db()}:{uuid.UUID(str(tenant_id)).hex}".encode()
    return hmac.new(master.encode(), material, hashlib.sha256).hexdigest()


def _set_password(admin: Client, user: str, password: str) -> None:
    digest = hashlib.sha256(password.encode()).hexdigest()  # never sent in clear, never logged
    admin.command(f"CREATE USER IF NOT EXISTS {user} IDENTIFIED WITH sha256_hash BY '{digest}'")
    admin.command(f"ALTER USER {user} IDENTIFIED WITH sha256_hash BY '{digest}'")


def provision_users(ingest_password: str, reader_master: str, tenant_ids: list[str] | None = None) -> None:
    db = _db()
    role = f"{db}_tenant_reader"
    admin = _new_client(None)
    try:
        _set_password(admin, ingest_user(), ingest_password)
        admin.command(f"REVOKE ALL ON *.* FROM {ingest_user()}")
        admin.command(f"GRANT INSERT ON {db}.events TO {ingest_user()}")
        admin.command(f"GRANT INSERT ON {db}.audit_anchor TO {ingest_user()}")
        # The gateway keeps the hunting views' device names current (enroll, status reports): openedr/device_dim.py.
        admin.command(f"GRANT INSERT ON {db}.device_dim TO {ingest_user()}")
        # Conteúdo das conversas com IA (datalake 0025): banco próprio. O gateway grava e executa a exclusão por titular
        # e a redução da retenção (openedr/ai_conversations.py); o leitor do tenant lê com a mesma política de linha.
        conv = conversations_table()
        admin.command(f"GRANT INSERT, ALTER DELETE, ALTER UPDATE ON {conv} TO {ingest_user()}")
        admin.command(f"CREATE ROLE IF NOT EXISTS {role}")
        admin.command(f"GRANT SELECT ON {db}.* TO {role}")
        admin.command(f"GRANT SELECT ON {conversations_db()}.* TO {role}")
        provision_hunter_role(admin)
        admin.command(
            # Constraints, not just values: with readonly = 2 the SQL may change settings, so each limit is
            # bounded on both sides (0 means "unlimited" in ClickHouse, hence MIN 1) (R4-06).
            f"CREATE SETTINGS PROFILE OR REPLACE {db}_reader_limits SETTINGS readonly = 2, "
            f"max_execution_time = 30 MIN 1 MAX 30, max_result_rows = 100000 MIN 1 MAX 100000, "
            f"result_overflow_mode = 'break' CONST, max_memory_usage = 4000000000 MIN 1 MAX 4000000000 TO {role}"
        )
        # Tenant isolation inside the database, on every table (db.*), for every tenant reader.
        admin.command(f"DROP ROW POLICY IF EXISTS openedr_tenant_scope ON {db}.events")
        admin.command(
            f"CREATE ROW POLICY OR REPLACE openedr_tenant_scope ON {db}.* "
            f"USING tenant_id = getSetting('{TENANT_SETTING}') TO {role}"
        )
        admin.command(
            f"CREATE ROW POLICY OR REPLACE openedr_tenant_scope ON {conversations_db()}.* "
            f"USING tenant_id = getSetting('{TENANT_SETTING}') TO {role}"
        )
        admin.command(f"DROP USER IF EXISTS {reader_login()}")  # the old shared reader (bypassable)
        for tenant_id in tenant_ids or []:
            provision_tenant_reader(admin, reader_master, tenant_id)
    finally:
        admin.close()


# Hunting (openedr/hunt.py, docs/features/hunting-sql.md): one more pinned user per tenant, ``<db>_h_<hex>``, whose
# role reads NOTHING but the views of ``<db>_hunt``. The views run as their definer (the owner) and filter
# ``tenant_id = getSetting('SQL_openedr_tenant')``, the hunter's CONST setting: whatever SQL the analyst writes, the
# hunter cannot name a raw table, a system table or a table function (no grant), and the views only return its
# tenant's rows. Its limits are tighter than the reader's (the data lake is shared with the ingest).
HUNT_LIMITS = {
    "max_execution_time": 30,
    "max_result_rows": 100_000,
    "max_result_bytes": 64 * 1024 * 1024,
    "max_memory_usage": 2_000_000_000,
    "max_memory_usage_for_user": 4_000_000_000,
    "max_threads": 4,
    "max_concurrent_queries_for_user": 8,
    "max_rows_to_read": 5_000_000_000,
    "max_bytes_to_read": 500_000_000_000,
}
HUNT_QUOTA = {"queries": 1200, "read_rows": 50_000_000_000, "result_bytes": 4_000_000_000, "execution_time": 7200}


def hunter_role() -> str:
    return f"{_db()}_hunter"


def tenant_hunter(tenant_id: str | uuid.UUID) -> str:
    return f"{_db()}_h_{uuid.UUID(str(tenant_id)).hex}"


def tenant_hunter_password(master: str, tenant_id: str | uuid.UUID) -> str:
    material = f"{_db()}:hunt:{uuid.UUID(str(tenant_id)).hex}".encode()
    return hmac.new(master.encode(), material, hashlib.sha256).hexdigest()


def provision_hunter_role(admin: Client) -> None:
    db, role = _db(), hunter_role()
    admin.command(f"CREATE ROLE IF NOT EXISTS {role}")
    admin.command(f"REVOKE ALL ON *.* FROM {role}")
    admin.command(f"GRANT SELECT ON {db}_hunt.* TO {role}")
    # Progress and KILL QUERY of a run: its own queries only (row policy), never another tenant's SQL.
    admin.command(
        "GRANT SELECT(query_id, user, query, read_rows, read_bytes, elapsed, total_rows_approx) "
        f"ON system.processes TO {role}"
    )
    admin.command(f"DROP ROW POLICY IF EXISTS {db}_own_queries ON system.processes")
    admin.command(
        f"CREATE ROW POLICY OR REPLACE {db}_hunter_own_queries ON system.processes USING user = currentUser() TO {role}"
    )
    # Earlier drafts of this feature granted the hunt views to the general reader: never again.
    admin.command(f"REVOKE SELECT ON {db}_hunt.* FROM {db}_tenant_reader")  # noqa: S608 - validated identifiers
    limits = ", ".join(f"{k} = {v} MIN 1 MAX {v}" for k, v in HUNT_LIMITS.items())
    admin.command(
        f"CREATE SETTINGS PROFILE OR REPLACE {db}_hunter_limits SETTINGS readonly = 2, {limits}, "
        f"result_overflow_mode = 'break' CONST TO {role}"
    )
    quota = ", ".join(f"{k} = {v}" for k, v in HUNT_QUOTA.items())
    admin.command(
        f"CREATE QUOTA OR REPLACE {db}_hunter_quota KEYED BY user_name FOR INTERVAL 1 hour MAX {quota} TO {role}"
    )


def provision_tenant_hunter(admin: Client, reader_master: str, tenant_id: str | uuid.UUID) -> None:
    db, user, tenant = _db(), tenant_hunter(tenant_id), str(uuid.UUID(str(tenant_id)))
    _set_password(admin, user, tenant_hunter_password(reader_master, tenant))
    admin.command(f"REVOKE ALL ON *.* FROM {user}")
    admin.command(f"GRANT {hunter_role()} TO {user}")
    admin.command(f"SET DEFAULT ROLE {hunter_role()} TO {user}")
    admin.command(
        f"CREATE SETTINGS PROFILE OR REPLACE {db}_hp_{uuid.UUID(tenant).hex} "
        f"SETTINGS {TENANT_SETTING} = '{tenant}' CONST TO {user}"  # tenant is a canonical UUID
    )


def drop_tenant_reader(admin: Client, tenant_id: str | uuid.UUID) -> None:
    """Remove a tenant's pinned reader and hunter and their profiles (tenant purge)."""
    db, tenant = _db(), uuid.UUID(str(tenant_id))
    admin.command(f"DROP USER IF EXISTS {tenant_reader(tenant)}")
    admin.command(f"DROP SETTINGS PROFILE IF EXISTS {db}_rp_{tenant.hex}")
    admin.command(f"DROP USER IF EXISTS {tenant_hunter(tenant)}")
    admin.command(f"DROP SETTINGS PROFILE IF EXISTS {db}_hp_{tenant.hex}")


def tenant_tables(admin: Client) -> list[str]:
    """Every table of the platform database that holds tenant rows (views excluded)."""
    rows = admin.query(
        "SELECT c.table FROM system.columns c JOIN system.tables t ON t.database = c.database AND t.name = c.table "
        "WHERE c.database = {db:String} AND c.name = 'tenant_id' AND t.engine NOT LIKE '%View%' ORDER BY c.table",
        parameters={"db": _db()},
    ).result_rows
    return [r[0] for r in rows]


def provision_tenant_reader(admin: Client, reader_master: str, tenant_id: str | uuid.UUID) -> None:
    db, user, tenant = _db(), tenant_reader(tenant_id), str(uuid.UUID(str(tenant_id)))
    _set_password(admin, user, tenant_reader_password(reader_master, tenant))
    admin.command(f"REVOKE ALL ON *.* FROM {user}")
    admin.command(f"GRANT {db}_tenant_reader TO {user}")
    admin.command(f"SET DEFAULT ROLE {db}_tenant_reader TO {user}")
    admin.command(
        f"CREATE SETTINGS PROFILE OR REPLACE {db}_rp_{uuid.UUID(tenant).hex} "
        f"SETTINGS {TENANT_SETTING} = '{tenant}' CONST TO {user}"  # tenant is a canonical UUID
    )
    provision_tenant_hunter(admin, reader_master, tenant_id)


_tenant_clients = threading.local()


def _tenant_client(tenant_id: str) -> Client:
    cache = getattr(_tenant_clients, "by_tenant", None)
    if cache is None:
        cache = _tenant_clients.by_tenant = {}
    c = cache.get(tenant_id)
    if c is None:
        s = get_settings()
        c = clickhouse_connect.get_client(
            host=_host(s.clickhouse_url),
            port=_port(s.clickhouse_url),
            secure=s.clickhouse_url.startswith("https://"),
            username=tenant_reader(tenant_id),
            password=tenant_reader_password(s.clickhouse_password, tenant_id),
            database=s.clickhouse_database,
            connect_timeout=s.clickhouse_connect_timeout_s,
            send_receive_timeout=s.clickhouse_send_receive_timeout_s,
            compress=True,
            autogenerate_session_id=False,
        )
        cache[tenant_id] = c
    return c


_hunter_clients = threading.local()
# user -> (checked at monotonic time, isolated): the self-check of each hunter, redone every few minutes.
_hunter_checks: dict[str, tuple[float, bool]] = {}
_hunter_checks_lock = threading.Lock()
HUNTER_CHECK_TTL_S = 300.0


def _hunter_client(tenant_id: str) -> Client:
    cache = getattr(_hunter_clients, "by_tenant", None)
    if cache is None:
        cache = _hunter_clients.by_tenant = {}
    c = cache.get(tenant_id)
    if c is None:
        s = get_settings()
        c = clickhouse_connect.get_client(
            host=_host(s.clickhouse_url),
            port=_port(s.clickhouse_url),
            secure=s.clickhouse_url.startswith("https://"),
            username=tenant_hunter(tenant_id),
            password=tenant_hunter_password(s.clickhouse_password, tenant_id),
            database=hunt_database(),
            connect_timeout=s.clickhouse_connect_timeout_s,
            send_receive_timeout=s.clickhouse_send_receive_timeout_s,
            compress=True,
            autogenerate_session_id=False,
        )
        cache[tenant_id] = c
    return c


def forget_hunter(tenant_id: str) -> None:
    getattr(_hunter_clients, "by_tenant", {}).pop(tenant_id, None)


def hunter_is_isolated(c: Client) -> bool:
    """The hunter must NOT read the server's query log (every tenant's SQL): ClickHouse answers ACCESS_DENIED (497)
    or, as 24.3 does for a table the user has no grant on, UNKNOWN_TABLE (60). Anything else (rows, or no error)
    means ``access_control_improvements.select_from_system_db_requires_grant`` is off: hunting stays disabled."""
    from clickhouse_connect.driver.exceptions import DatabaseError

    try:
        c.query("SELECT 1 FROM system.query_log LIMIT 0")
    except DatabaseError as exc:
        return "Code: 497." in str(exc) or "Code: 60." in str(exc)
    return False


def check_hunters(reader_master: str, tenant_ids: list[str]) -> list[str]:
    """The tenants whose hunter fails the self-check (``openedr provision-roles`` reports them)."""
    s = get_settings()
    failing = []
    for tenant_id in tenant_ids:
        c = clickhouse_connect.get_client(
            host=_host(s.clickhouse_url),
            port=_port(s.clickhouse_url),
            secure=s.clickhouse_url.startswith("https://"),
            username=tenant_hunter(tenant_id),
            password=tenant_hunter_password(reader_master, tenant_id),
            database=hunt_database(),
            autogenerate_session_id=False,
        )
        try:
            if not hunter_is_isolated(c):
                failing.append(tenant_id)
        finally:
            c.close()
    return failing


def hunt_client(tenant_id: str) -> tuple[Client, dict[str, Any]]:
    """The client and base settings a hunt (openedr/hunt.py) runs with: the tenant's pinned hunter, whose role reads
    only the hunting views. The owner's connection is used only when ``hunt_owner_fallback`` is set (tests): the
    analyst's SQL never runs with the owner's privileges in production. 503 ``hunting_unavailable`` otherwise, and
    when the hunter fails its self-check (it could read ``system.query_log``)."""
    from openedr.http import ApiError
    from openedr.logs import log_event

    s = get_settings()
    settings: dict[str, Any] = {"database": hunt_database()}
    if s.clickhouse_user != reader_login():
        if not s.hunt_owner_fallback or s.environment == "production":
            log_event(
                logging.getLogger("openedr.clickhouse"),
                logging.ERROR,
                "hunting needs the pinned per-tenant hunters: set OPENEDR_CLICKHOUSE_USER to the reader login "
                "and run `openedr provision-roles`",
            )
            raise ApiError(503, "hunting_unavailable", "o hunting no data lake não está configurado neste servidor")
        settings[TENANT_SETTING] = tenant_id
        return client(), settings
    c = _hunter_client(tenant_id)
    user = tenant_hunter(tenant_id)
    with _hunter_checks_lock:
        checked = _hunter_checks.get(user)
    if checked is None or time.monotonic() - checked[0] > HUNTER_CHECK_TTL_S:
        try:
            ok = hunter_is_isolated(c)
        except Exception as exc:
            forget_hunter(tenant_id)
            log_event(
                logging.getLogger("openedr.clickhouse"),
                logging.WARNING,
                "hunter self-check failed",
                error=type(exc).__name__,
                tenant_id=tenant_id,
            )
            raise ApiError(
                503,
                "hunting_unavailable",
                "o hunting no data lake está indisponível: tente de novo",
                headers={"Retry-After": "5"},
            ) from exc
        with _hunter_checks_lock:
            _hunter_checks[user] = (time.monotonic(), ok)
        checked = (time.monotonic(), ok)
    if not checked[1]:
        log_event(
            logging.getLogger("openedr.clickhouse"),
            logging.ERROR,
            "hunting disabled: the tenant hunter can read system.query_log; enable "
            "access_control_improvements.select_from_system_db_requires_grant on the ClickHouse server",
            tenant_id=tenant_id,
        )
        raise ApiError(
            503, "hunting_unavailable", "o hunting no data lake está desativado por segurança neste servidor"
        )
    return c, settings


# ClickHouse error codes that mean "busy or slow", not "bad query": answer 503 + Retry-After (R3-07).
_LOGIN_CODES = ("Code: 516.", "Code: 192.")  # AUTHENTICATION_FAILED, UNKNOWN_USER
_TRANSIENT_CODES = ("Code: 159.", "Code: 160.", "Code: 202.", "Code: 241.", "Code: 209.", "Code: 210.")


def tenant_query(tenant_id: str, sql: str, parameters: dict[str, Any] | None = None):  # type: ignore[no-untyped-def]
    """Run a read as the tenant: through its own pinned user in production, or (owner credentials,
    tests) with the tenant setting; the row policy filters every row either way."""
    from clickhouse_connect.driver.exceptions import DatabaseError, OperationalError

    from openedr.http import ApiError
    from openedr.logs import log_event

    per_tenant = get_settings().clickhouse_user == reader_login()
    try:
        if per_tenant:
            return _tenant_client(tenant_id).query(sql, parameters=parameters or {})
        return client().query(sql, parameters=parameters or {}, settings={TENANT_SETTING: tenant_id})
    except OperationalError as exc:
        getattr(_tenant_clients, "by_tenant", {}).pop(tenant_id, None)
        raise ApiError(
            503, "datalake_unavailable", "the data lake is unavailable, retry later", headers={"Retry-After": "5"}
        ) from exc
    except DatabaseError as exc:
        if any(code in str(exc) for code in _TRANSIENT_CODES):
            raise ApiError(
                503, "datalake_busy", "the data lake is busy, retry later", headers={"Retry-After": "5"}
            ) from exc
        if per_tenant and any(code in str(exc) for code in _LOGIN_CODES):
            # The tenant's reader is missing (new tenant, restored backup) or its password changed.
            getattr(_tenant_clients, "by_tenant", {}).pop(tenant_id, None)
            log_event(
                logging.getLogger("openedr.clickhouse"),
                logging.ERROR,
                "tenant reader cannot log in: run `openedr provision-roles` (owner credentials)",
                tenant_id=tenant_id,
            )
            raise ApiError(
                503, "datalake_unavailable", "the data lake is unavailable, retry later", headers={"Retry-After": "5"}
            ) from exc
        raise
