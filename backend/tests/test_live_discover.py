"""Live Discover: library, schema, saved queries, multi-device runs, merged results, export.

The pipeline under the runs is the real one (action rows, signer hand-off, gateway poll, the
agent's ``action_result`` feed into ClickHouse); results are fed exactly as the agent's sink
builds them (14_agent_daemon/sink.rs, 10_.../live_query.rs ``to_value``).
"""

import csv
import io
import json
import re
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from openedr import livediscover
from openedr.api import routes_queries
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import Action, ActionEvent, AuditEvent, Device, LiveQueryRun
from openedr.policy import pack
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

FAKE_ENVELOPE = {"version": 1, "note": "stand-in for the signer; the agent verifies the real one"}
SHA = "a" * 64


@pytest.fixture
def ctx(api, gw):
    tenant = make_tenant()
    tokens = {}
    for role in ("viewer", "analyst", "responder", "admin"):
        _, name = make_user(tenant, role)
        tokens[role] = login(api, name)
    _, analyst2 = make_user(tenant, "analyst")
    tokens["analyst2"] = login(api, analyst2)
    devices = [
        enroll(gw, make_enrollment_token(tenant, group_name="web", tags={"env": "prod"}), hostname="web-01"),
        enroll(gw, make_enrollment_token(tenant, group_name="web", tags={"env": "prod"}), hostname="web-02"),
        enroll(gw, make_enrollment_token(tenant, group_name="db", tags={"env": "dev"}), hostname="db-01"),
    ]
    _online(*[d["device_id"] for d in devices])
    other = make_tenant()
    _, outsider = make_user(other, "admin")
    other_device = enroll(gw, make_enrollment_token(other), hostname="other-01")
    _online(other_device["device_id"])
    return {
        "tenant": tenant,
        "devices": devices,
        "outsider": login(api, outsider),
        "other_device": other_device,
        **tokens,
    }


def _online(*device_ids: str, seconds_ago: int = 5) -> None:
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id.in_([uuid.UUID(d) for d in device_ids]))
            .values(last_seen_at=utc_now() - timedelta(seconds=seconds_ago))
        )


def _run(api, token, **body):
    body.setdefault("sql", "SELECT name, version FROM os_version")
    body.setdefault("reason", "IR-7 hunt")
    body.setdefault("target", {"all_online": True})
    return api.post("/api/live-discover/runs", json=body, headers=auth(token))


def _actions(run_id: str) -> list[Action]:
    with session_scope() as db:
        rows = db.execute(select(Action).where(Action.run_id == uuid.UUID(run_id))).scalars().all()
        db.expunge_all()
        return list(rows)


def _deliver(gw, device: dict) -> None:
    with session_scope() as db:
        db.execute(
            update(Action)
            .where(Action.device_id == uuid.UUID(device["device_id"]), Action.envelope.is_(None))
            .values(envelope=FAKE_ENVELOPE)
        )
    r = gw.get(
        f"/devices/{device['device_id']}/commands/applications/LiveQuery",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


_batch = iter(range(1000, 10_000_000))


def _result(gw, device: dict, action_id: str, status: str = "success", **extra) -> None:
    columns = {
        "command_id": action_id,
        "action_id": action_id,
        "status": status,
        "reason": extra.get("reason", ""),
        "message": extra.get("message", ""),
        "started_at": "1760000000",
        "finished_at": "1760000005",
        "from_cache": "false",
        "data": extra.get("data", ""),
        "data_truncated": "true" if extra.get("truncated") else "false",
    }
    item = {"query": "action_result", "timestamp": int(utc_now().timestamp()), "columns": columns}
    body, headers = feed_request(device, [item], batch_id=next(_batch))
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _live_data(columns: list[str], rows: list[list[str]], query_id: str = "q") -> str:
    return json.dumps(
        {
            "type": "sensor.response.liveQuery",
            "queryMeta": {"queryId": query_id, "rowCount": len(rows)},
            "columns": [{"name": c, "type": "TEXT"} for c in columns],
            "rows": rows,
        }
    )


def _audits(action: str, tenant) -> list[AuditEvent]:
    with session_scope() as db:
        rows = (
            db.execute(select(AuditEvent).where(AuditEvent.action == action, AuditEvent.tenant_id == tenant))
            .scalars()
            .all()
        )
        db.expunge_all()
        return list(rows)


# ------------------------------------------------------------------------------ library and schema


def test_schema_is_the_agents_91_tables(api, ctx):
    # 89 + exec_trust_learned (fase 4B) + ai_network_attribution (fase 4A): as duas frentes contavam 90 cada uma
    schema = api.get("/api/live-discover/schema", headers=auth(ctx["viewer"])).json()
    names = [t["name"] for t in schema["tables"]]
    assert len(names) == 91 and len(set(names)) == 91
    by_name = {t["name"]: t for t in schema["tables"]}
    assert by_name["file"]["required_any"] == ["path", "directory"]
    assert by_name["pragma_table_info"]["hidden_columns"][0]["name"] == "arg"
    assert by_name["process_events"]["needs"] == ["sensor"]
    assert "regex_match" in schema["functions"] and "load_extension" not in schema["functions"]
    assert {c["name"] for c in by_name["processes"]["columns"]} >= {"pid", "name", "cmdline", "path_deleted"}
    # governança de IA (agente PR #268): o inventário contínuo e os desfechos de execução
    changes = {c["name"] for c in by_name["ai_asset_changes"]["columns"]}
    assert changes >= {"change", "fingerprint", "previous_fingerprint"}
    assert {c["name"] for c in by_name["ai_inventory_health"]["columns"]} >= {"source", "status", "complete"}
    assert {c["name"] for c in by_name["app_executions"]["columns"]} >= {"denied_count", "allowed_count", "running"}
    assert by_name["ai_assets"]["group"] == "ai" and by_name["ai_assets"]["privilege"] == "root_optional"
    # governança ativa (fase 3A): o registro das chamadas por consumidor, o estado e a cobertura
    calls = by_name["ai_tool_calls"]
    assert calls["pushdown"] == ["consumer"] and {"forward_state", "binding_hash", "arg_keys"} <= {
        c["name"] for c in calls["columns"]
    }
    assert "args" not in {c["name"] for c in calls["columns"]}  # nunca argumentos
    assert {c["name"] for c in by_name["ai_governance_coverage"]["columns"]} >= {"route", "server_id", "observed"}
    assert by_name["ai_governance_status"]["group"] == "ai"
    # confiança no exec (fase 4B, contrato confianca-exec.md §4.3): o conjunto aprendido e a proposta de cada sujeito
    learned = {c["name"] for c in by_name["exec_trust_learned"]["columns"]}
    assert learned >= {"key", "kind", "provenance", "proposed", "proposed_match", "would_block_count", "profile_rev"}
    # navegador, rede e dados (fase 4A, contrato navegador-rede-dados.md §8): a atribuição de rede sem decifrar
    net = {c["name"] for c in by_name["ai_network_attribution"]["columns"]}
    assert net >= {"instance", "domain", "domain_source", "attribution_confidence", "limits"}
    # cadeia de suprimentos (fase 5, contrato cadeia-suprimentos-ia.md): os aspectos mudados, a procedência e os campos
    # mudados da ferramenta MCP, que a reavaliação na mudança lê
    assert changes >= {"changed_aspects", "sha256", "identity", "signals", "analysis", "analyzer", "provenance"}
    assert "changed_fields" in {c["name"] for c in calls["columns"]}


def test_library_holds_the_agent_pack_and_curated_hunts(api, ctx):
    lib = api.get("/api/live-discover/library", headers=auth(ctx["viewer"])).json()
    queries = lib["queries"]
    categories = {c["id"] for c in lib["categories"]}
    assert sum(q["source"] == "agent_pack" for q in queries) == 115
    assert sum(q["source"] == "curated" for q in queries) >= 40
    assert len({q["id"] for q in queries}) == len(queries)
    for q in queries:
        assert q["title"] and q["description"] and q["category"] in categories, q["id"]
        assert q["cost"] in {"low", "medium", "high"} and q["privilege"] in {"none", "root_optional", "root_required"}
        assert q["validation"]["status"], q["id"]
        assert "samples" not in q
    by_id = {q["id"]: q for q in queries}
    assert by_id["agent:linux/priv_sudo_nopasswd_or_unrestricted"]["needs"] == ["root"]
    assert "sensor" in by_id["hunt:disc_recon_commands"]["needs"]
    assert {v["name"]: v["type"] for v in by_id["hunt:ioc_sha256_in_directory"]["variables"]}["sha256"] == "sha256"


EVENT_TABLES = {
    "process_events",
    "file_events",
    "socket_events",
    "user_events",
    "dns_lookup_events",
    "process_file_events",
}


def test_every_system_query_on_an_event_table_has_a_window_and_a_limit():
    """Unbounded reads of the agent's EventStore end in its SQL budget on a busy host (a Docker host fires runc and
    health checks every few seconds): every library query on an event table takes a time window the analyst chooses
    and a LIMIT. The agent's own pack queries get the console's version (scripts/live_discover/pack_meta.WINDOWED)."""
    for q in livediscover.library()["queries"]:
        if not set(q["tables"]) & EVENT_TABLES:
            continue
        names = {v["name"] for v in q["variables"]}
        assert names & {"hours", "days"}, q["id"]
        assert "LIMIT" in q["sql"].upper(), q["id"]
    by_id = {q["id"]: q for q in livediscover.library()["queries"]}
    process = by_id["agent:linux/exec_process_start_events"]
    assert [v["default"] for v in process["variables"] if v["name"] == "hours"] == ["1"]
    assert "JOIN hash" not in process["sql"]


def test_every_system_query_compiles_against_the_agent_schema():
    tables = livediscover.table_names()
    for q in livediscover.library()["queries"]:
        defs = [livediscover.VariableDef(**v) for v in q["variables"]]
        sample = {
            d.name: d.default or q.get("samples", {}).get(d.name) or livediscover.SAMPLE_VALUES[d.type] for d in defs
        }
        final, _ = livediscover.substitute(q["sql"], defs, sample)
        used = livediscover.lint(final).tables
        assert set(used) <= tables | {"json_each", "json_tree"}, q["id"]
        assert sorted(used) == q["tables"], q["id"]


def test_lint_refuses_what_the_agent_refuses():
    for sql, needle in [
        ("SELECT * FROM nope", "no such table"),
        ("SELECT nope FROM processes", "no such column"),
        ("SELECT random()", "function"),
        ("SELECT * FROM sqlite_master", "sqlite_master"),
        ("DELETE FROM users", "only one SELECT"),
        ("SELECT 1; SELECT 2", "only one SELECT"),
        ("PRAGMA table_info(users)", "only one SELECT"),
        ("SELECT load_extension('x')", "function"),
        ("SELECT ?", "parameters"),
    ]:
        with pytest.raises(ApiError) as err:
            livediscover.lint(sql)
        assert err.value.code == "invalid_sql" and needle in err.value.message, sql
    assert livediscover.lint("WITH x AS (SELECT pid FROM processes) SELECT * FROM x").tables == ["processes"]
    assert livediscover.lint("SELECT name FROM pragma_table_info WHERE arg = 'users'").tables == ["pragma_table_info"]


def test_windows_schema_lint_and_saved_templates_use_the_native_contract():
    for query in livediscover.library("windows")["queries"]:
        defs = [livediscover.VariableDef(**v) for v in query["variables"]]
        final, _ = livediscover.substitute(query["sql"], defs, {d.name: d.default for d in defs})
        assert livediscover.lint(final, "windows").tables == query["tables"], query["id"]
    assert livediscover.lint("SELECT name,pid,state FROM services", "windows").tables == ["services"]
    assert livediscover.lint_template("SELECT name FROM services", []).tables == ["services"]
    assert livediscover.literal("path", r"C:\Windows\System32") == r"'C:\Windows\System32'"
    for sql in ("SELECT uid FROM processes", "SELECT * FROM users", "SELECT * FROM json_each('[]')"):
        with pytest.raises(ApiError):
            livediscover.lint(sql, "windows")
    # Mandatory pushdown, mirrored from the agent (no plan without it: the agent refuses the query).
    for sql in (
        "SELECT * FROM registry",
        "SELECT * FROM registry WHERE name = 'Run'",
        "SELECT * FROM registry WHERE key <> 'x' OR key >= 'a'",
        "SELECT * FROM registry WHERE key NOT LIKE 'HKLM\\%' AND path NOT IN ('x')",
        "SELECT * FROM journal_events",
        "SELECT * FROM journal_events WHERE seq > 10",
        "SELECT * FROM journal_events WHERE subject LIKE 'Pro%'",
        "SELECT s.name FROM services s JOIN registry r ON r.name = s.name",
    ):
        with pytest.raises(ApiError, match="requires"):
            livediscover.lint(sql, "windows")
        with pytest.raises(ValueError, match="requires"):
            pack.check_read_only_sql(sql, "windows")
    for sql in (
        "SELECT * FROM registry WHERE key = 'HKLM\\SOFTWARE'",
        "SELECT * FROM registry r WHERE r.path LIKE 'HKLM\\SOFTWARE\\%'",
        "SELECT * FROM registry WHERE key IN ('a', 'b') AND type <> 'subkey'",
        "SELECT * FROM journal_events WHERE subject = 'Process' AND seq > 3",
        "SELECT * FROM journal_events WHERE 'Dns' = subject",
        "SELECT * FROM journal_events WHERE subject IN ('Dns', 'Process')",
    ):
        livediscover.lint(sql, "windows")
    for q in pack.default_pack("windows")["queries"]:
        livediscover.lint(q["sql"], "windows")
        pack.check_read_only_sql(q["sql"], "windows")
    # Switching schemas in a reused API worker cannot leak the other OS's tables or authorizer.
    assert livediscover.lint("SELECT uid FROM processes").tables == ["processes"]
    assert livediscover.lint("SELECT name FROM services", "windows").tables == ["services"]


WINDOWS_FUNCTIONS = [
    "count", "min", "max", "sum", "avg", "length", "lower", "upper", "coalesce", "ifnull", "substr", "like", "glob",
    "abs", "round", "typeof", "json_extract", "instr", "replace", "trim",
    # The console lists the agent's CIDR function before the vendored schema does (liveQueryCidr capability).
    "ip_in_cidr",
]  # fmt: skip


def test_windows_schema_is_the_agents_17_tables(api, ctx):
    """The Windows Live Query contract (crates/windows/22_live_query): tables, columns, mandatory constraints
    and the engine's function allowlist; the scheduled-query mirror (pack.WINDOWS_TABLES) uses the same names."""
    schema = api.get("/api/live-discover/schema?os=windows", headers=auth(ctx["viewer"])).json()
    by_name = {t["name"]: t for t in schema["tables"]}
    assert len(by_name) == len(schema["tables"]) == 17  # 13 + the AI inventory of phase 2W
    assert set(by_name) == pack.WINDOWS_TABLES
    assert schema["functions"] == WINDOWS_FUNCTIONS and schema["agent_commit"] == "windows-unreleased"
    columns = {name: [(c["name"], c["type"]) for c in t["columns"]] for name, t in by_name.items()}
    assert columns["services"] == [
        ("name", "TEXT"),
        ("display_name", "TEXT"),
        ("pid", "INTEGER"),
        ("state", "INTEGER"),
        ("path", "TEXT"),
        ("start_type", "INTEGER"),
        ("user", "TEXT"),
    ]
    assert [c for c, _ in columns["registry"]] == [
        "key", "path", "name", "type", "data", "mtime", "data_length", "truncated",
    ]  # fmt: skip
    assert [c for c, _ in columns["journal_events"]] == ["subject", "seq", "time", "event_type", "data"]
    # Detailed processes (docs/features/processos-detalhados.md): the Toolhelp five first, then the token identity
    assert [c for c, _ in columns["processes"]] == [
        "pid", "parent", "name", "path", "threads",
        "cmdline", "user", "user_sid", "integrity", "elevated", "session_id", "start_time", "process_guid",
    ]  # fmt: skip
    assert columns["process_hashes"] == [
        ("pid", "INTEGER"), ("path", "TEXT"), ("size", "INTEGER"), ("sha1", "TEXT"), ("sha256", "TEXT"),
        ("status", "TEXT"),
    ]  # fmt: skip
    assert [c for c, _ in columns["scheduled_tasks"]] == [
        "name",
        "path",
        "enabled",
        "state",
        "hidden",
        "action",
        "last_run_time",
        "next_run_time",
        "last_run_code",
    ]
    assert by_name["registry"]["required_any"] == by_name["registry"]["pushdown"] == ["key", "path"]
    assert by_name["journal_events"]["required_any"] == ["subject"]
    assert by_name["journal_events"]["pushdown"] == ["subject", "seq"]
    for name, t in by_name.items():
        assert {typ for _, typ in columns[name]} <= {"INTEGER", "TEXT"}, name
        assert t["group"] == "windows" and t["description"] and t["hidden_columns"] == [], name
        if name not in ("registry", "journal_events"):
            assert t["required_any"] == t["pushdown"] == [], name


def test_windows_library_queries_use_only_the_windows_contract(api, ctx):
    lib = api.get("/api/live-discover/library?os=windows", headers=auth(ctx["viewer"])).json()
    categories = {c["id"] for c in lib["categories"]}
    functions = set(livediscover.schema("windows")["functions"])
    ids = [q["id"] for q in lib["queries"]]
    assert len(ids) == len(set(ids)) >= 18 and all(i.startswith("windows:") for i in ids)
    for q in lib["queries"]:
        assert q["title"] and q["description"] and q["category"] in categories, q["id"]
        assert q["cost"] in {"low", "medium", "high"} and q["privilege"] == "none", q["id"]
        assert all(routes_queries.MITRE_RE.match(m) for m in q["mitre"]), q["id"]
        defs = [livediscover.VariableDef(**v) for v in q["variables"]]
        final, _ = livediscover.substitute(q["sql"], defs, {d.name: d.default for d in defs})
        used = livediscover.lint(final, "windows")
        assert set(used.tables) <= pack.WINDOWS_TABLES and set(used.functions) <= functions, q["id"]
        if set(used.tables) - livediscover.table_names():  # a Windows-only table: not a Linux query by accident
            with pytest.raises(ApiError):
                livediscover.lint(final)
        # Mandatory constraints of the agent (a constraint on key/path, on subject).
        lowered = final.lower()
        if "registry" in used.tables:
            assert re.search(r"\bwhere\b.*\b(key|path)\s+(=|in\b|like\b)", lowered, re.S), q["id"]
        if "journal_events" in used.tables:
            assert re.search(r"\bwhere\b.*\bsubject\s+(=|in\b)", lowered, re.S), q["id"]
        # Ready for a scheduled query too (4096 bytes, read-only, Windows tables).
        pack.check_read_only_sql(final, "windows")
    by_id = {q["id"]: q for q in lib["queries"]}
    assert "unsigned" not in by_id["windows:services_unusual_path"]["title"].lower()
    assert by_id["windows:registry_key"]["variables"][0]["name"] == "key"
    for wanted in ("run_keys", "winlogon", "ifeo_debuggers", "wmi_bindings", "installed_programs", "logged_in_users"):
        assert f"windows:{wanted}" in by_id


# ------------------------------------------------------------------------------ variables


def test_variables_become_one_literal_each():
    defs = [
        livediscover.VariableDef(name="s", type="string"),
        livediscover.VariableDef(name="n", type="integer"),
        livediscover.VariableDef(name="h", type="sha256"),
        livediscover.VariableDef(name="t", type="unix_time"),
    ]
    sql, used = livediscover.substitute(
        "SELECT 1 WHERE 'x' = $$s$$ AND 1 = $$n$$ AND h = $$h$$ AND t > $$t$$ -- $$s$$ in a comment stays",
        [*defs[:2], defs[2], defs[3]],
        {"s": "a' OR '1'='1", "n": "42", "h": SHA.upper(), "t": "2026-01-01T00:00:00Z"},
    )
    assert "'a'' OR ''1''=''1'" in sql and "1 = 42" in sql and f"'{SHA}'" in sql and "t > 1767225600" in sql
    assert sql.endswith("-- $$s$$ in a comment stays")
    assert used["n"] == "42"


@pytest.mark.parametrize(
    ("vtype", "value"),
    [
        ("integer", "1 OR 1=1"),
        ("integer", "1;DROP"),
        ("port", "70000"),
        ("path", "etc/passwd"),
        ("path", "/etc/x\ny"),
        ("sha256", "z" * 64),
        ("md5", "abc"),
        ("ip", "10.0.0.1' --"),
        ("username", "root' OR 1"),
        ("process_name", "../sh"),
        ("unix_time", "yesterday"),
        ("string", "line\x00break"),
    ],
)
def test_invalid_values_are_refused(vtype, value):
    with pytest.raises(ApiError) as err:
        livediscover.substitute("SELECT $$v$$", [livediscover.VariableDef(name="v", type=vtype)], {"v": value})
    assert err.value.code == "invalid_variable"


def test_placeholders_inside_literals_or_undeclared_are_refused():
    v = [livediscover.VariableDef(name="v")]
    for sql, values, code in [
        ("SELECT '%$$v$$%'", {"v": "x"}, "invalid_variable"),
        ('SELECT "$$v$$"', {"v": "x"}, "invalid_variable"),
        ("SELECT $$w$$", {}, "unknown_variable"),
        ("SELECT $$v$$", {"v": "x", "w": "y"}, "unknown_variable"),
        ("SELECT $$v$$", {}, "missing_variable"),
        ("SELECT $$Bad-Name$$", {}, "invalid_variable"),
    ]:
        with pytest.raises(ApiError) as err:
            livediscover.substitute(sql, v, values)
        assert err.value.code == code, sql
    optional = [livediscover.VariableDef(name="v", required=False)]
    assert livediscover.substitute("SELECT $$v$$", optional, {})[0] == "SELECT NULL"


# ------------------------------------------------------------------------------ runs


def test_run_sends_one_live_query_action_per_device(api, ctx):
    r = _run(
        api,
        ctx["analyst"],
        query_ref="hunt:ioc_cmdline_contains",
        sql=livediscover.system_query("hunt:ioc_cmdline_contains")["sql"],
        variables={"text": "nginx"},
        target={"group": "web"},
    )
    assert r.status_code == 201, r.text
    run = r.json()["run"]
    assert run["device_count"] == 2 and run["state"] == "running"
    assert run["name"] == "Processos cuja linha de comando contém um texto"
    assert run["counts"]["pending"] == 2 and run["sql_modified"] is False
    actions = _actions(run["id"])
    assert len(actions) == 2
    for a in actions:
        assert (a.app_id, a.kind, a.state, a.reason) == ("LiveQuery", "LiveQuery", "queued", "IR-7 hunt")
        assert a.payload["queryId"] == run["id"] and "LIKE '%nginx%' ESCAPE" in a.payload["sql"]
        assert "$$" not in a.payload["sql"] and a.envelope is None
        assert (a.expires_at - a.created_at).total_seconds() == pytest.approx(900, abs=2)
    with session_scope() as db:
        events = db.execute(select(ActionEvent).where(ActionEvent.action_id.in_([a.id for a in actions]))).scalars()
        assert {e.detail["run_id"] for e in events} == {run["id"]}
    (event,) = _audits("live_discover.run", ctx["tenant"])
    assert event.target_id == run["id"] and event.detail["devices"] == 2
    assert event.detail["query_ref"] == "hunt:ioc_cmdline_contains" and event.detail["tables"] == ["processes"]


def test_run_roles(api, ctx):
    assert _run(api, ctx["viewer"]).status_code == 403
    viewer_preview = api.post(
        "/api/live-discover/targets/preview", json={"target": {"all_online": True}}, headers=auth(ctx["viewer"])
    )
    assert viewer_preview.status_code == 403
    assert api.get("/api/live-discover/runs", headers=auth(ctx["viewer"])).status_code == 403
    assert api.get("/api/live-discover/library", headers=auth(ctx["viewer"])).status_code == 200
    for role in ("analyst", "responder", "admin"):
        assert _run(api, ctx[role]).status_code == 201, role


def test_targets_and_online_filter(api, ctx):
    devices = ctx["devices"]
    _online(devices[2]["device_id"], seconds_ago=3600)  # db-01 offline

    def preview(target, online_only=True):
        r = api.post(
            "/api/live-discover/targets/preview",
            json={"target": target, "online_only": online_only},
            headers=auth(ctx["analyst"]),
        )
        assert r.status_code == 200, r.text
        return r.json()

    assert preview({"all_online": True})["eligible"] == 2
    allp = preview({"all_online": True}, online_only=False)
    assert allp["eligible"] == 3 and allp["offline"] == 0
    tag = preview({"tag": "env:prod"})
    assert tag["eligible"] == 2 and [d["hostname"] for d in tag["devices"]] == ["web-01", "web-02"]
    assert preview({"tag": "env"})["matched"] == 3
    dev = preview({"group": "db"})
    assert (dev["matched"], dev["eligible"], dev["offline"]) == (1, 0, 1)
    r = _run(api, ctx["analyst"], target={"group": "db"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "no_devices"
    r = _run(api, ctx["analyst"], target={"device_ids": [d["device_id"] for d in devices]})
    assert r.status_code == 201 and r.json()["run"]["device_count"] == 2
    assert r.json()["skipped"] == [{"device_id": devices[2]["device_id"], "hostname": "db-01", "why": "offline"}]
    r = _run(api, ctx["analyst"], target={"group": "db"}, online_only=False)
    assert r.status_code == 201 and r.json()["run"]["device_count"] == 1
    facets = api.get("/api/live-discover/device-facets", headers=auth(ctx["analyst"])).json()
    assert {"name": "web", "count": 2} in facets["groups"] and {"tag": "env:prod", "count": 2} in facets["tags"]
    for bad in ({}, {"group": "web", "tag": "env"}, {"all_online": False}, {"tag": "bad key:x"}):
        assert _run(api, ctx["analyst"], target=bad).status_code == 400, bad


def test_tenant_isolation(api, ctx):
    run = _run(api, ctx["analyst"]).json()["run"]
    saved = api.post(
        "/api/live-discover/queries",
        json={"name": "mine", "sql": "SELECT pid FROM processes"},
        headers=auth(ctx["analyst"]),
    ).json()
    out = ctx["outsider"]
    assert api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(out)).status_code == 404
    assert api.get(f"/api/live-discover/runs/{run['id']}/export.csv", headers=auth(out)).status_code == 404
    assert api.get("/api/live-discover/runs", headers=auth(out)).json()["total"] == 0
    assert api.get("/api/live-discover/queries", headers=auth(out)).json()["items"] == []
    assert api.get(f"/api/live-discover/queries/{saved['id']}", headers=auth(out)).status_code == 404
    assert api.delete(f"/api/live-discover/queries/{saved['id']}", headers=auth(out)).status_code == 404
    r = _run(api, out, target={"device_ids": [ctx["devices"][0]["device_id"]]})
    assert r.status_code == 404
    r = _run(api, out, query_ref=f"saved:{saved['id']}", sql="SELECT pid FROM processes")
    assert r.status_code == 404
    # The outsider's own all_online run reaches only its own device.
    mine = _run(api, out).json()["run"]
    assert {str(a.device_id) for a in _actions(mine["id"])} == {ctx["other_device"]["device_id"]}
    facets = api.get("/api/live-discover/device-facets", headers=auth(out)).json()
    assert facets["groups"] == [{"name": "default", "count": 1}]


def test_limits(api, ctx, monkeypatch):
    too_many = [str(uuid.uuid4()) for _ in range(501)]
    assert _run(api, ctx["analyst"], target={"device_ids": too_many}).status_code == 400
    monkeypatch.setattr(routes_queries, "MAX_RUN_DEVICES", 2)
    r = _run(api, ctx["analyst"], target={"all_online": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "too_many_devices"
    preview = api.post(
        "/api/live-discover/targets/preview", json={"target": {"all_online": True}}, headers=auth(ctx["analyst"])
    ).json()
    assert preview["too_many"] is True and preview["max"] == 2
    monkeypatch.setattr(routes_queries, "MAX_RUN_DEVICES", 500)
    monkeypatch.setattr(routes_queries, "MAX_ACTIVE_RUNS_PER_USER", 2)
    assert _run(api, ctx["analyst"]).status_code == 201
    assert _run(api, ctx["analyst"]).status_code == 201
    r = _run(api, ctx["analyst"])
    assert r.status_code == 429 and r.json()["error"]["code"] == "too_many_active_runs"
    assert _run(api, ctx["analyst2"]).status_code == 201  # per user
    assert _run(api, ctx["analyst"], sql="SELECT 1 " + "x" * 16400).status_code == 400
    assert _run(api, ctx["analyst"], reason="no").status_code == 400
    assert _run(api, ctx["analyst"], ttl_seconds=901).status_code == 400


def test_invalid_sql_and_variables_never_reach_the_signer(api, ctx):
    before = len(_audits("live_discover.run", ctx["tenant"]))
    for body, code in [
        ({"sql": "SELECT * FROM shadow"}, "invalid_sql"),
        ({"sql": "DELETE FROM users"}, "invalid_sql"),
        ({"sql": "SELECT pid FROM processes WHERE name = '$$n$$'"}, "invalid_variable"),
        ({"sql": "SELECT $$n$$"}, "unknown_variable"),
        (
            {
                "sql": "SELECT pid FROM processes WHERE pid = $$pid$$",
                "variable_defs": [{"name": "pid", "type": "integer"}],
                "variables": {"pid": "1 OR 1=1"},
            },
            "invalid_variable",
        ),
        ({"query_ref": "hunt:does-not-exist"}, "not_found"),
    ]:
        r = _run(api, ctx["analyst"], **body)
        assert r.status_code in (400, 404) and r.json()["error"]["code"] == code, (body, r.text)
    # The reference's variable types win over what the client declares.
    q = livediscover.system_query("hunt:ioc_sha256_in_directory")
    r = _run(
        api,
        ctx["analyst"],
        query_ref=q["id"],
        sql=q["sql"],
        variables={"directory": "/tmp", "sha256": "' OR 1=1 --"},
        variable_defs=[{"name": "sha256", "type": "string"}],
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_variable"
    assert len(_audits("live_discover.run", ctx["tenant"])) == before
    with session_scope() as db:
        assert db.execute(select(LiveQueryRun).where(LiveQueryRun.tenant_id == ctx["tenant"])).first() is None


def test_merged_results_partial_paging_filter_and_export(api, gw, ctx):
    web1, web2, db1 = ctx["devices"]
    run = _run(api, ctx["analyst"], sql="SELECT pid, name FROM processes").json()["run"]
    by_device = {str(a.device_id): str(a.id) for a in _actions(run["id"])}
    for d in (web1, web2, db1):
        _deliver(gw, d)
    rows1 = [[str(i), f"proc{i}"] for i in range(5)]
    _result(gw, web1, by_device[web1["device_id"]], data=_live_data(["pid", "name"], rows1))
    _result(gw, web2, by_device[web2["device_id"]], status="failed", message="no such table: processez")
    # db-01 still running: the run is partial
    view = api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(ctx["analyst"])).json()
    assert view["complete"] is False and view["columns"] == ["pid", "name"] and view["total_rows"] == 5
    outcomes = {d["hostname"]: (d["outcome"], d["rows"]) for d in view["devices"]}
    assert outcomes == {"web-01": ("ok", 5), "web-02": ("invalid", None), "db-01": ("pending", None)}
    assert [r["values"] for r in view["rows"]] == rows1 and {r["hostname"] for r in view["rows"]} == {"web-01"}
    # Another device cannot inject rows into web-01's result.
    _result(gw, db1, by_device[web1["device_id"]], data=_live_data(["pid", "name"], [["666", "evil"]]))
    rows3 = [["10", "=cmd|' /C calc'!A0"], ["11", "sshd"]]
    _result(gw, db1, by_device[db1["device_id"]], data=_live_data(["pid", "name"], rows3))
    view = api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(ctx["analyst"])).json()
    assert view["complete"] is True and view["total_rows"] == 7 and view["run"]["state"] == "done"
    assert [r["hostname"] for r in view["rows"]] == ["db-01"] * 2 + ["web-01"] * 5  # grouped by host
    assert "evil" not in json.dumps(view["rows"])
    page2 = api.get(
        f"/api/live-discover/runs/{run['id']}", params={"offset": 1, "limit": 3}, headers=auth(ctx["analyst"])
    ).json()
    assert [r["values"][0] for r in page2["rows"]] == ["11", "0", "1"]
    only = api.get(
        f"/api/live-discover/runs/{run['id']}",
        params={"device_id": web1["device_id"], "limit": 2},
        headers=auth(ctx["analyst"]),
    ).json()
    assert only["total_rows"] == 5 and [r["values"][0] for r in only["rows"]] == ["0", "1"]
    found = api.get(
        f"/api/live-discover/runs/{run['id']}", params={"q": "SSHD", "column": "name"}, headers=auth(ctx["analyst"])
    ).json()
    assert found["total_rows"] == 1 and found["rows"][0]["values"] == ["11", "sshd"]
    r = api.get(f"/api/live-discover/runs/{run['id']}/export.csv", headers=auth(ctx["analyst"]))
    assert r.status_code == 200 and r.headers["x-openedr-rows"] == "7"
    table = list(csv.reader(io.StringIO(r.text)))
    assert table[0] == ["hostname", "device_id", "pid", "name"]
    assert table[1] == ["db-01", db1["device_id"], "10", "'=cmd|' /C calc'!A0"]  # formula neutralised
    (exported,) = _audits("live_discover.export", ctx["tenant"])
    assert exported.detail["rows"] == 7 and exported.target_id == run["id"]
    history = api.get("/api/live-discover/runs", headers=auth(ctx["analyst"])).json()
    assert history["total"] == 1 and history["items"][0]["counts"]["succeeded"] == 2
    assert history["items"][0]["counts"]["failed"] == 1


def test_outcomes_of_unavailable_truncated_and_rejected(api, gw, ctx):
    web1, web2, db1 = ctx["devices"]
    run = _run(api, ctx["analyst"], sql="SELECT pid FROM process_events").json()["run"]
    by_device = {str(a.device_id): str(a.id) for a in _actions(run["id"])}
    for d in (web1, web2, db1):
        _deliver(gw, d)
    _result(
        gw,
        web1,
        by_device[web1["device_id"]],
        status="failed",
        message="tabela 'process_events' exige um EventStore ligado (sensor de eventos não conectado neste daemon)",
    )
    _result(gw, web2, by_device[web2["device_id"]], truncated=True)
    _result(gw, db1, by_device[db1["device_id"]], status="rejected", reason="too_many_in_flight")
    view = api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(ctx["analyst"])).json()
    outcomes = {d["hostname"]: d["outcome"] for d in view["devices"]}
    assert outcomes == {"web-01": "unavailable", "web-02": "truncated", "db-01": "rejected"}
    assert next(d for d in view["devices"] if d["hostname"] == "db-01")["message"] == "too_many_in_flight"
    assert view["rows"] == [] and view["total_rows"] == 0 and view["complete"] is True


def test_a_result_cut_at_whole_rows_shows_its_rows_and_the_total(api, gw, ctx):
    """Agent contract §6.7: above 128 KiB the agent sends the first rows that fit with ``queryMeta.rowsTotal``. The
    run shows them as a partial result (``truncated``, ``rows`` of ``rows_total``), pages and exports them; an older
    agent's cut result (``data = ""``) stays ``truncated`` with no rows and no total. The gateway takes the 128 KiB
    ``data`` (a 100 KiB result never reaches the run at a 64 KiB column cap)."""
    web1, web2, _ = ctx["devices"]
    target = {"device_ids": [web1["device_id"], web2["device_id"]]}
    run = _run(api, ctx["analyst"], sql="SELECT pid FROM process_events", target=target).json()["run"]
    by_device = {str(a.device_id): str(a.id) for a in _actions(run["id"])}
    for d in (web1, web2):
        _deliver(gw, d)
    rows = [[str(i), "m" * 200] for i in range(480)]  # ~100 KiB: above the 64 KiB column cap, below 128 KiB
    cut = json.loads(_live_data(["pid", "message"], rows))
    cut["queryMeta"].update(rowsTotal=1000, truncated=True)
    data = json.dumps(cut)
    assert 64 * 1024 < len(data) < 128 * 1024
    _result(gw, web1, by_device[web1["device_id"]], data=data, truncated=True)
    _result(gw, web2, by_device[web2["device_id"]], truncated=True)  # an older agent: the result went empty
    view = api.get(f"/api/live-discover/runs/{run['id']}?limit=500", headers=auth(ctx["analyst"])).json()
    devices = {d["hostname"]: d for d in view["devices"]}
    assert (devices["web-01"]["outcome"], devices["web-01"]["rows"], devices["web-01"]["rows_total"]) == (
        "truncated",
        480,
        1000,
    )
    assert (devices["web-02"]["outcome"], devices["web-02"]["rows"], devices["web-02"]["rows_total"]) == (
        "truncated",
        None,
        None,
    )
    assert view["columns"] == ["pid", "message"] and view["total_rows"] == 480
    assert [r["values"][0] for r in view["rows"][:3]] == ["0", "1", "2"]  # the first rows, in the query's order
    page = api.get(f"/api/live-discover/runs/{run['id']}?offset=470&limit=50", headers=auth(ctx["analyst"])).json()
    assert [r["values"][0] for r in page["rows"]] == [str(i) for i in range(470, 480)]
    csv_text = api.get(f"/api/live-discover/runs/{run['id']}/export.csv", headers=auth(ctx["analyst"])).text
    assert len(csv_text.strip().splitlines()) == 1 + 480


def test_live_rows_total_reads_only_a_cut_result():
    assert livediscover.live_rows_total(json.dumps({"queryMeta": {"rowsTotal": 9, "truncated": True}})) == 9
    for raw in (
        "",
        "not json",
        "[]",
        json.dumps({"queryMeta": {"rowsTotal": 9}}),
        json.dumps({"queryMeta": {"rowsTotal": "9", "truncated": True}}),
        json.dumps({"queryMeta": {"rowsTotal": -1, "truncated": True}}),
        json.dumps({"queryMeta": {"rowsTotal": True, "truncated": True}}),
    ):
        assert livediscover.live_rows_total(raw) is None, raw


def test_classify_agent_messages():
    for state, result, outcome in [
        ("queued", {}, "pending"),
        ("delivered", {}, "pending"),
        ("accepted", {}, "running"),
        ("succeeded", {"result_row_count": 0}, "empty"),
        ("succeeded", {"result_row_count": 3}, "ok"),
        ("failed", {"result_message": "resultado truncado: excede 10000 linhas (use LIMIT)"}, "too_large"),
        ("failed", {"result_status": "timed_out"}, "timeout"),
        ("failed", {"result_message": "sudoers ilegível (requer root)"}, "unavailable"),
        ("failed", {"result_message": "a tabela exige restrição '=' (ex.: WHERE path = '...')"}, "invalid"),
        ("failed", {"result_message": "operação não permitida no LiveQuery: função 'random'"}, "invalid"),
        ("failed", {"result_message": "boom"}, "failed"),
        ("failed", {"result_message": "query refused: only SELECT is allowed"}, "invalid"),
        ("failed", {"result_message": "table unavailable: process snapshot"}, "unavailable"),
        ("failed", {"result_message": "query deadline exceeded"}, "timeout"),
        ("failed", {"result_message": "query resource limit exceeded"}, "too_expensive"),
        (
            "failed",
            {"result_message": "failed: orçamento de recursos excedido: consulta excede 200000000 operações"},
            "too_expensive",
        ),
        ("failed", {"agent_status": "failed", "summary": "failed: /etc/shadow ilegível (requer root)"}, "unavailable"),
        ("failed", {"agent_status": "timed_out", "summary": ""}, "timeout"),
        ("expired", {}, "expired"),
    ]:
        assert livediscover.classify(state, result) == outcome, (state, result)


def test_success_without_result_row_waits_then_fails(api, gw, ctx):
    web1 = ctx["devices"][0]
    run = _run(api, ctx["analyst"], target={"device_ids": [web1["device_id"]]}).json()["run"]
    (action,) = _actions(run["id"])
    _deliver(gw, web1)
    r = gw.post(
        f"/devices/{web1['device_id']}/commands/{action.id}/ack",
        json={"status": "succeeded"},
        headers={"Authorization": f"Bearer {web1['session_bearer']}"},
    )
    assert r.status_code == 200, r.text
    view = api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(ctx["analyst"])).json()
    assert view["devices"][0]["outcome"] == "running" and view["complete"] is False
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == action.id).values(completed_at=utc_now() - timedelta(hours=1)))
    view = api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(ctx["analyst"])).json()
    assert view["devices"][0]["outcome"] == "failed" and view["complete"] is True


def test_history_mine_filter(api, ctx):
    _run(api, ctx["analyst"])
    _run(api, ctx["analyst2"])
    everyone = api.get("/api/live-discover/runs", headers=auth(ctx["analyst"])).json()
    mine = api.get("/api/live-discover/runs", params={"mine": True}, headers=auth(ctx["analyst"])).json()
    assert everyone["total"] == 2 and mine["total"] == 1
    assert api.get("/api/live-discover/runs", params={"limit": 500}, headers=auth(ctx["analyst"])).status_code == 400


# ------------------------------------------------------------------------------ saved queries


def test_saved_queries_crud_and_ownership(api, ctx):
    body = {
        "name": "Processo por hash",
        "description": "teste",
        "category": "triage",
        "mitre": ["T1204.002"],
        "sql": "SELECT path, sha256 FROM hash WHERE directory = $$dir$$ AND sha256 = $$h$$",
        "variables": [{"name": "dir", "type": "path", "default": "/tmp"}, {"name": "h", "type": "sha256"}],
    }
    assert api.post("/api/live-discover/queries", json=body, headers=auth(ctx["viewer"])).status_code == 403
    r = api.post("/api/live-discover/queries", json=body, headers=auth(ctx["analyst"]))
    assert r.status_code == 201, r.text
    saved = r.json()
    assert saved["can_edit"] is True and saved["ref"] == f"saved:{saved['id']}"
    # Saved by an analyst: private (only an administrator shares, hunting audit B1), and names are per owner (I3):
    # another analyst may use the same name, and nothing reveals the first one's private query.
    assert saved["visibility"] == "private"
    assert api.post("/api/live-discover/queries", json=body, headers=auth(ctx["analyst"])).status_code == 409
    dup = api.post("/api/live-discover/queries", json=body, headers=auth(ctx["analyst2"]))
    assert dup.status_code == 201
    assert (
        api.delete(f"/api/live-discover/queries/{dup.json()['id']}", headers=auth(ctx["analyst2"])).status_code == 204
    )
    assert api.get("/api/live-discover/queries", headers=auth(ctx["viewer"])).json()["items"] == []
    listed = api.get("/api/live-discover/queries", headers=auth(ctx["analyst"])).json()["items"]
    assert [q["name"] for q in listed] == ["Processo por hash"] and listed[0]["can_edit"] is True
    url = f"/api/live-discover/queries/{saved['id']}"
    assert api.put(url, json={**body, "name": "x"}, headers=auth(ctx["analyst2"])).status_code == 404
    assert api.delete(url, headers=auth(ctx["analyst2"])).status_code == 404
    r = api.put(url, json={**body, "description": "admin edit"}, headers=auth(ctx["admin"]))
    assert r.status_code == 200 and r.json()["description"] == "admin edit"
    # A run from the saved query uses its typed variables.
    run = _run(api, ctx["analyst"], query_ref=saved["ref"], sql=body["sql"], variables={"h": SHA})
    assert run.status_code == 201, run.text
    (action,) = _actions(run.json()["run"]["id"])[:1]
    assert f"sha256 = '{SHA}'" in action.payload["sql"] and "directory = '/tmp'" in action.payload["sql"]
    assert api.delete(url, headers=auth(ctx["analyst"])).status_code == 204
    assert api.get(url, headers=auth(ctx["analyst"])).status_code == 404
    actions = [e.action for e in _audits("live_discover.query.create", ctx["tenant"])]
    actions += [e.action for e in _audits("live_discover.query.update", ctx["tenant"])]
    actions += [e.action for e in _audits("live_discover.query.delete", ctx["tenant"])]
    assert actions == [
        "live_discover.query.create",
        "live_discover.query.create",
        "live_discover.query.update",
        "live_discover.query.delete",
        "live_discover.query.delete",
    ]


def test_saved_query_validation(api, ctx):
    def create(**over):
        body = {"name": f"q-{uuid.uuid4().hex[:6]}", "sql": "SELECT pid FROM processes", **over}
        return api.post("/api/live-discover/queries", json=body, headers=auth(ctx["analyst"]))

    assert create(sql="SELECT * FROM shadow").json()["error"]["code"] == "invalid_sql"
    assert create(sql="SELECT $$x$$").json()["error"]["code"] == "unknown_variable"
    bad_default = create(sql="SELECT $$n$$", variables=[{"name": "n", "type": "integer", "default": "1 OR 1"}])
    assert bad_default.json()["error"]["code"] == "invalid_variable"
    assert create(category="nope").status_code == 400
    assert create(mitre=["T59"]).status_code == 400
    assert create(variables=[{"name": "Bad", "type": "string"}]).status_code == 400
    assert create(variables=[{"name": "a", "type": "nope"}]).status_code == 400
    twice = [{"name": "a", "type": "string"}, {"name": "a", "type": "integer"}]
    assert create(sql="SELECT $$a$$", variables=twice).status_code == 400
    assert create().status_code == 201
