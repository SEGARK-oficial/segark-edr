"""Live Discover filters: optional variables ("empty = all"), contains/prefix patterns, IP or CIDR ranges and the
``ip_in_cidr`` capability gate, the variable rules shared with the console, the merged library.

The value table (``web/src/pages/investigation/liveDiscoverVariableCases.json``) is the console's too
(``liveDiscover.test.tsx``): one rule on both sides.
"""

import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import update

from openedr import livediscover
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import Device
from openedr.policy import pack
from tests.conftest import auth
from tests.test_live_discover import _actions, _run, ctx  # noqa: F401 - the shared fixture

V = livediscover.VariableDef
CASES = json.loads(
    (Path(__file__).resolve().parents[2] / "web/src/pages/investigation/liveDiscoverVariableCases.json").read_text()
)


def _sql(sql: str, defs: list[livediscover.VariableDef], values: dict, match: dict | None = None) -> str:
    return livediscover.substitute(sql, defs, values, match)[0]


# ------------------------------------------------------------------------------ shared rules


@pytest.mark.parametrize("case", CASES["values"], ids=lambda c: f"{c['type']}:{c['value']!r}")
def test_value_rules_are_the_consoles(case):
    """Port 0..65535, a user name may start with a digit, a unix_time is an integer or ISO-8601: same as the web."""
    if case["valid"]:
        livediscover.literal(case["type"], case["value"])
    else:
        with pytest.raises(ValueError):
            livediscover.literal(case["type"], case["value"])


@pytest.mark.parametrize("case", CASES["cidr"], ids=lambda c: c["value"])
def test_which_ranges_need_ip_in_cidr_is_the_consoles(case):
    assert livediscover.needs_cidr_function(livediscover.network(case["value"])) is case["ip_in_cidr"]


def test_unix_time_iso_is_utc_without_an_offset():
    assert livediscover.literal("unix_time", "2026-01-01") == "1767225600"
    assert livediscover.literal("unix_time", "2026-01-01T03:00:00+03:00") == "1767225600"
    assert livediscover.literal("unix_time", "1767225600") == "1767225600"


def test_a_percent_in_an_address_explains_the_cidr_form():
    for vtype in ("ip", "ip_or_cidr"):
        with pytest.raises(ValueError, match="CIDR"):
            livediscover.literal(vtype, "10.1.%")


# ------------------------------------------------------------------------------ optional = all


def test_an_optional_variable_left_empty_is_null_and_reads_as_all():
    port = [V(name="port", type="port", required=False)]
    sql = "SELECT pid FROM listening_ports WHERE ($$port$$ IS NULL OR port = $$port$$)"
    assert _sql(sql, port, {}) == "SELECT pid FROM listening_ports WHERE (NULL IS NULL OR port = NULL)"
    assert _sql(sql, port, {"port": ""}) == _sql(sql, port, {})
    assert _sql(sql, port, {"port": "22"}) == "SELECT pid FROM listening_ports WHERE (22 IS NULL OR port = 22)"
    livediscover.lint(_sql(sql, port, {}))
    # A required one still needs its value; a default fills an empty one.
    with pytest.raises(ApiError, match="needs a value"):
        livediscover.substitute(sql, [V(name="port", type="port")], {})
    assert "= 443" in _sql(sql, [V(name="port", type="port", default="443")], {"port": ""})


@pytest.mark.parametrize(
    ("sql", "table"),
    [
        ("SELECT * FROM file f WHERE ($$p$$ IS NULL OR f.path = $$p$$)", "file.path"),
        ("SELECT * FROM file WHERE directory = $$p$$", "file.directory"),
        ("SELECT * FROM hash AS h WHERE $$p$$ = h.path", "hash.path"),
        ("SELECT path FROM grep WHERE path = $$p$$ AND pattern = 'x'", "grep.path"),
        ("SELECT f.path FROM processes p JOIN file f ON f.path = p.path WHERE f.directory = $$p$$", "file.directory"),
    ],
)
def test_an_optional_variable_never_filters_a_column_the_agent_requires(sql, table):
    """``file``/``hash``/``grep`` need ``path``/``directory`` = '<value>' on every query: there is no "all"."""
    with pytest.raises(ApiError) as err:
        livediscover.lint_template(sql, [V(name="p", type="path", required=False)])
    assert err.value.code == "invalid_variable" and table in err.value.message and "required" in err.value.message


def test_required_columns_of_windows_tables_refuse_optional_and_patterns_too():
    sql = "SELECT * FROM registry WHERE key = $$k$$"
    with pytest.raises(ApiError, match=r"registry\.key"):
        livediscover.lint_template(sql, [V(name="k", required=False)])
    like = "SELECT * FROM journal_events WHERE subject LIKE $$s$$ ESCAPE '\\'"
    with pytest.raises(ApiError, match=r"journal_events\.subject"):
        livediscover.check_template(like, [V(name="s", match="prefix", match_modes=["prefix"])], ["journal_events"])
    # The same name on a table without the requirement is fine (processes.path is not file.path).
    ok = "SELECT p.pid FROM processes p LEFT JOIN hash h ON h.path = p.path WHERE ($$p$$ IS NULL OR p.path = $$p$$)"
    livediscover.check_template(ok, [V(name="p", type="path", required=False)], ["processes", "hash"])
    # A required, exact variable on those columns is the normal use.
    livediscover.lint_template("SELECT * FROM file WHERE path = $$p$$", [V(name="p", type="path")])


# ------------------------------------------------------------------------------ contains / prefix


def test_patterns_escape_backslash_percent_and_underscore():
    assert livediscover.like_pattern("50%_a\\b", "exact") == "50\\%\\_a\\\\b"
    assert livediscover.like_pattern("50%_a\\b", "contains") == "%50\\%\\_a\\\\b%"
    assert livediscover.like_pattern("50%_a\\b", "prefix") == "50\\%\\_a\\\\b%"
    text = [V(name="t", match="contains", match_modes=["exact", "contains", "prefix"])]
    sql = "SELECT pid FROM processes WHERE cmdline LIKE $$t$$ ESCAPE '\\'"
    assert _sql(sql, text, {"t": "x'%"}) == "SELECT pid FROM processes WHERE cmdline LIKE '%x''\\%%' ESCAPE '\\'"
    assert _sql(sql, text, {"t": "nc"}, {"t": "prefix"}).endswith("LIKE 'nc%' ESCAPE '\\'")
    assert _sql(sql, text, {"t": "nc"}, {"t": "exact"}).endswith("LIKE 'nc' ESCAPE '\\'")
    livediscover.lint(_sql(sql, text, {"t": "nc"}))
    # The Windows engine takes the same LIKE ... ESCAPE (its processes table has name, not cmdline).
    livediscover.lint(_sql(sql.replace("cmdline", "name"), text, {"t": "nc"}), "windows")
    # Only a declared mode; the value still fits its type (a process name has no '/').
    with pytest.raises(ApiError, match="compares by"):
        livediscover.substitute(sql, [V(name="t", match="prefix", match_modes=["prefix"])], {"t": "a"}, {"t": "exact"})
    proc = [V(name="t", type="process_name", match="contains", match_modes=["contains"])]
    with pytest.raises(ApiError, match="without '/'"):
        livediscover.substitute(sql, proc, {"t": "bin/sh"})
    # A piece of a path need not be absolute; a prefix must.
    path = [V(name="t", type="path", match="contains", match_modes=["contains", "prefix"])]
    assert "'%lib\\_x%'" in _sql(sql, path, {"t": "lib_x"})
    with pytest.raises(ApiError, match="absolute"):
        livediscover.substitute(sql, path, {"t": "lib"}, {"t": "prefix"})


def test_a_pattern_variable_must_be_read_as_like_with_the_escape():
    text = [V(name="t", match="contains", match_modes=["contains"])]
    for sql in (
        "SELECT pid FROM processes WHERE cmdline = $$t$$",
        "SELECT pid FROM processes WHERE cmdline LIKE $$t$$",
        "SELECT pid FROM processes WHERE cmdline LIKE $$t$$ ESCAPE '\\' OR name = $$t$$",
    ):
        with pytest.raises(ApiError) as err:
            livediscover.lint_template(sql, text)
        assert err.value.code == "invalid_variable" and "ESCAPE" in err.value.message, sql
    livediscover.lint_template(
        "SELECT pid FROM processes WHERE ($$t$$ IS NULL OR cmdline NOT LIKE $$t$$ ESCAPE '\\')",
        [V(name="t", required=False, match="contains", match_modes=["contains"])],
    )


def test_match_modes_apply_to_text_types_only():
    with pytest.raises(ValueError, match="text variables"):
        V(name="n", type="integer", match="contains")
    with pytest.raises(ValueError, match="match must be one of match_modes"):
        V(name="n", match="contains", match_modes=["exact", "prefix"])
    with pytest.raises(ValueError):
        V(name="n", match="regex")
    assert V(name="n", match_modes=["prefix", "exact"]).match_modes == ["exact", "prefix"]
    assert V(name="n").modes() == ["exact"] and not V(name="n").uses_like


# ------------------------------------------------------------------------------ IP or CIDR


IP_SQL = "SELECT pid FROM process_open_sockets s WHERE ($$ip$$ IS NULL OR ip_matches(s.remote_address, $$ip$$))"
IP_DEFS = [V(name="ip", type="ip_or_cidr", required=False)]


@pytest.mark.parametrize(
    ("value", "predicate"),
    [
        ("", "NULL"),
        ("10.1.2.3", "(s.remote_address = '10.1.2.3' OR s.remote_address = '::ffff:10.1.2.3')"),
        ("10.0.0.0/8", "(s.remote_address LIKE '10.%' ESCAPE '\\' OR s.remote_address LIKE '::ffff:10.%' ESCAPE '\\')"),
        (
            "192.168.7.9/24",
            "(s.remote_address LIKE '192.168.7.%' ESCAPE '\\' "
            "OR s.remote_address LIKE '::ffff:192.168.7.%' ESCAPE '\\')",
        ),
        ("2001:db8:1::/48", "s.remote_address LIKE '2001:db8:1:%' ESCAPE '\\'"),
        ("2001:DB8::5", "s.remote_address = '2001:db8::5'"),
        ("10.1.0.0/20", "ip_in_cidr(s.remote_address, '10.1.0.0/20')"),
        ("2001:0:5::/48", "ip_in_cidr(s.remote_address, '2001:0:5::/48')"),
    ],
)
def test_an_ip_or_cidr_compiles_to_an_equality_a_prefix_or_ip_in_cidr(value, predicate):
    final = _sql(IP_SQL, IP_DEFS, {"ip": value})
    assert final.endswith(f"OR {predicate})"), final
    functions = livediscover.lint(final).functions
    assert ("ip_in_cidr" in functions) is predicate.startswith("ip_in_cidr")


def test_ip_in_cidr_is_known_to_the_lint_on_both_platforms():
    for os_name in livediscover.PLATFORMS:
        assert "ip_in_cidr" in livediscover.schema(os_name)["functions"]
    assert livediscover.lint("SELECT ip_in_cidr(remote_address, '10.0.0.0/12') FROM open_sockets").functions == [
        "ip_in_cidr"
    ]
    assert (
        "ip_in_cidr" in livediscover.lint("SELECT ip_in_cidr(name, '10.0.0.0/12') FROM services", "windows").functions
    )
    with pytest.raises(ApiError, match="wrong number of arguments"):
        livediscover.lint("SELECT ip_in_cidr(remote_address) FROM open_sockets")
    # A scheduled (Windows) pack cannot gate it per device: refused there.
    with pytest.raises(ValueError, match="scheduled"):
        pack.check_read_only_sql("SELECT name FROM services WHERE ip_in_cidr(name, '10.0.0.0/12') = 1", "windows")


def test_an_ip_or_cidr_is_read_only_through_ip_matches():
    with pytest.raises(ApiError, match="ip_matches"):
        livediscover.lint_template("SELECT pid FROM open_sockets WHERE remote_address = $$ip$$", IP_DEFS)
    with pytest.raises(ApiError, match="ip_or_cidr variable"):
        livediscover.substitute(
            "SELECT pid FROM open_sockets WHERE ip_matches(remote_address, $$t$$)", [V(name="t")], {"t": "x"}
        )
    with pytest.raises(ApiError, match="ip_matches takes"):
        livediscover.check_template("SELECT pid FROM open_sockets WHERE ip_matches(remote_address, '10.0.0.1')", [], [])
    assert livediscover.cidr_ranges(IP_DEFS, {"ip": "10.1.0.0/20"}) == ["10.1.0.0/20"]
    assert livediscover.cidr_ranges(IP_DEFS, {"ip": "10.1.0.0/16"}) == []


# ------------------------------------------------------------------------------ the library


def test_the_library_uses_the_new_filters_where_they_make_sense():
    by_id = {q["id"]: q for q in livediscover.library()["queries"]}
    for qid in ("hunt:ioc_connections_to_ip", "hunt:ioc_network_history_ip", "hunt:lateral_logins_from_ip"):
        ip = next(v for v in by_id[qid]["variables"] if v["name"] == "ip")
        assert ip["type"] == "ip_or_cidr" and ip["required"] is False and "default" not in ip, qid
        assert "ip_matches(" in by_id[qid]["sql"], qid
    for qid in ("hunt:ioc_connections_to_port", "hunt:ioc_listening_port"):
        port = next(v for v in by_id[qid]["variables"] if v["name"] == "port")
        assert port["required"] is False and "default" not in port, qid
    text = by_id["hunt:ioc_cmdline_contains"]["variables"][0]
    assert text["match"] == "contains" and text["match_modes"] == ["exact", "contains", "prefix"]
    # Never optional nor a pattern on file/hash/grep: those stay required and exact.
    for q in livediscover.library()["queries"]:
        assert q["engine"] == "endpoint", q["id"]
        if {"file", "hash", "grep"} & set(q["tables"]):
            for v in q["variables"]:
                if v["type"] == "path":
                    assert v["required"] and v.get("match", "exact") == "exact", q["id"]


def test_every_library_query_compiles_empty_and_in_every_mode():
    """What build_library checks, on the versioned JSON: the optional ones empty (NULL), each mode of each
    pattern, the variable shapes; the Windows library too."""
    for os_name in livediscover.PLATFORMS:
        for q in livediscover.library(os_name)["queries"]:
            defs = [V(**v) for v in q["variables"]]
            sample = {
                d.name: d.default or q.get("samples", {}).get(d.name) or livediscover.SAMPLE_VALUES[d.type]
                for d in defs
            }
            final, _ = livediscover.substitute(q["sql"], defs, sample)
            livediscover.check_template(q["sql"], defs, livediscover.lint(final, os_name).tables)
            empty = {**sample, **{d.name: "" for d in defs if not d.required}}
            livediscover.lint(livediscover.substitute(q["sql"], defs, empty)[0], os_name)
            for d in defs:
                for mode in d.modes():
                    livediscover.lint(livediscover.substitute(q["sql"], defs, sample, {d.name: mode})[0], os_name)


def test_the_versioned_library_is_what_the_build_script_writes(monkeypatch, capsys):
    import importlib.util

    scripts = Path(__file__).resolve().parents[2] / "scripts" / "live_discover"
    monkeypatch.syspath_prepend(str(scripts))
    spec = importlib.util.spec_from_file_location("build_library_under_test", scripts / "build_library.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main(check_only=True) == 0, capsys.readouterr().err


def test_library_all_merges_both_platforms_in_one_answer(api, ctx):  # noqa: F811
    lib = api.get("/api/live-discover/library?os=all", headers=auth(ctx["viewer"])).json()
    linux = livediscover.library("linux")["queries"]
    windows = livediscover.library("windows")["queries"]
    assert len(lib["queries"]) == len(linux) + len(windows)
    by_id = {q["id"]: q for q in lib["queries"]}
    assert by_id["windows:services_unusual_path"]["os"] == ["windows"]
    assert by_id["hunt:ioc_connections_to_ip"]["os"] == ["linux"]
    assert {c["id"] for c in lib["categories"]} >= {c["id"] for c in livediscover.library("windows")["categories"]}
    assert set(lib["agent_commits"]) == {"linux", "windows"}
    assert all("samples" not in q and q["engine"] == "endpoint" for q in lib["queries"])
    # Without os the answer is still the Linux library (the contract of older clients).
    default = api.get("/api/live-discover/library", headers=auth(ctx["viewer"])).json()
    assert len(default["queries"]) == len(linux) and "os" not in default["queries"][0]
    assert api.get("/api/live-discover/library?os=macos", headers=auth(ctx["viewer"])).status_code == 400


# ------------------------------------------------------------------------------ the ip_in_cidr capability


def _announce_cidr(*device_ids: str, value: str = "true") -> None:
    with session_scope() as db:
        for d in device_ids:
            device = db.get(Device, uuid.UUID(d))
            snapshot = dict(device.status_snapshot or {})
            snapshot["capabilities"] = {"schema": "1", "liveQueryCidr": value}
            db.execute(update(Device).where(Device.id == device.id).values(status_snapshot=snapshot))


CIDR_RUN = {
    "query_ref": "hunt:ioc_connections_to_ip",
    "sql": livediscover.system_query("hunt:ioc_connections_to_ip")["sql"],
}


def test_a_range_that_needs_ip_in_cidr_runs_only_where_the_agent_has_it(api, ctx):  # noqa: F811
    devices = [d["device_id"] for d in ctx["devices"]]
    preview = api.post(
        "/api/live-discover/targets/preview", json={"target": {"all_online": True}}, headers=auth(ctx["analyst"])
    ).json()
    assert preview["eligible"] == 3 and preview["cidr_unsupported"] == 3

    # /16 is an address prefix: every agent runs it.
    r = _run(api, ctx["analyst"], **CIDR_RUN, variables={"ip": "10.1.0.0/16"})
    assert r.status_code == 201, r.text
    assert "ip_in_cidr" not in r.json()["run"]["sql"] and "LIKE '10.1.%'" in r.json()["run"]["sql"]

    # /20 needs ip_in_cidr: refused (409) while one target lacks it, nothing queued.
    _announce_cidr(devices[0], devices[1])
    _announce_cidr(devices[2], value="false")
    preview = api.post(
        "/api/live-discover/targets/preview", json={"target": {"all_online": True}}, headers=auth(ctx["analyst"])
    ).json()
    assert preview["cidr_unsupported"] == 1
    r = _run(api, ctx["analyst"], **CIDR_RUN, variables={"ip": "10.1.0.0/20"})
    assert r.status_code == 409, r.text
    error = r.json()["error"]
    assert error["code"] == "cidr_unsupported"
    assert "10.1.0.0/20" in error["message"] and "/8, /16 ou /24" in error["message"]
    assert "1 de 3" in error["message"] and "db-01" in error["message"]

    # On the devices that announce it, the run goes with the agent's function.
    r = _run(
        api,
        ctx["analyst"],
        **CIDR_RUN,
        variables={"ip": "10.1.0.0/20"},
        target={"device_ids": devices[:2]},
    )
    assert r.status_code == 201, r.text
    run = r.json()["run"]
    assert "ip_in_cidr(s.remote_address, '10.1.0.0/20')" in run["sql"]
    assert len(_actions(run["id"])) == 2
    preview = api.post(
        "/api/live-discover/targets/preview",
        json={"target": {"device_ids": devices[:2]}},
        headers=auth(ctx["analyst"]),
    ).json()
    assert preview["cidr_unsupported"] == 0

    # Ad hoc SQL calling ip_in_cidr directly is gated the same way.
    r = _run(api, ctx["analyst"], sql="SELECT pid FROM open_sockets WHERE ip_in_cidr(remote_address, '10.0.0.0/12')")
    assert r.status_code == 409 and r.json()["error"]["code"] == "cidr_unsupported"


def test_runs_record_the_match_mode_and_empty_optionals(api, ctx):  # noqa: F811
    q = livediscover.system_query("hunt:ioc_listening_port")
    r = _run(
        api, ctx["analyst"], query_ref=q["id"], sql=q["sql"], variables={"process": "ssh"}, match={"process": "prefix"}
    )
    assert r.status_code == 201, r.text
    run = r.json()["run"]
    assert "NULL IS NULL" in run["sql"] and "p.name LIKE 'ssh%' ESCAPE '\\'" in run["sql"]
    assert run["variables"] == {"process": "ssh"} and run["match"] == {"process": "prefix"}
    listed = api.get(f"/api/live-discover/runs/{run['id']}", headers=auth(ctx["analyst"])).json()["run"]
    assert listed["match"] == {"process": "prefix"}
    # A mode the variable does not offer, and a mode for an undeclared name, are refused before anything is queued.
    r = _run(api, ctx["analyst"], query_ref=q["id"], sql=q["sql"], match={"port": "contains"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_variable"
    r = _run(api, ctx["analyst"], query_ref=q["id"], sql=q["sql"], match={"nope": "exact"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unknown_variable"


def test_saved_queries_take_optional_and_pattern_variables(api, ctx):  # noqa: F811
    body = {
        "name": "Portas por processo",
        "sql": "SELECT port FROM listening_ports l LEFT JOIN processes p ON p.pid = l.pid "
        "WHERE ($$proc$$ IS NULL OR p.name LIKE $$proc$$ ESCAPE '\\')",
        "variables": [
            {
                "name": "proc",
                "label": "Processo",
                "type": "process_name",
                "required": False,
                "match": "contains",
                "match_modes": ["exact", "contains"],
            }
        ],
    }
    r = api.post("/api/live-discover/queries", json=body, headers=auth(ctx["analyst"]))
    assert r.status_code == 201, r.text
    assert r.json()["variables"][0] == body["variables"][0]
    bad = {
        **body,
        "name": "Arquivo opcional",
        "sql": "SELECT * FROM file WHERE path = $$p$$",
        "variables": [{"name": "p", "label": "p", "type": "path", "required": False}],
    }
    r = api.post("/api/live-discover/queries", json=bad, headers=auth(ctx["analyst"]))
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_variable"
    assert "file.path" in r.json()["error"]["message"]
    no_escape = {**body, "name": "Sem escape", "sql": body["sql"].replace(" ESCAPE '\\'", "")}
    r = api.post("/api/live-discover/queries", json=no_escape, headers=auth(ctx["analyst"]))
    assert r.status_code == 400 and "ESCAPE" in r.json()["error"]["message"]
