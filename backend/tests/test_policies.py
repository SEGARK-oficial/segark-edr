"""Policies: chunk schemas, types and recommended values, the pack, first-match
resolution, base policies, targets, four eyes (R4-02), authz, tenant isolation and delivery.

Signing itself is covered by the signer's tests and by the e2e scenario; here a signed document is
planted to test delivery logic."""

import hashlib
import json
import uuid

import pytest
from sqlalchemy import select

from openedr.db import session_scope
from openedr.models import AuditEvent, Device, DevicePolicy, Policy, PolicyChunk, PolicyVersion
from openedr.policy import pack
from openedr.policy import types as T
from openedr.policy.base import BASE_PAIRS
from openedr.policy.compiler import compile_device, resolve
from openedr.policy.schemas import PolicyContentError, normalise
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user

ALL_KINDS = "sensor_rules,telemetry_pack,isolation_exceptions,allowlists,feature_flags,data_collection,antimalware"


def status_xml(device: dict, kinds: str = ALL_KINDS, sensor: bool = True, extra: str = "") -> str:
    # A host with the eBPF sensor configured reports <sensorHealth> (crate 14), connected or not.
    health = '<sensorHealth state="connected" programsLoaded="12" programsAttached="12"/>' if sensor else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="t" softwareVersion="3.0.0"/>'
        f"<deviceId>{device['device_id']}</deviceId><tenantId>{device['tenant_id']}</tenantId>{health}"
        f'<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
        f'rollbacks="0" chunkKinds="{kinds}"{extra}/></cs:computerStatus>'
    )


# What an agent built after the rename to OpenEDR adds to its <policy> (crates 14 and 13).
PACK_FORMAT_ATTR = ' packFormat="openedr-pack/1"'


def report_status(gw, device: dict, kinds: str = ALL_KINDS, sensor: bool = True, extra: str = "") -> None:
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=status_xml(device, kinds, sensor, extra),
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------------------ chunk schemas (agent mirrors)

GOOD = {
    "feature_flags": {"telemetry.tables.dns_events": True, "onaccess.block": False},
    "data_collection": {
        "v": 1,
        "tables": {
            "file_events": {"enabled": True, "window_secs": 30, "paths": ["/srv/www"]},
            "process_events": {"datafeed": False},
        },
        "daily_upload_limit_mb": 500,
    },
    "antimalware": {
        "v": 1,
        "scheduled": {"days": ["monday", "thursday"], "time": "02:30", "paths": ["/home"]},
        "pua": {"enabled": True, "approved": ["Generic PUA"]},
    },
    "allowlists": {"sha256_allow": ["ab" * 32], "onaccess_path_exclusions": ["/var/lib/docker/overlay2"]},
    "isolation_exceptions": {"exclusions": [{"cidr": "10.20.0.0/16", "direction": "outbound", "tcp_ports": [443]}]},
    "updating": {"schema": 1, "product": {"mode": "scheduled", "days": ["mon", "thu"], "time": "23:59"}},
}

BAD = [
    ("feature_flags", {"responce.kill_enabled": True}, "unknown flag"),
    ("feature_flags", {"onaccess.block": "yes"}, "true or false"),
    ("data_collection", {"v": 1, "tables": {"bogus": {}}}, "unknown table"),
    ("data_collection", {"v": 1, "tables": {"process_events": {"window_secs": 5}}}, "not aggregated"),
    ("data_collection", {"v": 1, "tables": {"dns_events": {"paths": ["/x"]}}}, "file_events"),
    ("data_collection", {"v": 1, "daily_upload_limit_mb": 5}, "daily_upload_limit_mb"),
    ("data_collection", {"v": 2}, "v"),
    ("antimalware", {"v": 1, "scheduled": {"days": [], "time": "02:30"}}, "days"),
    ("antimalware", {"v": 1, "scheduled": {"days": ["monday", "monday"], "time": "02:30"}}, "repeat"),
    ("antimalware", {"v": 1, "scheduled": {"days": ["monday"], "time": "25:00"}}, "time"),
    ("antimalware", {"v": 1, "on_demand_exclusions": ["/"]}, "blind"),
    ("allowlists", {"onaccess_path_exclusions": ["/"]}, "blind"),
    ("allowlists", {"path_allow": ["/usr/"]}, "blind"),
    ("allowlists", {"path_allow": ["/opt//x"]}, "normalised"),
    ("allowlists", {"sha256_allow": ["AB" * 32]}, "SHA-256"),
    ("allowlists", {"sha256_allow": ["ab" * 32, "ab" * 32]}, "duplicates"),
    ("allowlists", {"unknown": []}, "Extra inputs"),
    ("isolation_exceptions", {"exclusions": [{"cidr": "0.0.0.0/0"}]}, "minimum /16"),
    ("isolation_exceptions", {"exclusions": [{"cidr": "10.0.0.0/8"}]}, "minimum /16"),
    ("isolation_exceptions", {"exclusions": [{"cidr": "10.20.0.1/16"}]}, "host bits"),
    ("isolation_exceptions", {"exclusions": [{"cidr": "127.0.0.0/16"}]}, "reserved"),
    ("isolation_exceptions", {"exclusions": [{"cidr": "fd00::/32"}]}, "minimum /48"),
    ("isolation_exceptions", {"exclusions": [{"cidr": "10.20.0.0/16", "tcp_ports": [0]}]}, "1..65535"),
    ("telemetry_pack", {"format": "other/1", "name": "x", "source": "y", "queries": []}, "format"),
    # agent contract §11 (17_sensor_wire update.rs UpdatingPolicy): strict, hostile input refused
    ("updating", {"product": {"mode": "auto"}}, "schema"),
    ("updating", {"schema": 3, "product": {"mode": "auto"}}, "schema"),
    # contract §16 / §8.8 (schema 2): ring and downgrade authorisation, strict like the agent
    ("updating", {"schema": 2, "product": {"mode": "auto"}, "ring": "Canary"}, "ring"),
    ("updating", {"schema": 2, "product": {"mode": "auto"}, "ring": "a/b"}, "ring"),
    ("updating", {"schema": 2, "product": {"mode": "auto"}, "allow_downgrade_to": "1.0"}, "together"),
    ("updating", {"schema": 2, "product": {"mode": "auto"}, "allow_downgrade_until": 5}, "together"),
    (
        "updating",
        {"schema": 2, "product": {"mode": "auto"}, "allow_downgrade_to": "1 0", "allow_downgrade_until": 5},
        "allow_downgrade_to",
    ),
    (
        "updating",
        {"schema": 2, "product": {"mode": "auto"}, "allow_downgrade_to": "1.0", "allow_downgrade_until": 0},
        "allow_downgrade_until",
    ),
    (
        "updating",
        {"schema": 2, "product": {"mode": "auto"}, "allow_downgrade_to": "1.0", "allow_downgrade_until": "5"},
        "integer",
    ),
    ("updating", {"schema": 2, "product": {"mode": "auto"}, "floor": "1.0"}, "Extra inputs"),
    ("updating", {"schema": True, "product": {"mode": "auto"}}, "integer 1"),
    ("updating", {"schema": "1", "product": {"mode": "auto"}}, "integer 1"),
    ("updating", {"schema": 1.0, "product": {"mode": "auto"}}, "integer 1"),
    ("updating", {"schema": 1}, "product"),
    ("updating", {"schema": 1, "product": {"mode": "Auto"}}, "mode"),
    ("updating", {"schema": 1, "product": {"mode": "weekly"}}, "mode"),
    ("updating", {"schema": 1, "product": {}}, "mode"),
    ("updating", {"schema": 1, "product": {"mode": "auto", "tz": "utc"}}, "Extra inputs"),
    ("updating", {"schema": 1, "product": {"mode": "auto"}, "ring": "a"}, "schema 2"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "days": []}}, "days"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "days": ["mon", "mon"]}}, "repeat"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "days": ["monday"]}}, "days"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "days": ["sun"] * 8}}, "days"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "days": "mon"}}, "days"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "time": "24:00"}}, "time"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "time": "7:05"}}, "time"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "time": " 03:00"}}, "time"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "time": "03:00:00"}}, "time"),
    ("updating", {"schema": 1, "product": {"mode": "scheduled", "time": 300}}, "time"),
    ("updating", [], "valid dictionary"),
    ("sensor_rules", {}, "unsupported policy kind"),
]


@pytest.mark.parametrize("kind", sorted(GOOD))
def test_valid_chunk_content_normalises(kind):
    assert normalise(kind, GOOD[kind])


@pytest.mark.parametrize(("kind", "content", "reason"), BAD)
def test_chunk_content_the_agent_would_refuse_is_refused(kind, content, reason):
    with pytest.raises(PolicyContentError, match=reason):
        normalise(kind, content)


# ------------------------------------------------------------------------------ types and recommended values


@pytest.mark.parametrize("policy_type", T.TYPE_ORDER)
def test_recommended_content_is_explicit_and_valid_for_the_agent(policy_type):
    content = T.normalise_content(policy_type, {})
    assert content == T.recommended(policy_type)  # overlay of nothing = the recommended values
    assert set(content) == set(T.CONTENT_KEYS[policy_type])
    for kind, chunk in T.chunks_for(policy_type, content).items():
        assert kind in T.TYPE_CHUNKS[policy_type]
        normalise(kind, chunk)
    assert T.deviations(policy_type, content) == 0
    assert T.risky_changes(policy_type, None, content) == []


FIELD_TYPES = {
    "ip_list",  # RansomGuard remote.never_block e network_block.never_block
    "network_block_entries",  # bloqueio de rede (tests/test_network_block.py)
    "bool",
    "enum",
    "int",
    "time",
    "weekdays",
    "path_list",
    "fim_rules",
    "windows_path_list",
    "sha256_list",
    "string_list",
    "isolation_rules",
    "telemetry_tables",
    "scheduled_queries",
    # Políticas de controle (docs/features/politicas-de-controle.md §2)
    "device_exceptions",
    "device_category_defaults",
    "firewall_rules_list",
    "localized_messages",
}


def test_metadata_covers_every_setting_with_pt_br_text():
    meta = T.type_metadata()
    assert [t["type"] for t in meta["types"]] == list(T.TYPE_ORDER)
    assert set(meta["requires"]) == {"sensor", "onaccess", "av"}
    for t in meta["types"]:
        paths = set()
        for section in t["sections"]:
            assert section["label"] and section["help"]
            for field in section["fields"]:
                assert field["label"] and field["help"] and field["type"] in FIELD_TYPES
                assert set(field["requires"]) <= {"sensor", "onaccess", "av"}
                assert field["recommended"] == T.get_path(t["recommended"], field["path"])
                paths.add(tuple(field["path"]))
        for flag in T.TYPE_FLAGS.get(t["type"], ()):
            assert ("flags", flag) in paths  # every flag of the type has a form field
    tp = next(t for t in meta["types"] if t["type"] == "threat_protection")
    by_path = {tuple(f["path"]): f for s in tp["sections"] for f in s["fields"]}
    assert by_path[("flags", "onaccess.enabled")]["locked"] is True  # forced "always" by the agent package
    # consumed by the agentd (agent docs/contratos/bloqueio-rede.md §2.1, rule action isolate-host): the text says
    # when it acts and the note covers only the older agents
    auto = by_path[("flags", "isolation.auto_enabled")]
    assert "isolate-host" in auto["help"] and "aceite de prevenção" in auto["label"]
    assert "ainda não aplica" not in auto["no_effect"] and "anteriores" in auto["no_effect"]
    assert by_path[("flags", "onaccess.block")]["risky"] and by_path[("flags", "onaccess.block")]["advisory"]


def test_content_overlays_the_recommended_values_and_refuses_foreign_keys():
    content = T.normalise_content(
        "data_collection",
        {
            "flags": {"telemetry.tables.dns_events": False},
            "collection": {"tables": {"dns_events": {"window_secs": 20}}, "daily_upload_limit_mb": 500},
        },
    )
    assert content["flags"] == {
        "telemetry.tables.file_events": True,
        "telemetry.tables.network_connections": True,
        "telemetry.tables.dns_events": False,
    }
    assert content["collection"]["tables"]["dns_events"] == {
        "enabled": True,
        "datafeed": True,
        "max_rate_per_sec": 200,
        "window_secs": 20,
    }
    assert content["collection"]["daily_upload_limit_mb"] == 500
    cleared = T.normalise_content("data_collection", {"collection": {"daily_upload_limit_mb": None}})
    assert "daily_upload_limit_mb" not in cleared["collection"]
    assert T.deviations("data_collection", content) == 1
    for bad, reason in [
        ({"flags": {"onaccess.block": True}}, "not a data_collection setting"),
        ({"flags": {"telemetry.tables.dns_events": "yes"}}, "true or false"),
        ({"antimalware": {}}, "accepts only"),
        ({"collection": {"tables": {"process_events": {"window_secs": 5}}}}, "not aggregated"),
        ({"scheduled_queries": {"mode": "everything"}}, "scheduled_queries"),
    ]:
        with pytest.raises(PolicyContentError, match=reason):
            T.normalise_content("data_collection", bad)


def test_risky_changes_are_relative_to_the_reference():
    rec = T.recommended("threat_protection")
    off = T.normalise_content("threat_protection", {"flags": {**rec["flags"], "onaccess.block": False}})
    assert [c["path"] for c in T.risky_changes("threat_protection", rec, off)] == [["flags", "onaccess.block"]]
    # a version that leaves out a flag added later keeps the agent default: off for the Windows quarantine, which
    # the recommended values turn on, so it is a (risky) change too
    legacy = T.normalise_content("threat_protection", {"flags": {"onaccess.block": True}})
    assert [c["path"] for c in T.risky_changes("threat_protection", rec, legacy)] == [
        ["flags", "windows.quarantine.auto"]
    ]
    assert T.risky_changes("threat_protection", off, off) == []  # republishing the same is not a change
    scheduled = T.normalise_content("threat_protection", {"antimalware": {"scheduled": {"enabled": True}}})
    assert T.risky_changes("threat_protection", rec, scheduled) == []  # scheduled scan is not risky
    one = T.normalise_content("exclusions", {"allowlists": {"sha256_allow": ["ab" * 32]}})
    two = T.normalise_content("exclusions", {"allowlists": {"sha256_allow": ["ab" * 32, "cd" * 32]}})
    added = T.risky_changes("exclusions", one, two)
    assert [(c["path"], c["before"], c["after"]) for c in added] == [
        (["allowlists", "sha256_allow"], ["ab" * 32], ["cd" * 32])
    ]
    assert T.risky_changes("exclusions", two, one) == []  # removing an exclusion narrows the blind spot
    rule = {"cidr": "10.20.0.0/16", "direction": "outbound", "tcp_ports": [443]}
    iso = T.normalise_content("isolation", {"isolation_exceptions": {"exclusions": [rule]}})
    assert T.risky_changes("isolation", None, iso)[0]["path"] == ["isolation_exceptions", "exclusions"]


# ------------------------------------------------------------------------------ the agent's pack


def test_default_pack_is_the_agents_and_every_query_passes_the_sql_mirror():
    queries = pack.default_pack()["queries"]
    assert len(queries) == 115 and len(pack.pack_queries()) == 115
    for q in queries:
        for sql in [q["sql"], *q["discovery"]]:
            pack.check_read_only_sql(sql)
        assert set(q["tables"]) - {"json_each"} <= pack.AGENT_TABLES
    # 89 do agente em f8f8f0e + exec_trust_learned (fase 4B, contrato confianca-exec.md §4.3) + ai_network_attribution
    # (fase 4A, contrato navegador-rede-dados.md §8)
    assert len(pack.AGENT_TABLES) == 91


def test_the_pack_table_list_is_the_live_query_catalog():
    # Agent #73: the inventory tables (python_packages, npm_packages, vscode_extensions, docker_*) are in both.
    import json

    from openedr.livediscover import SCHEMA_FILE

    catalog = json.loads(SCHEMA_FILE.read_text())
    names = {t["name"] for t in catalog["tables"]}
    assert names == pack.AGENT_TABLES
    # phase 3A (ai_tool_calls, ai_governance_status, ai_governance_coverage), phase 4A (ai_network_attribution), phase
    # 4B (exec_trust_learned) and phase 5 (columns of ai_model_files, ai_assets, ai_asset_changes and ai_tool_calls):
    # agent branch feat/governanca-ia-conversas at c0c0287 (the conversations, #277, on top of the joint check of #273,
    # #275, #274 and the 2W #276; not merged yet). Regenerate (scripts/live_discover/gen_tables.py --commit) with the
    # commit of the agent's main once it is merged.
    assert catalog["agent_commit"] == "c0c0287"
    assert {"applications", "app_executions", "ai_assets", "ai_inventory_health", "ai_asset_changes"} <= names
    assert {"python_packages", "npm_packages", "vscode_extensions", "docker_containers", "docker_images"} <= names


@pytest.mark.parametrize(
    ("sql", "reason"),
    [
        ("DELETE FROM users", "SELECT"),
        ("SELECT 1; SELECT 2", "one statement"),
        ("SELECT * FROM nope", "no such table"),
        ("PRAGMA table_info(users)", "SELECT"),
        ("SELECT * FROM sqlite_master", "SQLITE_MASTER"),
        ("WITH x AS (SELECT 1) INSERT INTO users SELECT * FROM x", "INSERT"),
        ("SELECT load_extension('x') FROM users", "LOAD_EXTENSION"),
        ("", "empty"),
        ("SELECT name FROM users WHERE x = 'unterminated", "quote"),
        ("SELECT " + "1," * 3000 + "1 FROM users", "4096"),
    ],
)
def test_sql_mirror_refuses_what_the_agent_would(sql, reason):
    with pytest.raises(ValueError, match=reason):
        pack.check_read_only_sql(sql)


def test_sql_mirror_accepts_reads_with_literals_ctes_and_joins():
    for sql in (
        "SELECT 'DROP TABLE x; DELETE' AS s FROM users",
        "WITH a AS (SELECT uid FROM users) SELECT * FROM a JOIN groups g ON 1 -- trailing; comment",
        'SELECT replace(name, "a", "b") FROM users;',
        "SELECT key FROM json_each('[1]')",
    ):
        pack.check_read_only_sql(sql)


def test_sql_mirror_cte_scan_is_linear():
    """CodeQL py/polynomial-redos: a comma, a name and a long run of blanks once made the CTE scan backtrack
    quadratically (``\\s*`` after the name and ``\\s+`` before AS took the same blanks)."""
    import time

    start = time.perf_counter()
    assert list(pack._CTE_RE.finditer(",_" + " " * 100_000)) == []
    assert time.perf_counter() - start < 1.0
    sql = "WITH a AS (SELECT 1), _" + " " * 3800 + "b AS (SELECT 2) SELECT * FROM a"
    pack.check_read_only_sql(sql)
    assert [m.group(1) for m in pack._CTE_RE.finditer("WITH t (x, y) AS (SELECT 1, 2), u AS (SELECT 3)")] == ["t", "u"]


def _custom(name: str, sql: str = "SELECT version FROM os_version", interval: int = 60) -> dict:
    return {"name": name, "sql": sql, "interval": interval, "snapshot": True, "description": "", "category": "custom"}


def test_telemetry_pack_respects_the_agents_limits():
    sq = {
        "mode": "custom",
        "overrides": {"net_arp_neighbors": {"enabled": False, "interval": 7200}},
        "custom": [_custom("q1")],
    }
    built = pack.build_telemetry_pack(sq, "src")
    pack.validate_pack_file(built)
    by_name = {q["name"]: q for q in built["queries"]}
    assert len(by_name) == 116 and by_name["net_arp_neighbors"]["enabled"] is False
    assert by_name["net_arp_neighbors"]["interval"] == 7200
    assert by_name["q1"]["pack"] == "custom" and by_name["q1"]["id"] == "custom/q1" and by_name["q1"]["snapshot"]
    assert pack.build_telemetry_pack({**sq, "mode": "agent_default"}, "src") is None
    too_many = {"mode": "custom", "overrides": {}, "custom": [_custom(f"c{i}") for i in range(142)]}
    with pytest.raises(ValueError, match="at most 256"):
        pack.validate_scheduled_queries(too_many)
    disabled = {n: {"enabled": False} for n in list(pack.pack_queries())[:2]}
    assert len(pack.validate_scheduled_queries({**too_many, "overrides": disabled})) == 255
    for bad, reason in [
        ({"custom": [_custom("net_arp_neighbors")]}, "already used"),
        ({"custom": [_custom("a b")]}, "name must match"),
        ({"custom": [_custom("q", interval=4)]}, "interval"),
        ({"custom": [_custom("q", interval=8 * 86400)]}, "interval"),
        ({"custom": [_custom("q", sql="SELECT * FROM nope")]}, "no such table"),
        ({"overrides": {"not_in_pack": {"enabled": True}}}, "not a query"),
        ({"overrides": {"net_arp_neighbors": {"interval": 1}}}, "interval"),
    ]:
        with pytest.raises(ValueError, match=reason):
            pack.validate_scheduled_queries({"mode": "custom", "overrides": {}, "custom": [], **bad})


def test_the_agents_renamed_queries_map_to_the_current_pack():
    """The 14 queries the agent rewrote (segark-edr-agent docs/MIGRATION.md §3): every former id/name maps to a query
    of the vendored pack, and no former id or name is left in it."""
    queries = pack.default_pack()["queries"]
    by_id = {q["id"]: q for q in queries}
    names = {q["name"] for q in queries}
    assert len(queries) == 115 and all(q["id"] == f"linux/{q['name']}" for q in queries)
    assert len(pack.LEGACY_QUERY_IDS) == len(pack.LEGACY_QUERY_NAMES) == 14
    assert sum(old.startswith("schedule/") for old in pack.LEGACY_QUERY_IDS) == 9
    assert set(pack.LEGACY_QUERY_IDS.values()) <= set(by_id)
    assert {f"linux/{n}" for n in pack.LEGACY_QUERY_NAMES.values()} == set(pack.LEGACY_QUERY_IDS.values())
    assert not set(pack.LEGACY_QUERY_IDS) & set(by_id) and not set(pack.LEGACY_QUERY_NAMES) & names
    assert pack.LEGACY_QUERY_IDS["schedule/arp_cache"] == "linux/net_arp_neighbors"
    assert pack.LEGACY_QUERY_NAMES["linux_packages_with_install_times"] == "inv_packages_with_install_time"
    # the rewritten SQL passes the platform's mirror of the agent's checks (tables and the Live Discover lint)
    for new_id in pack.LEGACY_QUERY_IDS.values():
        pack.check_read_only_sql(by_id[new_id]["sql"])


def test_a_former_query_name_is_read_as_the_current_one():
    former = {"mode": "custom", "overrides": {"arp_cache": {"enabled": False}, "user_accounts": {"interval": 600}}}
    current = {
        "mode": "custom",
        "overrides": {"net_arp_neighbors": {"enabled": False}, "priv_local_accounts": {"interval": 600}},
    }
    assert pack.validate_scheduled_queries(former) == pack.validate_scheduled_queries(current)
    built = pack.build_telemetry_pack(former, "src")
    assert built == pack.build_telemetry_pack(current, "src")
    by_name = {q["name"]: q for q in built["queries"]}
    assert by_name["net_arp_neighbors"]["enabled"] is False and by_name["priv_local_accounts"]["interval"] == 600
    assert "arp_cache" not in by_name and "user_accounts" not in by_name
    assert pack.canonical_overrides({"open_sockets": {"interval": 60}, "x": {}}) == {
        "net_process_remote_connections": {"interval": 60},
        "x": {},
    }
    both = {"mode": "custom", "overrides": {"arp_cache": {"enabled": False}, "net_arp_neighbors": {"enabled": True}}}
    with pytest.raises(ValueError, match="same query"):
        pack.validate_scheduled_queries(both)
    # a former name stays reserved: a custom query named like it would read as the pack query it replaced
    with pytest.raises(ValueError, match=r"already used \(former name of the pack query 'net_arp_neighbors'\)"):
        pack.validate_scheduled_queries({"mode": "custom", "custom": [_custom("arp_cache")]})
    with pytest.raises(ValueError, match="already used"):
        pack.validate_scheduled_queries({"mode": "custom", "custom": [_custom("net_arp_neighbors")]})


# ------------------------------------------------------------------------------ the Windows agent's pack

WIN_REGISTRY_SQL = (
    "SELECT name, data FROM registry "
    "WHERE key = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run'"
)


def _win_custom(name: str, sql: str = WIN_REGISTRY_SQL, interval: int = 300) -> dict:
    return {**_custom(name, sql=sql, interval=interval), "platform": "windows"}


def test_windows_default_pack_is_the_agents_and_disjoint_from_the_linux_one():
    queries = pack.default_pack("windows")["queries"]
    assert pack.default_pack("windows")["name"] == "windows-baseline" and len(queries) == 12
    assert len(pack.pack_queries("windows")) == 12
    assert all(q["name"].startswith("windows_") and q["platform"] == "windows" for q in queries)
    assert not set(pack.pack_queries("windows")) & set(pack.pack_queries("linux"))  # overrides name either pack
    for q in queries:
        pack.check_read_only_sql(q["sql"], "windows")
        assert set(q["tables"]) <= pack.WINDOWS_TABLES, q["name"]
        if set(q["tables"]) - pack.AGENT_TABLES:  # a Windows-only table: the Linux agent would refuse it
            with pytest.raises(ValueError, match="no such table"):
                pack.check_read_only_sql(q["sql"])
    tables = json.loads(pack.WINDOWS_TABLES_PATH.read_text())
    assert {t["name"] for t in tables["tables"]} == pack.WINDOWS_TABLES and len(pack.WINDOWS_TABLES) == 17
    assert pack.WINDOWS_TABLES.isdisjoint(pack.TABLE_FUNCTIONS)
    # The Linux pack and its mirror are untouched.
    assert pack.default_pack() == pack.default_pack("linux")
    assert len(pack.default_pack()["queries"]) == 115


def test_sql_mirror_is_per_os():
    pack.check_read_only_sql(WIN_REGISTRY_SQL, "windows")
    with pytest.raises(ValueError, match="no such table on the agent: registry"):
        pack.check_read_only_sql(WIN_REGISTRY_SQL)
    pack.check_read_only_sql("SELECT version FROM os_version")
    with pytest.raises(ValueError, match="no such table on the Windows agent: os_version"):
        pack.check_read_only_sql("SELECT version FROM os_version", "windows")
    pack.check_read_only_sql("SELECT pid, name FROM processes", "windows")  # a table both agents have
    pack.check_read_only_sql(
        "WITH r AS (SELECT name FROM services WHERE start_type = 2) SELECT count(*) FROM r", "windows"
    )
    for sql, reason in [
        ("SELECT key FROM json_each('[1]')", "no such table"),  # no table-valued functions on Windows
        ("SELECT uid FROM processes", "no such column"),  # the Windows columns, not the Linux ones
        ("SELECT datetime(mtime, 'unixepoch') FROM registry WHERE key = 'HKLM\\x'", "function 'datetime'"),
        ("DELETE FROM services", "SELECT"),
        ("SELECT 1 FROM services; SELECT 2 FROM services", "one statement"),
        ("SELECT name FROM services WHERE " + "1=1 AND " * 600 + "1=1", "4096"),
    ]:
        with pytest.raises(ValueError, match=reason):
            pack.check_read_only_sql(sql, "windows")
    with pytest.raises(ValueError, match="platform"):
        pack.check_read_only_sql("SELECT 1", "macos")


def test_telemetry_pack_is_built_per_os_and_never_mixes_them():
    sq = {
        "mode": "custom",
        "overrides": {
            "net_arp_neighbors": {"enabled": False, "interval": 7200},
            "windows_services": {"enabled": False},
            "windows_run_keys": {"interval": 600},
        },
        "custom": [_custom("q1"), _win_custom("w1")],
    }
    linux = pack.build_telemetry_pack(sq, "src")
    pack.validate_pack_file(linux)
    # The Linux chunk is exactly what the same policy without Windows parts produced before.
    linux_only = {
        "mode": "custom",
        "overrides": {"net_arp_neighbors": {"enabled": False, "interval": 7200}},
        "custom": [_custom("q1")],
    }
    assert linux == pack.build_telemetry_pack(linux_only, "src")
    assert linux == pack.build_telemetry_pack(linux_only, "src", "linux")
    by_name = {q["name"]: q for q in linux["queries"]}
    assert len(by_name) == 116 and not any(n.startswith("windows_") or n == "w1" for n in by_name)
    assert {q["platform"] for q in linux["queries"]} <= {"linux", "all"}
    assert by_name["q1"]["platform"] == "linux" and "w1" not in by_name
    windows = pack.build_telemetry_pack(sq, "src", "windows")
    pack.validate_pack_file(windows)
    win = {q["name"]: q for q in windows["queries"]}
    assert set(win) == set(pack.pack_queries("windows")) | {"w1"}
    assert {q["platform"] for q in windows["queries"]} == {"windows"}  # nothing the Windows agent skips or misreads
    assert win["windows_services"]["enabled"] is False and win["windows_run_keys"]["interval"] == 600
    assert win["w1"] == {
        **by_name["q1"],
        "id": "custom/w1",
        "name": "w1",
        "sql": WIN_REGISTRY_SQL,
        "interval": 300,
        "platform": "windows",
    }
    assert windows["format"] == linux["format"] == "openedr-pack/1" and windows["name"] == "openedr-policy"
    assert pack.validate_scheduled_queries(sq, "windows") == [
        *(n for n in pack.pack_queries("windows") if n != "windows_services"),
        "w1",
    ]
    for os_name in ("linux", "windows"):
        assert pack.build_telemetry_pack({**sq, "mode": "agent_default"}, "src", os_name) is None
    # The 256 limit is the agent's, per OS: 115 Linux + 141 Linux customs is the Linux maximum, whatever runs on
    # Windows; 12 + 245 Windows customs is over the Windows one. (Counted with every gated query: an agent without
    # the AI governance tables runs fewer, never more.)
    per_os = {"mode": "custom", "overrides": {}, "custom": [_custom(f"c{i}") for i in range(141)]}
    per_os["custom"] += [_win_custom(f"w{i}") for i in range(244)]
    assert len(pack.validate_scheduled_queries(per_os)) == 256
    assert len(pack.validate_scheduled_queries(per_os, "windows")) == 256
    with pytest.raises(ValueError, match="Windows agent runs at most 256"):
        pack.validate_scheduled_queries({**per_os, "custom": [*per_os["custom"], _win_custom("w_extra")]})
    for bad, reason in [
        ({"custom": [_win_custom("net_arp_neighbors")]}, "already used"),  # names are unique across both packs
        ({"custom": [_custom("windows_services")]}, "already used"),
        ({"custom": [_custom("same"), _win_custom("same")]}, "already used"),
        ({"custom": [_win_custom("w", sql="SELECT version FROM os_version")]}, "no such table on the Windows agent"),
        ({"custom": [_custom("l", sql=WIN_REGISTRY_SQL)]}, "no such table on the agent: registry"),
        ({"custom": [{**_custom("x"), "platform": "macos"}]}, "platform"),
        ({"overrides": {"windows_services": {"interval": 1}}}, "interval"),
    ]:
        with pytest.raises(ValueError, match=reason):
            pack.validate_scheduled_queries({"mode": "custom", "overrides": {}, "custom": [], **bad})


def test_a_pack_file_with_a_windows_entry_is_checked_against_the_windows_schema():
    windows = pack.build_telemetry_pack({"mode": "custom", "overrides": {}, "custom": []}, "src", "windows")
    broken = json.loads(json.dumps(windows))
    broken["queries"][0]["sql"] = "SELECT version FROM os_version"
    with pytest.raises(ValueError, match="no such table on the Windows agent"):
        pack.validate_pack_file(broken)
    broken["queries"][0]["enabled"] = False  # an entry the agent does not schedule is not compiled either
    pack.validate_pack_file(broken)
    with pytest.raises(PolicyContentError, match="no such table"):
        normalise("telemetry_pack", {**broken, "queries": [{**broken["queries"][0], "enabled": True}]})


def test_custom_query_platform_is_stored_only_for_windows():
    def stored(custom: list[dict]) -> list[dict]:
        content = T.normalise_content("data_collection", {"scheduled_queries": {"mode": "custom", "custom": custom}})
        return content["scheduled_queries"]["custom"]

    legacy = _custom("q1")
    assert stored([legacy]) == [legacy]  # a Linux query keeps the exact shape of versions saved before
    assert stored([{**legacy, "platform": "linux"}]) == [legacy]
    assert stored([_win_custom("w1")]) == [_win_custom("w1")]
    with pytest.raises(PolicyContentError, match="platform"):
        stored([{**legacy, "platform": "macos"}])
    with pytest.raises(PolicyContentError, match="no such table on the Windows agent"):
        stored([_win_custom("w1", sql="SELECT version FROM os_version")])
    with pytest.raises(PolicyContentError, match="no such table on the agent: registry"):
        stored([_custom("l1", sql=WIN_REGISTRY_SQL)])


# ------------------------------------------------------------------------------ API fixtures


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, a1 = make_user(tenant, "admin")
    _, a2 = make_user(tenant, "admin")
    _, a3 = make_user(tenant, "admin")
    _, viewer = make_user(tenant, "viewer")
    _, responder = make_user(tenant, "responder")
    web_token = make_enrollment_token(tenant, group_name="web", tags={"env": "prod", "tier": "1"})
    web = enroll(gw, web_token, hostname="web-1")
    db_host = enroll(gw, make_enrollment_token(tenant, group_name="db", tags={"env": "dev"}), hostname="db-1")
    report_status(gw, web)
    report_status(gw, db_host)
    return {
        "tenant": tenant,
        "a1": login(api, a1),
        "a2": login(api, a2),
        "a3": login(api, a3),
        "viewer": login(api, viewer),
        "responder": login(api, responder),
        "web": web,
        "db": db_host,
    }


def _create(api, token, policy_type, name=None, **extra):
    r = api.post(
        "/api/policies",
        json={"name": name or f"{policy_type}-{uuid.uuid4().hex[:6]}", "type": policy_type, **extra},
        headers=auth(token),
    )
    assert r.status_code == 201, r.text
    return r.json()


def _version(api, token, policy_id, content, note="change"):
    r = api.post(f"/api/policies/{policy_id}/versions", json={"content": content, "note": note}, headers=auth(token))
    assert r.status_code == 201, r.text
    return r.json()


def _publish(api, token, policy_id, version=1):
    return api.post(f"/api/policies/{policy_id}/versions/{version}/publish", headers=auth(token))


def _approve(api, token, policy_id, version):
    return api.post(f"/api/policies/{policy_id}/versions/{version}/approve", headers=auth(token))


def _second_approval(api, token, on: bool = True):
    r = api.put("/api/policy-settings", json={"require_second_approval": on}, headers=auth(token))
    assert r.status_code == 200 and r.json()["require_second_approval"] is on, r.text
    return r.json()


def _targets(api, token, policy_id, targets):
    return api.put(f"/api/policies/{policy_id}/targets", json={"targets": targets}, headers=auth(token))


def _order(api, token, policy_type, ids):
    return api.post("/api/policies/order", json={"type": policy_type, "policy_ids": ids}, headers=auth(token))


def _manifest(device: dict) -> DevicePolicy | None:
    with session_scope() as db:
        return db.get(DevicePolicy, uuid.UUID(device["device_id"]))


def _chunk(device: dict, kind: str) -> dict | None:
    manifest = _manifest(device)
    ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == kind), None)
    if ref is None:
        return None
    with session_scope() as db:
        return json.loads(db.get(PolicyChunk, ref["sha256"]).content)


def _compile(device: dict) -> None:
    with session_scope() as db:
        compile_device(db, db.get(Device, uuid.UUID(device["device_id"])))


def _effective(api, token, device: dict) -> dict:
    r = api.get(f"/api/devices/{device['device_id']}/effective-policies", headers=auth(token))
    assert r.status_code == 200, r.text
    return {t["type"]: t for t in r.json()["types"]}


def _audit_actions(tenant) -> list[str]:
    with session_scope() as db:
        return list(db.execute(select(AuditEvent.action).where(AuditEvent.tenant_id == tenant)).scalars())


# ------------------------------------------------------------------------------ base policies


def test_base_policies_are_created_published_and_always_last(api, org):
    items = api.get("/api/policies", headers=auth(org["viewer"])).json()["items"]
    bases = [p for p in items if p["is_base"]]
    # one per type and device type; FIM exists for servers only
    assert sorted((p["type"], p["device_type"]) for p in bases) == sorted(BASE_PAIRS)
    assert len(bases) == 2 * len(T.TYPE_ORDER) - 1
    assert all(p["published_version"] == 1 and p["priority"] is None and p["enabled"] for p in bases)
    labels = {"server": "Todos os servidores", "workstation": "Todas as estações de trabalho"}
    assert all(p["targets"] == [{"type": "all", "value": "", "label": labels[p["device_type"]]}] for p in bases)
    # web-1 and db-1 are Linux and never reported isServer: servers
    assert all(p["device_count"] == (2 if p["device_type"] == "server" else 0) for p in bases)
    assert all(p["deviations"] == 0 for p in bases)
    server = next(p for p in bases if p["device_type"] == "server")
    assert server["devices"] == {"total": 2, "linux": 2, "windows": 0}
    assert server["target_counts"] == {"all": True, "groups": 0, "devices": 0, "tags": 0}
    detail = api.get(f"/api/policies/{bases[0]['id']}", headers=auth(org["viewer"])).json()
    assert detail["versions"][0]["content"] == T.recommended(detail["type"])
    assert detail["versions"][0]["state"] == "published" and detail["versions"][0]["created_by"] is None
    assert _audit_actions(org["tenant"]).count("policy.base_create") == len(BASE_PAIRS)
    assert len([p for p in api.get("/api/policies", headers=auth(org["a1"])).json()["items"] if p["is_base"]]) == len(
        BASE_PAIRS
    )
    # the devices get the base policies: every type's chunk, flags merged from two types
    _compile(org["web"])
    kinds = [c["kind"] for c in _manifest(org["web"]).chunks]
    assert kinds == ["allowlists", "antimalware", "data_collection", "feature_flags", "isolation_exceptions"]
    flags = _chunk(org["web"], "feature_flags")
    assert flags == {**T.recommended("threat_protection")["flags"], **T.recommended("data_collection")["flags"]}
    # base: editable and versioned, never archived, retargeted, disabled or reordered
    tp_base = next(p for p in bases if p["type"] == "threat_protection" and p["device_type"] == "server")
    assert api.post(f"/api/policies/{tp_base['id']}/archive", headers=auth(org["a1"])).status_code == 409
    assert _targets(api, org["a1"], tp_base["id"], [{"type": "group", "value": "web"}]).status_code == 409
    r = api.patch(f"/api/policies/{tp_base['id']}", json={"enabled": False}, headers=auth(org["a1"]))
    assert r.status_code == 409
    other = _create(api, org["a1"], "threat_protection")
    assert _order(api, org["a1"], "threat_protection", [tp_base["id"], other["id"]]).status_code == 400
    v2 = _version(api, org["a1"], tp_base["id"], {"antimalware": {"scheduled": {"enabled": True}}}, "agenda semanal")
    assert v2["version"] == 2 and v2["risky_changes"] == []
    assert _publish(api, org["a1"], tp_base["id"], 2).json()["approval_required"] is False


def test_tenant_creation_creates_the_base_policies(api):
    home = make_tenant()
    _, root = make_user(home, "admin", platform_admin=True)
    token = login(api, root)
    slug = f"pol-{uuid.uuid4().hex[:6]}"
    r = api.post("/api/tenants", json={"slug": slug, "name": "P", "admin_username": f"{slug}-a"}, headers=auth(token))
    assert r.status_code == 201
    with session_scope() as db:
        tenant_id = uuid.UUID(r.json()["tenant"]["id"])
        bases = db.execute(
            select(Policy.type, Policy.device_type).where(Policy.tenant_id == tenant_id, Policy.is_base.is_(True))
        )
        assert sorted(tuple(row) for row in bases.all()) == sorted(BASE_PAIRS)


def test_policy_types_catalog_and_target_options(api, org):
    meta = api.get("/api/policy-types", headers=auth(org["viewer"])).json()
    assert [t["type"] for t in meta["types"]] == list(T.TYPE_ORDER)
    catalog = api.get("/api/policy-types/scheduled-queries", headers=auth(org["viewer"])).json()
    assert len(catalog["queries"]) == 115 and catalog["max_queries"] == 256 and catalog["min_interval"] == 5
    assert {q["platform"] for q in catalog["queries"]} == {"linux"}
    assert [q["name"] for q in catalog["windows_queries"]] == list(pack.pack_queries("windows"))
    assert {q["platform"] for q in catalog["windows_queries"]} == {"windows"}
    assert catalog["windows_pack"] == "windows-baseline"
    assert [p["value"] for p in catalog["platforms"]] == ["linux", "windows"]
    assert {"value": "persistence", "label": "Persistência"} in catalog["categories"]
    assert [d["value"] for d in meta["device_types"]] == ["server", "workstation"]
    assert next(t for t in meta["types"] if t["type"] == "file_integrity")["device_types"] == ["server"]
    fields = {tuple(f["path"]): f for t in meta["types"] for s in t["sections"] for f in s["fields"]}
    assert fields[("flags", "amsi.enabled")]["platforms"] == ["windows"]
    assert fields[("flags", "response.kill_enabled")]["platforms"] == ["linux"]  # needs the eBPF sensor
    assert fields[("flags", "onaccess.block")]["platforms"] == ["linux", "windows"]
    options = api.get("/api/policy-targets", headers=auth(org["viewer"])).json()
    # the groups the devices use become device groups (static), with "default"
    groups = [{k: g[k] for k in ("name", "kind", "devices", "servers", "workstations")} for g in options["groups"]]
    assert groups == [
        {"name": "db", "kind": "static", "devices": 1, "servers": 1, "workstations": 0},
        {"name": "default", "kind": "static", "devices": 0, "servers": 0, "workstations": 0},
        {"name": "web", "kind": "static", "devices": 1, "servers": 1, "workstations": 0},
    ]
    assert {"key": "env", "value": "prod", "devices": 1} in options["tags"]
    assert api.get("/api/policy-types").status_code == 401


# ------------------------------------------------------------------------------ resolution


def test_first_match_wins_by_priority_then_base(api, gw, org):
    a = _create(api, org["a1"], "data_collection", "coleta-web")
    b = _create(api, org["a1"], "data_collection", "coleta-prod")
    assert (a["priority"], b["priority"]) == (1, 2)  # new policies go to the bottom, above the base
    for p in (a, b):
        assert _publish(api, org["a1"], p["id"]).status_code == 200
    _targets(api, org["a1"], a["id"], [{"type": "group", "value": "web"}])
    r = _targets(api, org["a1"], b["id"], [{"type": "tag", "value": "env:prod"}])
    assert r.status_code == 200
    assert r.json()["targets"] == [{"type": "tag", "value": "env:prod", "label": "Tag env:prod"}]
    eff = _effective(api, org["viewer"], org["web"])["data_collection"]
    assert eff["policy"]["id"] == a["id"] and eff["why"] == 'Via grupo "web"' and eff["why_code"] == "group"
    assert eff["matched_target"] == {"type": "group", "value": "web"}
    assert _effective(api, org["viewer"], org["db"])["data_collection"]["policy"]["is_base"] is True
    # reorder: the tag policy now comes first for web-1
    r = _order(api, org["a1"], "data_collection", [b["id"], a["id"]])
    assert r.status_code == 200 and [p["name"] for p in r.json()["items"]][:2] == ["coleta-prod", "coleta-web"]
    assert r.json()["items"][-1]["is_base"] is True
    eff = _effective(api, org["viewer"], org["web"])["data_collection"]
    assert eff["policy"]["id"] == b["id"] and eff["why"] == 'Via tag "env:prod"'
    # disabled: skipped, the next match applies, and the skip is explained
    api.patch(f"/api/policies/{b['id']}", json={"enabled": False}, headers=auth(org["a1"]))
    eff = _effective(api, org["viewer"], org["web"])["data_collection"]
    assert eff["policy"]["id"] == a["id"]
    assert eff["skipped"] == [{"id": b["id"], "name": "coleta-prod", "reason": "disabled"}]
    # an unpublished policy above never applies
    c = _create(api, org["a1"], "data_collection", "rascunho")
    _order(api, org["a1"], "data_collection", [c["id"], b["id"], a["id"]])
    _targets(api, org["a1"], c["id"], [{"type": "all"}])
    eff = _effective(api, org["viewer"], org["web"])["data_collection"]
    assert eff["policy"]["id"] == a["id"]
    assert eff["skipped"][0] == {"id": c["id"], "name": "rascunho", "reason": "not_published"}
    # archived: out of the list; priorities stay dense; web-1 falls back to the base policy
    api.post(f"/api/policies/{a['id']}/archive", headers=auth(org["a1"]))
    items = api.get("/api/policies?type=data_collection", headers=auth(org["a1"])).json()["items"]
    assert [(p["name"], p["priority"]) for p in items if not p["is_base"]] == [("rascunho", 1), ("coleta-prod", 2)]
    assert _effective(api, org["viewer"], org["web"])["data_collection"]["policy"]["is_base"] is True
    archived = api.get("/api/policies?type=data_collection&include_archived=true", headers=auth(org["a1"])).json()
    assert any(p["archived"] and p["device_count"] == 0 for p in archived["items"])


def test_target_kinds_device_group_tag_all(api, gw, org):
    p = _create(api, org["a1"], "isolation")
    _version(api, org["a1"], p["id"], {"isolation_exceptions": {"exclusions": [{"cidr": "10.20.0.0/16"}]}})
    assert _publish(api, org["a1"], p["id"], 2).json()["approval_required"] is False  # one administrator
    web, db_host = org["web"], org["db"]

    def applies(device):
        return _effective(api, org["viewer"], device)["isolation"]["policy"]["id"] == p["id"]

    cases = [
        ([{"type": "device", "value": web["device_id"].upper()}], True, False),
        ([{"type": "group", "value": "db"}], False, True),
        ([{"type": "tag", "value": "tier"}], True, False),  # key only
        ([{"type": "tag", "value": "env:dev"}], False, True),
        ([{"type": "tag", "value": "env:staging"}], False, False),
        ([{"type": "all"}], True, True),
        ([], False, False),
    ]
    for targets, on_web, on_db in cases:
        r = _targets(api, org["a1"], p["id"], targets)
        assert r.status_code == 200, r.text
        assert (applies(web), applies(db_host)) == (on_web, on_db), targets
    for bad in (
        [{"type": "device", "value": "not-a-uuid"}],
        [{"type": "group", "value": ""}],
        [{"type": "tag", "value": "bad key:x"}],
        [{"type": "tag", "value": "env:"}],
        [{"type": "everything", "value": ""}],
        [{"type": "group", "value": "no-such-group"}],  # groups are created first (Grupos de dispositivos)
    ):
        assert _targets(api, org["a1"], p["id"], bad).status_code == 400, bad
    assert _targets(api, org["a1"], p["id"], [{"type": "device", "value": str(uuid.uuid4())}]).status_code == 404


def test_policy_impact_respects_scope_without_creating_a_version(api, org):
    policy = _create(api, org["a1"], "isolation")
    _targets(api, org["a1"], policy["id"], [{"type": "group", "value": "db"}])
    path = f"/api/policies/{policy['id']}"
    body = {"content": {"isolation_exceptions": {"exclusions": [{"cidr": "10.20.0.0/16"}]}}}
    before = api.get(path, headers=auth(org["a1"])).json()
    assert api.post(f"{path}/impact", headers=auth(org["viewer"]), json=body).status_code == 403
    preview = api.post(f"{path}/impact", headers=auth(org["a1"]), json=body)
    assert preview.status_code == 200, preview.text
    assert preview.json()["devices"]["total"] == preview.json()["devices"]["linux"] == 1
    assert api.get(path, headers=auth(org["a1"])).json() == before


def test_device_tag_and_group_changes_recompile(api, gw, org):
    p = _create(api, org["a1"], "data_collection")
    _version(api, org["a1"], p["id"], {"flags": {"telemetry.tables.dns_events": False}})
    _publish(api, org["a1"], p["id"], 2)
    _targets(api, org["a1"], p["id"], [{"type": "tag", "value": "role:edge"}])
    assert _chunk(org["db"], "feature_flags")["telemetry.tables.dns_events"] is True
    r = api.patch(f"/api/devices/{org['db']['device_id']}", json={"tags": {"role": "edge"}}, headers=auth(org["a1"]))
    assert r.status_code == 200
    assert _chunk(org["db"], "feature_flags")["telemetry.tables.dns_events"] is False
    with session_scope() as db:
        web = db.get(Device, uuid.UUID(org["web"]["device_id"]))
        assert resolve(db, web)["data_collection"].is_base


def test_bulk_tag_and_group_edits_recompile_after_every_change(api, gw, org):
    """A bulk edit compiles each touched device once all its group and tag changes are in: tags alone
    must recompile, and a group+tag change must not compile with the old tags."""
    p = _create(api, org["a1"], "data_collection")
    _version(api, org["a1"], p["id"], {"flags": {"telemetry.tables.dns_events": False}})
    _publish(api, org["a1"], p["id"], 2)
    _targets(api, org["a1"], p["id"], [{"type": "tag", "value": "role:edge"}])
    assert _chunk(org["db"], "feature_flags")["telemetry.tables.dns_events"] is True
    tags_only = api.post(
        "/api/devices/bulk-update",
        json={"device_ids": [org["db"]["device_id"]], "add_tags": {"role": "edge"}},
        headers=auth(org["a1"]),
    )
    assert tags_only.status_code == 200 and tags_only.json()["updated"] == 1
    assert _chunk(org["db"], "feature_flags")["telemetry.tables.dns_events"] is False
    both = api.post(
        "/api/devices/bulk-update",
        json={"device_ids": [org["web"]["device_id"]], "group": "edge-group", "add_tags": {"role": "edge"}},
        headers=auth(org["a1"]),
    )
    assert both.status_code == 200 and both.json()["updated"] == 1
    assert _chunk(org["web"], "feature_flags")["telemetry.tables.dns_events"] is False  # new tags, not the old


def test_flags_merge_and_telemetry_pack_in_custom_mode(api, gw, org):
    tp = _create(api, org["a1"], "threat_protection")
    _version(api, org["a1"], tp["id"], {"flags": {"response.kill_enforce": False}})
    assert _publish(api, org["a1"], tp["id"], 2).json()["approval_required"] is False
    _targets(api, org["a1"], tp["id"], [{"type": "group", "value": "web"}])
    dc = _create(api, org["a1"], "data_collection")
    queries = {
        "mode": "custom",
        "overrides": {"net_arp_neighbors": {"enabled": False}, "net_tcp_listeners_non_loopback": {"interval": 120}},
        "custom": [_custom("e2e_os_version", interval=30)],
    }
    _version(api, org["a1"], dc["id"], {"flags": {"telemetry.tables.file_events": False}, "scheduled_queries": queries})
    assert _publish(api, org["a1"], dc["id"], 2).json()["approval_required"] is False
    _targets(api, org["a1"], dc["id"], [{"type": "group", "value": "web"}])
    flags = _chunk(org["web"], "feature_flags")
    assert flags["response.kill_enforce"] is False and flags["telemetry.tables.file_events"] is False
    assert len(flags) == 10 and flags["onaccess.block"] is True  # union of both types' flags
    assert flags["prevention.opt_in"] is True  # the recommended acceptance travels with the prevention flags
    # the partial flags of v2 leave the later Windows flags out: the agent defaults apply (quarantine off)
    assert flags.get("windows.quarantine.auto", False) is False
    # Saved without the AMSI keys: the chunk omits them and the Windows agent applies on + block.
    assert "amsi.enabled" not in flags and "amsi.block" not in flags
    telemetry_pack = _chunk(org["web"], "telemetry_pack")
    by_name = {q["name"]: q for q in telemetry_pack["queries"]}
    # an agent that does not announce the renamed format gets the name it reads (agents before the rename)
    assert telemetry_pack["format"] == pack.LEGACY_FORMAT and len(by_name) == 111
    assert (
        by_name["net_arp_neighbors"]["enabled"] is False
        and by_name["net_tcp_listeners_non_loopback"]["interval"] == 120
    )
    assert by_name["e2e_os_version"]["sql"] == "SELECT version FROM os_version"
    assert _chunk(org["db"], "telemetry_pack") is None  # agent_default mode: the embedded pack stays
    # an agent that announces it gets openedr-pack/1, same queries; it goes back if the agent stops announcing
    report_status(gw, org["web"], extra=PACK_FORMAT_ATTR)
    _compile(org["web"])
    renamed = _chunk(org["web"], "telemetry_pack")
    assert renamed == {**telemetry_pack, "format": "openedr-pack/1"}
    report_status(gw, org["web"])
    _compile(org["web"])
    assert _chunk(org["web"], "telemetry_pack") == telemetry_pack
    eff = _effective(api, org["viewer"], org["web"])
    assert eff["data_collection"]["chunks"] == ["feature_flags", "data_collection", "telemetry_pack"]
    chunks = api.get(f"/api/policies/{dc['id']}/versions/2/chunks", headers=auth(org["viewer"])).json()["chunks"]
    assert set(chunks) == {"feature_flags", "data_collection", "telemetry_pack"}
    # an agent that does not announce telemetry_pack never receives it, and the API says so
    report_status(gw, org["web"], kinds="feature_flags,data_collection,antimalware,allowlists,isolation_exceptions")
    _compile(org["web"])
    assert _chunk(org["web"], "telemetry_pack") is None
    view = api.get(f"/api/devices/{org['web']['device_id']}/effective-policies", headers=auth(org["viewer"])).json()
    # W3.7 kinds too, and the agent update schedule (Onda 4)
    # and the self-protection section (Onda 4 round 2), and the RansomGuard (agent contract ransomguard.md), and the
    # behavioural engine in shadow mode (agent contract comportamental.md), and the control policies
    # (docs/features/politicas-de-controle.md)
    assert view["not_announced"] == [
        "av_blocklist",
        "av_reputation",
        "behavior",
        "device_control",
        "disk_encryption",
        "firewall_rules",
        "network_block",
        "ransomguard",
        "self_protection",
        "telemetry_pack",
        "updating",
    ]


def test_a_version_saved_with_former_query_names_stores_the_current_ones(api, org):
    """An export or API client from before the agent renamed 14 queries: the setting reaches the current query."""
    dc = _create(api, org["a1"], "data_collection")
    former = {"mode": "custom", "overrides": {"arp_cache": {"enabled": False}, "listening_ports": {"interval": 120}}}
    v = _version(api, org["a1"], dc["id"], {"scheduled_queries": former})
    assert v["content"]["scheduled_queries"]["overrides"] == {
        "net_arp_neighbors": {"enabled": False},
        "net_tcp_listeners_non_loopback": {"interval": 120},
    }
    both = {"mode": "custom", "overrides": {"arp_cache": {"enabled": False}, "net_arp_neighbors": {"enabled": True}}}
    r = api.post(
        f"/api/policies/{dc['id']}/versions",
        json={"content": {"scheduled_queries": both}, "note": "x"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 400 and "same query" in r.text, r.text


def test_only_announced_kinds_are_compiled(api, gw, org):
    api.get("/api/policies", headers=auth(org["a1"]))  # base policies exist
    report_status(gw, org["web"], kinds="sensor_rules,feature_flags")  # old agent
    assert [c["kind"] for c in _manifest(org["web"]).chunks] == ["feature_flags"]
    report_status(gw, org["web"])  # upgraded agent announces every kind: compiled on the status report
    assert len(_manifest(org["web"]).chunks) == 5


def test_the_agent_update_schedule_reaches_only_agents_that_announce_it(api, gw, org):
    """Agent contract §11 (Onda 4): the threat protection policy's "Atualização do agente" section becomes
    the ``updating`` chunk, sent only to agents that announce it; the base policy says ``auto``."""
    api.get("/api/policies", headers=auth(org["a1"]))  # base policies exist
    report_status(gw, org["db"], kinds=ALL_KINDS + ",updating")
    assert _chunk(org["db"], "updating") == {
        "schema": 1,
        "product": {"mode": "auto", "days": ["sun", "mon", "tue", "wed", "thu", "fri", "sat"], "time": "03:00"},
    }
    tp = _create(api, org["a1"], "threat_protection")
    schedule = {"updating": {"product": {"mode": "scheduled", "days": ["sat"], "time": "04:30"}}}
    _version(api, org["a1"], tp["id"], schedule)
    published = _publish(api, org["a1"], tp["id"], 2)
    assert published.status_code == 200 and published.json()["approval_required"] is False  # not a risky setting
    _targets(api, org["a1"], tp["id"], [{"type": "group", "value": "web"}])
    assert _chunk(org["web"], "updating") is None  # an agent before Onda 4 (ALL_KINDS) never receives it
    report_status(gw, org["web"], kinds=ALL_KINDS + ",updating")
    assert _chunk(org["web"], "updating") == {
        "schema": 1,
        "product": {"mode": "scheduled", "days": ["sat"], "time": "04:30"},
    }
    paused = _version(api, org["a1"], tp["id"], {"updating": {"product": {"mode": "paused"}}})
    assert paused["content"]["updating"]["product"]["mode"] == "paused"
    assert T.deviations("threat_protection", paused["content"]) == 1  # "não recomendado"
    types = api.get("/api/policy-types", headers=auth(org["viewer"])).json()["types"]
    section = next(s for t in types if t["type"] == "threat_protection" for s in t["sections"] if s["id"] == "updating")
    assert [f["path"][-1] for f in section["fields"]] == ["mode", "days", "time"]
    assert section["fields"][0]["recommended"] == "auto" and section["fields"][0]["advisory"] is True
    bad = api.post(
        f"/api/policies/{tp['id']}/versions",
        json={"content": {"updating": {"product": {"mode": "scheduled", "days": []}}}, "note": "x"},
        headers=auth(org["a1"]),
    )
    assert bad.status_code == 400, bad.text


def test_a_host_without_a_sensor_still_gets_every_other_setting(api, gw, org):
    """agentd defers the whole manifest while the eBPF sensor cannot acknowledge feature_flags: a host
    with no sensor configured gets every other chunk, and the flags once a sensor shows up."""
    api.get("/api/policies", headers=auth(org["a1"]))
    report_status(gw, org["web"], sensor=False)
    kinds = [c["kind"] for c in _manifest(org["web"]).chunks]
    assert "feature_flags" not in kinds and len(kinds) == 4
    view = api.get(f"/api/devices/{org['web']['device_id']}/effective-policies", headers=auth(org["a1"])).json()
    assert view["withheld"] == [{"kind": "feature_flags", "reason": "sensor_not_configured"}]
    report_status(gw, org["web"], sensor=True)  # the sensor is configured now: recompiled on the report
    assert "feature_flags" in [c["kind"] for c in _manifest(org["web"]).chunks]


def test_recompile_is_idempotent(api, gw, org):
    api.get("/api/policies", headers=auth(org["a1"]))
    _compile(org["db"])
    first = _manifest(org["db"]).desired_hash
    _compile(org["db"])
    assert _manifest(org["db"]).desired_hash == first
    api.patch(f"/api/devices/{org['web']['device_id']}", json={"group": "db"}, headers=auth(org["a1"]))
    assert _manifest(org["web"]).desired_hash == first  # same effective policies, same chunks


# ------------------------------------------------------------------------------ validation


def test_invalid_content_and_requests_are_refused(api, org):
    p = _create(api, org["a1"], "exclusions")
    cases = [
        ({"allowlists": {"onaccess_path_exclusions": ["/"]}}, "blind"),
        ({"allowlists": {"sha256_allow": ["xyz"]}}, "SHA-256"),
        ({"flags": {}}, "accepts only"),
    ]
    h = auth(org["a1"])
    for content, reason in cases:
        r = api.post(f"/api/policies/{p['id']}/versions", json={"content": content, "note": "x"}, headers=h)
        assert r.status_code == 400 and reason in r.json()["error"]["message"], r.text
    dc = _create(api, org["a1"], "data_collection")
    bad_sql = {"scheduled_queries": {"mode": "custom", "custom": [_custom("x", sql="DELETE FROM users")]}}
    r = api.post(f"/api/policies/{dc['id']}/versions", json={"content": bad_sql, "note": "x"}, headers=h)
    assert r.status_code == 400 and "SELECT" in r.json()["error"]["message"]
    assert api.post(f"/api/policies/{p['id']}/versions", json={"content": {}, "note": ""}, headers=h).status_code == 400
    assert api.post("/api/policies", json={"name": "x", "type": "feature_flags"}, headers=h).status_code == 400
    assert api.post("/api/policies", json={"name": "\x07", "type": "exclusions"}, headers=h).status_code == 400
    assert api.post("/api/policies", json={"name": p["name"], "type": "exclusions"}, headers=h).status_code == 409
    other_type = _create(api, org["a1"], "isolation")
    body = {"name": "c", "type": "exclusions", "clone_from": other_type["id"]}
    assert api.post("/api/policies", json=body, headers=h).status_code == 400
    clone = _create(api, org["a1"], "exclusions", "clone", clone_from=p["id"])
    assert clone["versions"][0]["note"].startswith("Cópia de")
    assert clone["versions"][0]["content"] == T.recommended("exclusions")
    assert _order(api, org["a1"], "exclusions", [p["id"]]).status_code == 400  # not every policy
    assert _order(api, org["a1"], "exclusions", [p["id"], p["id"], clone["id"]]).status_code == 400  # repeated


# ------------------------------------------------------------------------------ one administrator (default)


def test_one_administrator_publishes_a_risky_change_with_the_diff_in_the_audit_trail(api, gw, org):
    """By default the administrator who edits publishes, risky changes included. Who, when and the
    field diff (with the risky paths) go to the audit trail; the version history keeps the rollback."""
    assert api.get("/api/policy-settings", headers=auth(org["viewer"])).json()["require_second_approval"] is False
    p = _create(api, org["a1"], "threat_protection")
    assert _publish(api, org["a1"], p["id"]).status_code == 200
    v = _version(
        api, org["a1"], p["id"], {"flags": {**T.recommended("threat_protection")["flags"], "onaccess.block": False}}
    )
    assert [c["path"] for c in v["risky_changes"]] == [["flags", "onaccess.block"]]
    r = _publish(api, org["a1"], p["id"], 2)
    assert r.status_code == 200 and r.json()["approval_required"] is False and r.json()["state"] == "published"
    assert r.json()["publish_requested_by"]["id"] == r.json()["created_by"]["id"] and r.json()["approved_by"] is None
    detail = api.get(f"/api/policies/{p['id']}", headers=auth(org["viewer"])).json()
    assert detail["published_version"] == 2 and detail["updated_by"]["id"] == r.json()["created_by"]["id"]
    with session_scope() as db:
        event = db.execute(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == org["tenant"], AuditEvent.action == "policy.publish")
            .order_by(AuditEvent.id.desc())
            .limit(1)
        ).scalar_one()
        assert event.detail["risky_changes"] == ["flags.onaccess.block"]
        assert {"path": "flags.onaccess.block", "before": True, "after": False} in event.detail["diff"]
        assert event.detail["rollback"] is False
    # rollback: publishing the superseded version 1 again, by the same administrator
    r = _publish(api, org["a1"], p["id"], 1)
    assert r.status_code == 200 and r.json()["state"] == "published" and r.json()["approval_required"] is False


def test_second_administrator_setting_is_off_by_default_audited_and_admin_only(api, org):
    view = api.get("/api/policy-settings", headers=auth(org["viewer"])).json()
    assert view == {
        "require_second_approval": False,
        "automation_paused": False,
        "updated_by": None,
        "updated_at": None,
    }
    for role in ("viewer", "responder"):
        r = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org[role]))
        assert r.status_code == 403
    on = _second_approval(api, org["a1"], True)
    assert on["updated_by"]["id"] and on["updated_at"]
    _second_approval(api, org["a1"], True)  # no change: no second audit event
    _second_approval(api, org["a2"], False)
    assert _audit_actions(org["tenant"]).count("policy.settings") == 2
    other = make_tenant()
    _, outsider = make_user(other, "admin")
    assert (
        api.get("/api/policy-settings", headers=auth(login(api, outsider))).json()["require_second_approval"] is False
    )


def test_a_version_left_waiting_is_published_by_one_administrator_once_approval_is_off(api, org):
    _second_approval(api, org["a1"], True)
    p = _pending_version(api, org, "a1", "a1")
    _second_approval(api, org["a1"], False)
    r = _publish(api, org["a1"], p["id"], 2)
    assert r.status_code == 200 and r.json()["state"] == "published"


# ------------------------------------------------------------------------------ optional four eyes (R4-02)


def test_risky_publish_needs_an_approver_independent_of_author_and_publisher(api, org):
    """R4-02 PV-1: a1 writes a risky version, a2 asks to publish it; neither may approve, a3 can."""
    _second_approval(api, org["a3"])
    p = _create(api, org["a1"], "threat_protection")
    v = _version(api, org["a1"], p["id"], {"flags": {"onaccess.block": False}})
    assert v["risky_changes"][0]["path"] == ["flags", "onaccess.block"]
    r = _publish(api, org["a2"], p["id"], 2)
    assert r.status_code == 200 and r.json()["approval_required"] is True and r.json()["state"] == "pending_approval"
    assert r.json()["publish_requested_by"]["id"] != r.json()["created_by"]["id"]
    for token in (org["a2"], org["a1"]):  # publisher, author
        r = _approve(api, token, p["id"], 2)
        assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    assert _publish(api, org["a1"], p["id"], 1).status_code == 409  # one pending version at a time
    r = _approve(api, org["a3"], p["id"], 2)
    assert r.status_code == 200 and r.json()["state"] == "published" and r.json()["approved_by"]["id"]
    actions = _audit_actions(org["tenant"])
    assert "policy.publish_requested" in actions and "policy.publish_approved" in actions


def test_the_author_who_publishes_cannot_approve_alone(api, org):
    _second_approval(api, org["a3"])
    p = _create(api, org["a1"], "exclusions")
    _version(api, org["a1"], p["id"], {"allowlists": {"path_allow": ["/opt/app/bin/tool"]}})
    assert _publish(api, org["a1"], p["id"], 2).json()["approval_required"] is True
    assert _approve(api, org["a1"], p["id"], 2).status_code == 403
    assert _approve(api, org["a2"], p["id"], 2).status_code == 200


def test_a_rejected_version_cannot_be_republished_as_is(api, org):
    """R4-02 PV-2: after a rejection the same version never comes back; a new version needs approval again."""
    _second_approval(api, org["a3"])
    p = _create(api, org["a1"], "threat_protection")
    _version(api, org["a1"], p["id"], {"flags": {"response.kill_enabled": False}})
    _publish(api, org["a1"], p["id"], 2)
    r = api.post(
        f"/api/policies/{p['id']}/versions/2/reject", json={"reason": "sem justificativa"}, headers=auth(org["a2"])
    )
    assert r.status_code == 200 and r.json()["state"] == "rejected" and r.json()["reject_reason"] == "sem justificativa"
    assert r.json()["rejected_by"]["id"]
    for token in (org["a1"], org["a3"]):
        r = _publish(api, token, p["id"], 2)
        assert r.status_code == 409 and r.json()["error"]["code"] == "rejected_version"
    assert _approve(api, org["a3"], p["id"], 2).status_code == 409
    _version(api, org["a1"], p["id"], {"flags": {"response.kill_enabled": False}}, "de novo")
    assert _publish(api, org["a1"], p["id"], 3).json()["approval_required"] is True  # still four eyes
    assert _approve(api, org["a1"], p["id"], 3).status_code == 403


def test_safe_changes_publish_directly_and_rollback_of_a_risky_change_needs_approval(api, org):
    _second_approval(api, org["a3"])
    p = _create(api, org["a1"], "threat_protection")
    r = _publish(api, org["a1"], p["id"])
    assert r.json()["approval_required"] is False and r.json()["state"] == "published"  # = base values
    _version(api, org["a1"], p["id"], {"flags": {"onaccess.block": False}})
    _publish(api, org["a1"], p["id"], 2)
    _approve(api, org["a2"], p["id"], 2)
    r = _publish(api, org["a1"], p["id"], 1)  # back to blocking: a risky change again
    assert r.json()["approval_required"] is True and r.json()["state"] == "pending_approval"


def _pending_version(api, org, author: str, requester: str) -> dict:
    p = _create(api, org[author], "threat_protection")
    _version(api, org[author], p["id"], {"flags": {"onaccess.block": False}})
    assert _publish(api, org[requester], p["id"], 2).json()["approval_required"] is True
    return p


def _set_version(policy_id: str, number: int, **values) -> None:
    with session_scope() as db:
        v = db.execute(
            select(PolicyVersion).where(
                PolicyVersion.policy_id == uuid.UUID(policy_id), PolicyVersion.version == number
            )
        ).scalar_one()
        for k, value in values.items():
            setattr(v, k, value)


@pytest.mark.parametrize("deleted", ["created_by", "publish_requested_by"])
def test_a_version_whose_author_or_requester_was_deleted_cannot_be_approved(api, org, deleted):
    """Deleting an account sets its references to NULL: an approver cannot be shown independent of nobody,
    so the request cannot be approved (it used to pass for anyone). Rejecting it still works."""
    _second_approval(api, org["a3"])
    p = _pending_version(api, org, "a1", "a2")
    _set_version(p["id"], 2, **{deleted: None})
    for token in ("a3", "a2"):
        r = _approve(api, org[token], p["id"], 2)
        assert r.status_code == 409 and r.json()["error"]["code"] == "author_unknown", r.text
    assert _approve(api, org["a1"], p["id"], 2).status_code in (403, 409)  # never approved
    r = api.post(f"/api/policies/{p['id']}/versions/2/reject", json={"reason": "orphan"}, headers=auth(org["a3"]))
    assert r.status_code == 200 and r.json()["state"] == "rejected"


def test_a_base_version_written_by_the_platform_can_still_be_approved(api, org):
    """Version 1 of a base policy has no author account (the platform wrote it): republishing it is a
    risky change after protections were turned off, and the publication requester is what four eyes
    checks then."""
    _second_approval(api, org["a3"])
    items = api.get("/api/policies", headers=auth(org["a1"])).json()["items"]
    base = next(p for p in items if p["is_base"] and p["type"] == "threat_protection" and p["device_type"] == "server")
    _version(api, org["a1"], base["id"], {"flags": {"onaccess.block": False}})
    assert _publish(api, org["a1"], base["id"], 2).json()["approval_required"] is True
    assert _approve(api, org["a2"], base["id"], 2).status_code == 200
    r = _publish(api, org["a1"], base["id"], 1)  # back to the recommended values: risky again
    assert r.json()["approval_required"] is True and r.json()["created_by"] is None
    assert _approve(api, org["a1"], base["id"], 1).status_code == 403  # still not the requester
    r = _approve(api, org["a2"], base["id"], 1)
    assert r.status_code == 200 and r.json()["state"] == "published", r.text


# ------------------------------------------------------------------------------ authz and tenant isolation


def test_only_admins_change_policies(api, org):
    p = _create(api, org["a1"], "exclusions")
    _version(api, org["a1"], p["id"], {"allowlists": {"path_allow": ["/opt/x/y"]}})
    _publish(api, org["a1"], p["id"], 2)
    for role in ("viewer", "responder"):
        h = auth(org[role])
        assert api.get("/api/policies", headers=h).status_code == 200
        assert api.get(f"/api/policies/{p['id']}", headers=h).status_code == 200
        assert api.get(f"/api/devices/{org['web']['device_id']}/effective-policies", headers=h).status_code == 200
        for method, path, body in [
            ("post", "/api/policies", {"name": "n", "type": "exclusions"}),
            ("patch", f"/api/policies/{p['id']}", {"enabled": False}),
            ("post", f"/api/policies/{p['id']}/versions", {"content": {}, "note": "x"}),
            ("post", f"/api/policies/{p['id']}/versions/1/publish", None),
            ("post", f"/api/policies/{p['id']}/versions/2/approve", None),
            ("post", f"/api/policies/{p['id']}/versions/2/reject", None),
            ("put", f"/api/policies/{p['id']}/targets", {"targets": []}),
            ("post", "/api/policies/order", {"type": "exclusions", "policy_ids": [p["id"]]}),
            ("post", f"/api/policies/{p['id']}/archive", None),
        ]:
            call = getattr(api, method)
            r = call(path, json=body, headers=h) if body is not None else call(path, headers=h)
            assert r.status_code == 403, (role, method, path, r.status_code)


def test_policies_are_tenant_scoped(api, gw, org):
    p = _create(api, org["a1"], "data_collection")
    other = make_tenant()
    _, outsider = make_user(other, "admin")
    t = login(api, outsider)
    h = auth(t)
    assert all(x["id"] != p["id"] for x in api.get("/api/policies", headers=h).json()["items"])
    assert api.get(f"/api/policies/{p['id']}", headers=h).status_code == 404
    assert api.patch(f"/api/policies/{p['id']}", json={"name": "z"}, headers=h).status_code == 404
    assert api.post(f"/api/policies/{p['id']}/versions/1/publish", headers=h).status_code == 404
    assert (
        api.post(f"/api/policies/{p['id']}/versions", json={"content": {}, "note": "x"}, headers=h).status_code == 404
    )
    assert api.get(f"/api/policies/{p['id']}/versions/1/chunks", headers=h).status_code == 404
    assert _targets(api, t, p["id"], [{"type": "all"}]).status_code == 404
    assert api.post(f"/api/policies/{p['id']}/archive", headers=h).status_code == 404
    assert _order(api, t, "data_collection", [p["id"]]).status_code == 400  # not one of this tenant's policies
    assert api.get(f"/api/devices/{org['web']['device_id']}/effective-policies", headers=h).status_code == 404
    mine = _create(api, t, "data_collection")
    assert _targets(api, t, mine["id"], [{"type": "device", "value": org["web"]["device_id"]}]).status_code == 404
    body = {"name": "c", "type": "data_collection", "clone_from": p["id"]}
    assert api.post("/api/policies", json=body, headers=h).status_code == 404
    # each tenant has its own base policies
    theirs = {x["id"] for x in api.get("/api/policies", headers=h).json()["items"] if x["is_base"]}
    ours = {x["id"] for x in api.get("/api/policies", headers=auth(org["a1"])).json()["items"] if x["is_base"]}
    assert len(theirs) == len(ours) == len(BASE_PAIRS) and not theirs & ours


def test_every_change_is_audited(api, org):
    _second_approval(api, org["a3"])
    p = _create(api, org["a1"], "exclusions")
    api.patch(f"/api/policies/{p['id']}", json={"description": "d", "enabled": False}, headers=auth(org["a1"]))
    _version(api, org["a1"], p["id"], {"allowlists": {"path_allow": ["/opt/a/b"]}})
    _publish(api, org["a1"], p["id"], 2)
    api.post(f"/api/policies/{p['id']}/versions/2/reject", headers=auth(org["a2"]))
    _targets(api, org["a1"], p["id"], [{"type": "all"}])
    _order(api, org["a1"], "exclusions", [p["id"]])
    api.post(f"/api/policies/{p['id']}/archive", headers=auth(org["a1"]))
    actions = _audit_actions(org["tenant"])
    for action in (
        "policy.create",
        "policy.update",
        "policy.version_create",
        "policy.publish_requested",
        "policy.publish_rejected",
        "policy.targets",
        "policy.order",
        "policy.archive",
        "policy.settings",
    ):
        assert action in actions, action


# ------------------------------------------------------------------------------ gateway delivery


def _plant_signed(device: dict, content: bytes, kind: str = "data_collection") -> tuple[str, str]:
    """Simulate the signer's output (delivery logic only; signatures are tested elsewhere)."""
    digest = hashlib.sha256(content).hexdigest()
    rev = f"7-{digest[:12]}"
    doc = {
        "rev": rev,
        "manifest": {
            "rev": rev,
            "seq": 7,
            "device_id": device["device_id"],
            "not_before": 1,
            "not_after": 2,
            "chunks": [{"name": "c.json", "sha256": digest, "size": len(content), "kind": kind}],
        },
        "signature": {"key_id": "k", "sig": "0" * 128},
    }
    with session_scope() as db:
        if db.get(PolicyChunk, digest) is None:
            db.add(PolicyChunk(sha256=digest, kind=kind, size=len(content), content=content))
        row = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        if row is None:
            row = DevicePolicy(
                device_id=uuid.UUID(device["device_id"]),
                tenant_id=uuid.UUID(device["tenant_id"]),
                desired_hash="x" * 64,
            )
            db.add(row)
        row.status, row.rev, row.document = "signed", rev, doc
        row.chunks = [{"kind": kind, "name": "c.json", "sha256": digest, "size": len(content)}]
    return rev, digest


def _hdr(device: dict, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {device['session_bearer']}", **extra}


def test_policy_delivery_same_200_304(api, gw, org):
    url = f"/devices/{org['web']['device_id']}/policy"
    assert gw.get(url, headers=_hdr(org["web"])).json() == {"res": "Same"}  # nothing signed yet
    rev, _ = _plant_signed(org["web"], b'{"v":1}')
    r = gw.get(url, headers=_hdr(org["web"]))
    assert r.status_code == 200 and r.json()["manifest"]["rev"] == rev and r.headers["ETag"] == f'"{rev}"'
    assert gw.get(url, headers=_hdr(org["web"], **{"If-None-Match": f'"{rev}"'})).status_code == 304
    assert gw.get(f"{url}?rev={rev}", headers=_hdr(org["web"])).status_code == 304
    assert gw.get(url).status_code == 401
    view = api.get(f"/api/devices/{org['web']['device_id']}/policy", headers=auth(org["viewer"])).json()
    assert view["desired"]["rev"] == rev and view["in_sync"] is False


def test_chunks_are_private_to_the_device_and_support_ranges(gw, org):
    content = json.dumps({"v": 1, "tables": {}}).encode()
    _, digest = _plant_signed(org["web"], content)
    url = f"/policy/chunks/{digest}"
    full = gw.get(url, headers=_hdr(org["web"]))
    assert full.status_code == 200 and full.content == content
    part = gw.get(url, headers=_hdr(org["web"], Range="bytes=2-5"))
    assert part.status_code == 206 and part.content == content[2:6]
    assert part.headers["Content-Range"] == f"bytes 2-5/{len(content)}"
    assert gw.get(url, headers=_hdr(org["web"], Range=f"bytes={len(content)}-")).status_code == 416
    assert gw.get(url, headers=_hdr(org["db"])).status_code == 404  # not in that device's manifest
    assert gw.get(url).status_code == 401
    assert gw.get("/policy/chunks/../../etc/passwd", headers=_hdr(org["web"])).status_code == 404


# ------------------------------------------------------------------------------ Windows: received, not imposed


def _policy_status(gw, device: dict, rev: str, extra: str = "", os_name: str = "Ubuntu 24.04") -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="t" softwareVersion="3.0.0"/>'
        f"<operatingSystem>{os_name}</operatingSystem>"
        f"<deviceId>{device['device_id']}</deviceId><tenantId>{device['tenant_id']}</tenantId>"
        f'<policy revApplied="{rev}" revAvailable="{rev}" lastCheck="1792384592" hasError="false" rollbacks="0" '
        f'chunkKinds="data_collection"{extra}/></cs:computerStatus>'
    )
    r = gw.post(f"/devices/{device['device_id']}/status", content=xml, headers=_hdr(device))
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(
    ("os_name", "extra", "state", "not_enforced", "health_code"),
    [
        # The Windows agent verifies and persists the policy but imposes nothing yet (enforcedKinds="").
        (
            "windows",
            ' enforcedKinds="" storedKinds="data_collection"',
            "received_not_enforced",
            ["data_collection"],
            "policy_not_enforced",
        ),
        # An older Windows build that does not say: imposes nothing either (revApplied = stored, not imposed).
        ("windows", "", "received_not_enforced", ["data_collection"], "policy_not_enforced"),
        # A kind it does impose.
        ("windows", ' enforcedKinds="data_collection" storedKinds="data_collection"', "in_sync", [], "policy_applied"),
        # Covers only part of the policy.
        (
            "windows",
            ' enforcedKinds="feature_flags" storedKinds="data_collection,feature_flags"',
            "received_not_enforced",
            ["data_collection"],
            "policy_not_enforced",
        ),
        # Linux (agentd) never sends the attributes: unchanged.
        ("linux", "", "in_sync", [], "policy_applied"),
    ],
)
def test_a_policy_the_agent_does_not_impose_is_never_in_sync(api, gw, os_name, extra, state, not_enforced, health_code):
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    token = login(api, viewer)
    device = enroll(gw, make_enrollment_token(tenant), os=os_name)
    os_label = "Windows 11 IoT Enterprise LTSC" if os_name == "windows" else "Ubuntu 24.04"
    _policy_status(gw, device, "", extra, os_label)  # announces its kinds (the platform compiles a manifest)
    rev, _ = _plant_signed(device, b'{"v":1,"tables":{}}')  # ... that the signer signed
    _policy_status(gw, device, rev, extra, os_label)
    base = f"/api/devices/{device['device_id']}"
    eff = api.get(f"{base}/effective-policies", headers=auth(token)).json()
    pol = api.get(f"{base}/policy", headers=auth(token)).json()
    for view in (eff, pol):
        assert view["sync_state"] == state and view["in_sync"] is (state == "in_sync")
        if os_name == "linux":
            assert view["enforcement"] is None
        else:
            assert view["enforcement"]["not_enforced"] == not_enforced
    if state != "in_sync":
        assert all(t["in_sync"] is False for t in eff["types"] if "data_collection" in t["chunks"])
    detail = api.get(base, headers=auth(token)).json()
    check = {c["key"]: c for c in detail["health"]["checks"]}["policy"]
    assert check["codes"] == [health_code]
    assert check["state"] == ("off" if health_code == "policy_not_enforced" else "ok")  # informative, never degrades
    assert "policy_not_enforced" not in detail["health"]["reasons"]


def test_a_signed_revision_not_yet_reported_is_still_pending_on_windows(api, gw):
    tenant = make_tenant()
    token = login(api, make_user(tenant, "viewer")[1])
    device = enroll(gw, make_enrollment_token(tenant), os="windows")
    _policy_status(gw, device, "6-old", ' enforcedKinds="" storedKinds=""', "Windows Server 2022")
    _plant_signed(device, b'{"v":1,"tables":{}}')
    view = api.get(f"/api/devices/{device['device_id']}/effective-policies", headers=auth(token)).json()
    assert (view["sync_state"], view["in_sync"], view["enforcement"]["not_enforced"]) == ("pending", False, [])


def test_windows_auto_quarantine_is_on_by_default_without_rewriting_legacy_flags():
    from openedr.policy import types as policy_types

    default = policy_types.recommended("threat_protection")
    assert default["flags"]["windows.quarantine.auto"] is True  # secure default (0042): recoverable vault
    legacy = {**default, "flags": {k: v for k, v in default["flags"].items() if k != "windows.quarantine.auto"}}
    assert policy_types.normalise_content("threat_protection", legacy) == legacy
    enabled = {**default, "flags": {**default["flags"], "windows.quarantine.auto": True}}
    assert policy_types.normalise_content("threat_protection", enabled)["flags"]["windows.quarantine.auto"] is True
    assert any(
        c["path"] == ["flags", "windows.quarantine.auto"]
        for c in policy_types.risky_changes("threat_protection", legacy, enabled)
    )


def test_amsi_is_on_and_blocking_by_default_and_legacy_versions_keep_the_agent_default():
    """``amsi.enabled``/``amsi.block`` default (and recommend) true, like the reference. A version stored before
    the flags existed normalises to itself (no spurious diff): the compiled chunk omits them and the Windows
    agent applies its own default, enabled and blocking. Turning either off reduces protection: risky."""
    from openedr.policy import schemas
    from openedr.policy import types as policy_types

    assert {"amsi.enabled", "amsi.block"} <= set(policy_types.TYPE_FLAGS["threat_protection"])
    assert {"amsi.enabled", "amsi.block"} <= set(schemas.KNOWN_FLAGS)
    default = policy_types.recommended("threat_protection")
    assert default["flags"]["amsi.enabled"] is True and default["flags"]["amsi.block"] is True
    assert policy_types.normalise_content("threat_protection", default) == default
    legacy = {
        **default,
        "flags": {k: v for k, v in default["flags"].items() if k not in ("amsi.enabled", "amsi.block")},
    }
    once = policy_types.normalise_content("threat_protection", legacy)
    assert once == legacy and policy_types.normalise_content("threat_protection", once) == once
    report_only = {**default, "flags": {**default["flags"], "amsi.block": False}}
    normalised = policy_types.normalise_content("threat_protection", report_only)
    assert normalised["flags"]["amsi.block"] is False and normalised["flags"]["amsi.enabled"] is True
    off = {**default, "flags": {**default["flags"], "amsi.enabled": False}}
    for after, path in ((report_only, "amsi.block"), (off, "amsi.enabled")):
        assert any(
            c["path"] == ["flags", path] for c in policy_types.risky_changes("threat_protection", default, after)
        )
        changes = policy_types.risky_changes("threat_protection", legacy, after)  # absent = the agent default
        assert [c["path"] for c in changes] == [["flags", path]] and changes[0]["before"] is True
    # Making the agent default explicit (absent -> true) changes nothing and needs no second approval.
    assert policy_types.risky_changes("threat_protection", legacy, default) == []
    with pytest.raises(policy_types.PolicyContentError):
        policy_types.normalise_content(
            "threat_protection", {**default, "flags": {**default["flags"], "amsi.block": "no"}}
        )
    with pytest.raises(policy_types.PolicyContentError):  # not a data collection setting
        policy_types.normalise_content("data_collection", {"flags": {"amsi.enabled": True}})
    fields = {tuple(f["path"]): f for f in policy_types.fields("threat_protection")}
    assert fields[("flags", "amsi.enabled")]["label"] == "Windows: analisar scripts pelo AMSI"
    assert fields[("flags", "amsi.block")]["depends_on"] == {"path": ["flags", "amsi.enabled"], "value": True}


def test_prevention_acceptance_keeps_existing_prevention_and_can_be_declined():
    """Agents from 2026-11-01 block, kill, terminate and auto-isolate only with ``prevention.opt_in`` in the same
    signed chunk. The recommended policy carries it; a version stored before the flag existed normalises to
    itself and still compiles with the acceptance (nothing weakens on upgrade); an explicit false ships false
    (detection mode); turning it off is a risky change."""
    from openedr.policy import schemas
    from openedr.policy import types as policy_types

    key = policy_types.PREVENTION_OPT_IN
    assert key == "prevention.opt_in" and key in schemas.KNOWN_FLAGS
    assert key in policy_types.TYPE_FLAGS["threat_protection"]
    default = policy_types.recommended("threat_protection")
    assert default["flags"][key] is True and default["flags"]["onaccess.block"] is True
    assert policy_types.chunks_for("threat_protection", default)["feature_flags"][key] is True
    legacy = {**default, "flags": {k: v for k, v in default["flags"].items() if k != key}}
    once = policy_types.normalise_content("threat_protection", legacy)
    assert once == legacy and policy_types.normalise_content("threat_protection", once) == once
    compiled = policy_types.chunks_for("threat_protection", once)["feature_flags"]
    assert compiled[key] is True and compiled["onaccess.block"] is True
    assert policy_types.risky_changes("threat_protection", legacy, default) == []  # absent -> true is the same
    declined = {**default, "flags": {**default["flags"], key: False}}
    normalised = policy_types.normalise_content("threat_protection", declined)
    assert normalised["flags"][key] is False
    assert policy_types.chunks_for("threat_protection", normalised)["feature_flags"][key] is False
    for before in (default, legacy):
        changes = policy_types.risky_changes("threat_protection", before, declined)
        assert [c["path"] for c in changes] == [["flags", key]]
    with pytest.raises(policy_types.PolicyContentError):
        policy_types.normalise_content("threat_protection", {**default, "flags": {**default["flags"], key: "yes"}})
    with pytest.raises(policy_types.PolicyContentError):  # not a data collection setting
        policy_types.normalise_content("data_collection", {"flags": {key: True}})
    field = {tuple(f["path"]): f for f in policy_types.fields("threat_protection")}[("flags", key)]
    assert field["risky"] is True and field["absent"] is True


def test_windows_scan_exclusions_reach_only_windows_agents(api, gw, org):
    """The Windows on-demand exclusions are a risky (blind-spot) setting compiled into their own chunk, and only
    for a Windows agent that announces it; the Linux antimalware chunk never carries them."""
    api.get("/api/policies", headers=auth(org["a1"]))  # base policies exist
    with session_scope() as db:
        windows = db.get(Device, uuid.UUID(org["web"]["device_id"]))
        windows.os, windows.is_server = "windows", True  # a Windows server: the server policies apply
    report_status(gw, org["web"], kinds=ALL_KINDS + ",windows_scan_exclusions")
    report_status(gw, org["db"], kinds=ALL_KINDS + ",windows_scan_exclusions")  # a Linux agent claiming it
    assert _chunk(org["web"], "windows_scan_exclusions") == {"v": 1, "on_demand": []}
    tp = _create(api, org["a1"], "threat_protection")
    bad = api.post(
        f"/api/policies/{tp['id']}/versions",
        json={"content": {"antimalware": {"windows_on_demand_exclusions": ["C:\\Win*\\System32\\"]}}, "note": "x"},
        headers=auth(org["a1"]),
    )
    assert bad.status_code == 400 and "protected" in bad.text
    v = _version(api, org["a1"], tp["id"], {"antimalware": {"windows_on_demand_exclusions": ["D:\\vm\\", "*.vhdx"]}})
    assert [c["path"] for c in v["risky_changes"]] == [["antimalware", "windows_on_demand_exclusions"]]
    assert _publish(api, org["a1"], tp["id"], 2).json()["approval_required"] is False
    _targets(api, org["a1"], tp["id"], [{"type": "all"}])
    assert _chunk(org["web"], "windows_scan_exclusions") == {"v": 1, "on_demand": ["D:\\vm\\", "*.vhdx"]}
    assert "windows_on_demand_exclusions" not in _chunk(org["web"], "antimalware")
    assert _chunk(org["db"], "windows_scan_exclusions") is None
    assert "windows_on_demand_exclusions" not in _chunk(org["db"], "antimalware")


def test_each_os_receives_only_its_own_telemetry_pack(api, gw, org):
    """The Linux agent schedules every entry of a telemetry_pack whatever its platform and refuses the whole policy
    when one SQL fails on its engine (the Windows agent likewise with its schema): a device only ever gets the pack
    built for its OS, and none in agent_default mode."""
    api.get("/api/policies", headers=auth(org["a1"]))  # base policies exist
    with session_scope() as db:
        windows = db.get(Device, uuid.UUID(org["web"]["device_id"]))
        windows.os, windows.is_server = "windows", True  # a Windows server: the server policies apply
    report_status(gw, org["web"])
    report_status(gw, org["db"])
    assert _chunk(org["web"], "telemetry_pack") is None and _chunk(org["db"], "telemetry_pack") is None
    dc = _create(api, org["a1"], "data_collection")
    queries = {
        "mode": "custom",
        "overrides": {"net_arp_neighbors": {"enabled": False}, "windows_services": {"interval": 120}},
        "custom": [_custom("lin_q"), _win_custom("win_q")],
    }
    v = _version(api, org["a1"], dc["id"], {"scheduled_queries": queries})
    assert v["content"]["scheduled_queries"]["custom"] == [_custom("lin_q"), _win_custom("win_q")]
    assert _publish(api, org["a1"], dc["id"], 2).json()["approval_required"] is False
    _targets(api, org["a1"], dc["id"], [{"type": "all"}])
    source = f"openedr policy {dc['id']} v2"
    win = _chunk(org["web"], "telemetry_pack")
    # neither agent announces the renamed pack format: both get the name every agent reads
    assert win == pack.build_telemetry_pack(queries, source, "windows", pack.LEGACY_FORMAT)
    assert {q["name"] for q in win["queries"]} == set(pack.pack_queries("windows")) | {"win_q"}
    assert {q["platform"] for q in win["queries"]} == {"windows"}
    assert next(q for q in win["queries"] if q["name"] == "windows_services")["interval"] == 120
    lin = _chunk(org["db"], "telemetry_pack")
    # an agent that announces neither aiInstanceContainment nor aiGovernance: no query on the AI governance tables
    assert lin == pack.build_telemetry_pack(queries, source, "linux", pack.LEGACY_FORMAT, frozenset())
    gated = {n for n, q in pack.pack_queries().items() if pack.query_gates(q)}
    assert len(gated) == 5 and {q["name"] for q in lin["queries"]} == (set(pack.pack_queries()) - gated) | {"lin_q"}
    assert not any(q["platform"] == "windows" or q["name"].startswith("windows_") for q in lin["queries"])
    assert _effective(api, org["viewer"], org["web"])["data_collection"]["chunks"] == [
        "feature_flags",
        "data_collection",
        "telemetry_pack",
    ]
    # A Windows agent that does not announce the kind gets neither pack.
    report_status(gw, org["web"], kinds="feature_flags,data_collection,antimalware,allowlists,isolation_exceptions")
    _compile(org["web"])
    assert _chunk(org["web"], "telemetry_pack") is None
    report_status(gw, org["web"])
    assert _chunk(org["web"], "telemetry_pack") == win
    # Agents that announce the renamed pack format get it, each for its own OS.
    report_status(gw, org["web"], extra=PACK_FORMAT_ATTR)
    report_status(gw, org["db"], extra=PACK_FORMAT_ATTR)
    _compile(org["web"])
    _compile(org["db"])
    assert _chunk(org["web"], "telemetry_pack") == pack.build_telemetry_pack(queries, source, "windows")
    assert _chunk(org["web"], "telemetry_pack") == {**win, "format": "openedr-pack/1"}
    assert _chunk(org["db"], "telemetry_pack") == {**lin, "format": "openedr-pack/1"}
    # Back to the agents' own packs: nothing is sent to either OS.
    _version(api, org["a1"], dc["id"], {"scheduled_queries": {**queries, "mode": "agent_default"}})
    assert _publish(api, org["a1"], dc["id"], 3).json()["approval_required"] is False
    assert _chunk(org["web"], "telemetry_pack") is None and _chunk(org["db"], "telemetry_pack") is None


def test_both_pack_format_names_are_accepted_and_each_agent_gets_the_one_it_reads(tmp_path, monkeypatch):
    """The agent rename to OpenEDR introduces ``openedr-pack/1``: a pack in either name validates, a vendored
    default pack in either name is normalised to FORMAT, and the format sent follows what the agent announces
    (``<policy packFormat>``): agents built before the rename read only the old name."""
    import json as _json

    from openedr.policy import pack

    assert pack.FORMAT == "openedr-pack/1" and pack.ACCEPTED_FORMATS == (pack.FORMAT, pack.LEGACY_FORMAT)
    minimal = {"format": "openedr-pack/1", "name": "x", "source": "test", "decorators_note": None, "queries": []}
    pack.validate_pack_file(minimal)
    pack.validate_pack_file({**minimal, "format": pack.LEGACY_FORMAT})
    for bad in ("osquery", "openedr-pack/2", ""):
        with pytest.raises(ValueError):
            pack.validate_pack_file({**minimal, "format": bad})
    # the vendored packs are in the new name; an old-name one still loads and is normalised
    assert _json.loads(pack.PACK_PATH.read_text())["format"] == "openedr-pack/1"
    assert _json.loads(pack.WINDOWS_PACK_PATH.read_text())["format"] == "openedr-pack/1"
    # the format a device reads, from its last computerStatus
    assert pack.pack_format_for(None) == pack.LEGACY_FORMAT
    assert pack.pack_format_for({"policy": {"chunkKinds": "telemetry_pack"}}) == pack.LEGACY_FORMAT
    assert pack.pack_format_for({"policy": {"packFormat": "openedr-pack/1"}}) == pack.FORMAT
    assert pack.pack_format_for({"policy": {"packFormat": "openedr-pack/2"}}) == pack.LEGACY_FORMAT
    assert pack.pack_format_for({"policy": "x"}) == pack.LEGACY_FORMAT
    sq = {"mode": "custom", "overrides": {}, "custom": []}
    new, legacy = (pack.build_telemetry_pack(sq, "s", "linux", f) for f in (pack.FORMAT, pack.LEGACY_FORMAT))
    assert new == {**legacy, "format": "openedr-pack/1"} and legacy["format"] == pack.LEGACY_FORMAT
    with pytest.raises(ValueError):
        pack.build_telemetry_pack(sq, "s", "linux", "osquery")
    # last: a vendored pack in the old name loads, normalised (the cache is cleared before the patch is undone)
    old = tmp_path / "default.json"
    old.write_text(_json.dumps({**minimal, "format": pack.LEGACY_FORMAT}))
    monkeypatch.setitem(pack._PACK_PATHS, "linux", old)
    pack.default_pack.cache_clear()
    try:
        assert pack.default_pack("linux")["format"] == "openedr-pack/1"
    finally:
        pack.default_pack.cache_clear()
