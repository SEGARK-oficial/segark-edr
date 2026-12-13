"""Migration 0012 (policy types) up and down, on a scratch database with rows of the old model."""

import json
import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection

from openedr.cli import _alembic
from openedr.policy import types as T
from openedr.policy.base import BASE_PAIRS
from openedr.settings import get_settings
from tests.conftest import _OWNER_URL

# Content sections added after 0012 (0015: cloud reputation; 0019: agent updating; 0024: self-protection; the
# RansomGuard section and the behavioural engine section, which normalisation adds and an absent one compiles to the
# off chunk).
# Tipos de política posteriores às revisões testadas aqui (0070: políticas de controle).
TYPES_BEFORE_0070 = tuple(t for t in T.TYPE_ORDER if t not in T.CONTROL_TYPES)
BASE_PAIRS_BEFORE_0070 = tuple(p for p in BASE_PAIRS if p[0] not in T.CONTROL_TYPES)
LATER_SECTIONS = {"threat_protection": ("reputation", "updating", "self_protection", "ransomguard", "behavior")}


def _as_of_0012(policy_type: str, content: dict[str, Any]) -> dict[str, Any]:
    result = {k: v for k, v in content.items() if k not in LATER_SECTIONS.get(policy_type, ())}
    if policy_type == "threat_protection" and "flags" in result:
        # Também posteriores à 0012: as flags do isolamento automático de contêiner (agent PR #126).
        later = (
            *T.WINDOWS_LATER_FLAGS,
            T.PREVENTION_OPT_IN,
            *T.CONTAINER_LATER_FLAGS,
            *T.NETWORK_RESPONSE_LATER_FLAGS,
        )
        result["flags"] = {k: v for k, v in result["flags"].items() if k not in later}
    if policy_type == "threat_protection" and isinstance(result.get("antimalware"), dict):
        # Added after 0012 (Windows scan exclusions, OpenEDR #21): absent from the content of that revision.
        # E o modo do ML (agent PR #112) e o exec_gate (PR D do agente), também posteriores.
        result["antimalware"] = {
            k: v
            for k, v in result["antimalware"].items()
            if k not in ("windows_on_demand_exclusions", "ml", "exec_gate")
        }
        # Também depois da 0012 (memória/boot do Windows na agenda, agent PR #137).
        scheduled = result["antimalware"].get("scheduled")
        if isinstance(scheduled, dict):
            result["antimalware"]["scheduled"] = {
                k: v for k, v in scheduled.items() if k not in T.SCHEDULED_WINDOWS_OPTIONS
            }
    return result


@pytest.fixture
def scratch() -> Iterator[str]:
    base, name = _OWNER_URL.rsplit("/", 1)
    db_name = f"{name}_mig0012"
    url = f"{base}/{db_name}"
    admin = create_engine(_OWNER_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    previous = os.environ["OPENEDR_DATABASE_URL"]
    os.environ["OPENEDR_DATABASE_URL"] = url
    get_settings.cache_clear()
    try:
        yield url
    finally:
        os.environ["OPENEDR_DATABASE_URL"] = previous
        get_settings.cache_clear()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin.dispose()


def _insert_policy(conn: Connection, tenant: uuid.UUID, name: str, kind: str, archived: bool = False) -> uuid.UUID:
    pid = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO policy (id, tenant_id, name, kind, published_version, created_at, archived_at)"
            " VALUES (:id, :t, :n, :k, NULL, now(), CASE WHEN :a THEN now() END)"
        ),
        {"id": pid, "t": tenant, "n": name, "k": kind, "a": archived},
    )
    return pid


def _insert_version(conn: Connection, pid: uuid.UUID, tenant: uuid.UUID, number: int, content: Any, state: str) -> None:
    conn.execute(
        text(
            "INSERT INTO policy_version (id, policy_id, tenant_id, version, content, state, note, created_at,"
            " published_at) VALUES (:id, :p, :t, :v, CAST(:c AS jsonb), :s, 'old', now(),"
            " CASE WHEN :pub THEN now() END)"
        ),
        {
            "id": uuid.uuid4(),
            "p": pid,
            "t": tenant,
            "v": number,
            "c": json.dumps(content),
            "s": state,
            "pub": state == "published",
        },
    )
    if state == "published":
        conn.execute(text("UPDATE policy SET published_version = :v WHERE id = :p"), {"v": number, "p": pid})


def _assign(conn: Connection, pid: uuid.UUID, tenant: uuid.UUID, scope: str, target: str, priority: int) -> None:
    conn.execute(
        text(
            "INSERT INTO policy_assignment (id, tenant_id, policy_id, scope, target, priority, created_at)"
            " VALUES (:id, :t, :p, :s, :g, :pr, now())"
        ),
        {"id": uuid.uuid4(), "t": tenant, "p": pid, "s": scope, "g": target, "pr": priority},
    )


def _rows(conn: Connection, sql: str, **params: Any) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(text(sql), params).mappings()]


def test_migration_0012_converts_old_policies_and_downgrades(scratch):
    cfg = _alembic()
    command.upgrade(cfg, "0011")
    engine = create_engine(scratch)
    t1, t2, device = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:
        for tenant, slug in ((t1, "one"), (t2, "two")):
            conn.execute(
                text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:id, :s, :s, now())"),
                {"id": tenant, "s": slug},
            )
        ff = _insert_policy(conn, t1, "flags", "feature_flags")
        _insert_version(conn, ff, t1, 1, {"onaccess.block": True, "telemetry.tables.dns_events": True}, "published")
        _insert_version(conn, ff, t1, 2, {"response.kill_enabled": True}, "draft")
        _assign(conn, ff, t1, "tenant", "", 100)
        _assign(conn, ff, t1, "group", "web", 50)
        am = _insert_policy(conn, t1, "scan", "antimalware")
        _insert_version(conn, am, t1, 1, {"v": 1, "scheduled": {"days": ["monday"], "time": "03:00"}}, "published")
        _assign(conn, am, t1, "device", str(device), 10)
        dc = _insert_policy(conn, t1, "collection", "data_collection")
        content = {"v": 1, "tables": {"dns_events": {"window_secs": 20}}, "daily_upload_limit_mb": 500}
        _insert_version(conn, dc, t1, 1, content, "published")
        _assign(conn, dc, t1, "group", "web", 100)
        al = _insert_policy(conn, t1, "allow", "allowlists")
        _insert_version(conn, al, t1, 1, {"sha256_allow": ["ab" * 32]}, "pending_approval")
        iso = _insert_policy(conn, t1, "iso", "isolation_exceptions", archived=True)
        _insert_version(conn, iso, t1, 1, {"exclusions": [{"cidr": "10.20.0.0/16"}]}, "published")
        _assign(conn, iso, t1, "tenant", "", 100)

    command.upgrade(cfg, "0012")
    with engine.connect() as conn:
        policies = {p["name"]: p for p in _rows(conn, "SELECT * FROM policy WHERE tenant_id = :t", t=t1)}
        versions = {
            (v["policy_id"], v["version"]): v
            for v in _rows(conn, "SELECT * FROM policy_version WHERE tenant_id = :t", t=t1)
        }
        targets = _rows(conn, "SELECT policy_id, scope, target FROM policy_assignment WHERE tenant_id = :t", t=t1)
        # every converted version is valid, explicit content of its type (normalising changes nothing but
        # the sections later migrations add)
        for (pid, _number), v in versions.items():
            policy_type = next(p["type"] for p in policies.values() if p["id"] == pid)
            assert _as_of_0012(policy_type, T.normalise_content(policy_type, v["content"])) == v["content"]
        flags = versions[(ff, 1)]["content"]
        assert policies["flags"]["type"] == "threat_protection"
        assert flags["flags"] == {
            "onaccess.enabled": True,
            "onaccess.block": True,
            "onaccess.process_termination": False,  # absent in the old chunk = off
            "response.kill_enabled": False,
            "response.kill_enforce": False,
            "isolation.auto_enabled": False,
        }
        assert (
            flags["antimalware"]
            == _as_of_0012("threat_protection", _old_recommended("threat_protection"))["antimalware"]
        )
        assert versions[(ff, 2)]["content"]["flags"]["response.kill_enabled"] is True
        assert versions[(ff, 2)]["state"] == "draft"
        twin = policies["flags (telemetria)"]
        assert twin["type"] == "data_collection" and twin["published_version"] == 1
        assert versions[(twin["id"], 1)]["content"]["flags"] == {
            "telemetry.tables.file_events": False,
            "telemetry.tables.network_connections": False,
            "telemetry.tables.dns_events": True,
        }
        assert sorted((t["scope"], t["target"]) for t in targets if t["policy_id"] == twin["id"]) == [
            ("all", ""),
            ("group", "web"),
        ]
        scan = versions[(am, 1)]["content"]["antimalware"]["scheduled"]
        assert scan["enabled"] is True and scan["days"] == ["monday"] and scan["time"] == "03:00"  # old defaults
        coll = versions[(dc, 1)]["content"]["collection"]
        assert coll["tables"]["dns_events"]["window_secs"] == 20 and coll["daily_upload_limit_mb"] == 500
        assert (
            coll["tables"]["file_events"]["paths"]
            == T.recommended("data_collection")["collection"]["tables"]["file_events"]["paths"]
        )
        assert versions[(al, 1)]["state"] == "pending_approval" and policies["allow"]["type"] == "exclusions"
        rule = versions[(iso, 1)]["content"]["isolation_exceptions"]["exclusions"][0]
        assert rule == {"cidr": "10.20.0.0/16", "direction": "both", "tcp_ports": [], "udp_ports": []}
        # old precedence (device > group > tenant, then priority) becomes the first-match order
        assert (policies["scan"]["priority"], policies["flags"]["priority"]) == (1, 2)
        assert (policies["flags (telemetria)"]["priority"], policies["collection"]["priority"]) == (1, 2)
        assert ("all", "") in {(t["scope"], t["target"]) for t in targets if t["policy_id"] == iso}
        assert ("device", str(device)) in {(t["scope"], t["target"]) for t in targets if t["policy_id"] == am}
        # four published base policies per tenant, with the application's recommended values
        for tenant in (t1, t2):
            bases = _rows(
                conn,
                "SELECT p.type, p.published_version, v.content, v.state FROM policy p JOIN policy_version v"
                " ON v.policy_id = p.id WHERE p.tenant_id = :t AND p.is_base",
                t=tenant,
            )
            # file_integrity came later (migration 0030); its base policy is created lazily
            assert sorted(b["type"] for b in bases) == sorted(t for t in TYPES_BEFORE_0070 if t != "file_integrity")
            for b in bases:
                assert b["published_version"] == 1 and b["state"] == "published"
                assert b["content"] == _as_of_0012(b["type"], _old_recommended(b["type"]))
        columns = {
            r["column_name"]
            for r in _rows(
                conn, "SELECT column_name FROM information_schema.columns WHERE table_name = 'policy_version'"
            )
        }
        assert {
            "publish_requested_by",
            "publish_requested_at",
            "rejected_by",
            "rejected_at",
            "reject_reason",
        } <= columns

    command.downgrade(cfg, "0011")
    with engine.connect() as conn:
        old = {p["name"]: p for p in _rows(conn, "SELECT * FROM policy WHERE tenant_id = :t", t=t1)}
        assert "type" not in old["flags"] and not [n for n in old if n.startswith("Política base")]
        assert old["flags"]["kind"] == "feature_flags" and old["allow"]["kind"] == "allowlists"
        flags_v1 = _rows(conn, "SELECT content FROM policy_version WHERE policy_id = :p AND version = 1", p=ff)[0]
        assert flags_v1["content"]["onaccess.block"] is True
        scopes = _rows(conn, "SELECT scope, target, priority FROM policy_assignment WHERE policy_id = :p", p=ff)
        assert sorted((s["scope"], s["target"]) for s in scopes) == [("group", "web"), ("tenant", "")]
        assert _rows(conn, "SELECT count(*) AS n FROM policy WHERE tenant_id = :t", t=t2)[0]["n"] == 0

    command.upgrade(cfg, "head")  # and up again on downgraded data
    with engine.connect() as conn:
        # 0042: the four bases per tenant are the servers'; each tenant also gets four for workstations
        assert _rows(conn, "SELECT count(*) AS n FROM policy WHERE is_base AND device_type = 'server'")[0]["n"] == 8
        assert (
            _rows(conn, "SELECT count(*) AS n FROM policy WHERE is_base AND device_type = 'workstation'")[0]["n"] == 8
        )
        # 0015: every threat protection version gets the reputation section, explicit and valid (the versions 0042
        # wrote, with the secure defaults, and the ones 0073 wrote from them are checked by their own tests)
        tp = _rows(
            conn,
            "SELECT v.content FROM policy_version v JOIN policy p ON p.id = v.policy_id"
            " WHERE p.type = 'threat_protection' AND position('0042' in v.note) = 0 AND position('0073' in v.note) = 0",
        )
        # 0064: with the SEGARK feed's prevention OFF (opt-in), unlike the recommended values of a new policy
        stored_reputation = {**T.recommended("threat_protection")["reputation"], T.INTEL_PREVENTION: False}
        assert tp and all(r["content"]["reputation"] == stored_reputation for r in tp)
        # 0019: and the agent updating section (product on every run, as an agent without the chunk)
        assert all(r["content"]["updating"] == T.recommended("threat_protection")["updating"] for r in tp)
        # 0024: the section; 0034 (agent K5): with self-heal on, at most 1 per 24 h, anti-tamper in audit
        assert all(r["content"]["self_protection"] == T.legacy_section("self_protection") for r in tp)
        # 0036: and the RansomGuard section, off (no host changes behaviour)
        assert all(r["content"]["ransomguard"] == T.legacy_section("ransomguard") for r in tp)
        # 0051: and the behavioural engine section, off (motor comportamental: nothing turns on by itself)
        assert all(r["content"]["behavior"] == T.legacy_section("behavior") for r in tp)
        assert all(r["content"]["flags"].get("windows.quarantine.auto", False) is False for r in tp)
        # Stored before AMSI existed: no keys, so the Windows agent applies its default (on and blocking).
        assert all("amsi.enabled" not in r["content"]["flags"] for r in tp)
        # Stored before the ML field (agent PR #112): sent again, a version takes the recommended ML (an absent `ml`
        # never turns it off, types.normalise_content); everything else is a fixed point.
        rec_ml = T.recommended("threat_protection")["antimalware"]["ml"]
        for r in tp:
            expected = json.loads(json.dumps(r["content"]))
            expected["antimalware"].setdefault("ml", rec_ml)
            assert T.normalise_content("threat_protection", r["content"]) == expected
    command.downgrade(cfg, "0017")
    with engine.connect() as conn:
        tp = _rows(
            conn,
            "SELECT v.content FROM policy_version v JOIN policy p ON p.id = v.policy_id"
            " WHERE p.type = 'threat_protection'",
        )
        assert tp and not any(
            k in r["content"] for r in tp for k in ("updating", "self_protection", "ransomguard", "behavior")
        )
        assert all("reputation" in r["content"] for r in tp)
    command.downgrade(cfg, "0013")
    with engine.connect() as conn:
        tp = _rows(
            conn,
            "SELECT v.content FROM policy_version v JOIN policy p ON p.id = v.policy_id"
            " WHERE p.type = 'threat_protection'",
        )
        assert tp and not any("reputation" in r["content"] for r in tp)
        assert _rows(conn, "SELECT to_regclass('hash_list_entry') AS t")[0]["t"] is None
    engine.dispose()


def test_migration_0015_rebuilds_an_invalid_alert_sha256_index(scratch):
    """A CREATE INDEX CONCURRENTLY that failed (deadlock, cancel, lost connection) leaves an INVALID index
    behind; IF NOT EXISTS would then keep it forever and the fleet/hash-history queries would never use
    it. 0015 must check pg_index.indisvalid and build it again."""
    cfg = _alembic()
    command.upgrade(cfg, "0014")
    engine = create_engine(scratch, isolation_level="AUTOCOMMIT")
    index = (
        "SELECT i.indisvalid AS valid, pg_get_indexdef(i.indexrelid) AS def FROM pg_index i"
        " WHERE i.indexrelid = to_regclass('ix_alert_tenant_sha256')"
    )
    with engine.connect() as conn:
        if not conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")).scalar():
            pytest.skip("marking an index invalid needs a superuser")
        # What an interrupted concurrent build leaves: the name taken by an index that is not valid.
        conn.execute(text("CREATE INDEX ix_alert_tenant_sha256 ON alert (tenant_id)"))
        conn.execute(
            text("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('ix_alert_tenant_sha256')")
        )
        assert _rows(conn, index)[0]["valid"] is False
    command.upgrade(cfg, "0015")
    with engine.connect() as conn:
        [row] = _rows(conn, index)
        assert row["valid"] is True and "(summary ->> 'sha256'::text)" in row["def"] and "WHERE" in row["def"]
    command.downgrade(cfg, "0014")  # and the ordinary path: no index yet
    command.upgrade(cfg, "0015")
    with engine.connect() as conn:
        assert _rows(conn, index)[0]["valid"] is True
    engine.dispose()


# ------------------------------------------------------------------------------ 0042


def _old_recommended(policy_type: str) -> dict[str, Any]:
    """The recommended values before 0042 (what the platform wrote into the base policies)."""
    content = T.recommended(policy_type)
    if policy_type == "threat_protection":
        content["flags"]["windows.quarantine.auto"] = False
        content["antimalware"]["scheduled"]["detect_puas"] = False
        content["self_protection"].update(uninstall_requires_token=False, mode="audit")
        content["ransomguard"] = T.legacy_section("ransomguard")
    if policy_type == "file_integrity":
        content["fim"]["enabled"] = False
    return content


def _policy_0041(
    conn: Connection,
    tenant: uuid.UUID,
    name: str,
    policy_type: str,
    is_base: bool = False,
    priority: int = 0,
) -> uuid.UUID:
    pid = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO policy (id, tenant_id, name, type, description, priority, enabled, is_base, created_at,"
            " updated_at) VALUES (:id, :t, :n, :ty, :d, :pr, true, :b, now(), now())"
        ),
        {
            "id": pid,
            "t": tenant,
            "n": name,
            "ty": policy_type,
            "d": "Aplica-se a todos os dispositivos quando nenhuma outra política do tipo se aplica."
            if is_base
            else None,
            "pr": priority,
            "b": is_base,
        },
    )
    return pid


def _device_0041(conn: Connection, tenant: uuid.UUID, hostname: str, os_name: str, group: str) -> None:
    conn.execute(
        text(
            "INSERT INTO device (id, tenant_id, hostname, group_name, tags, state, enrolled_at, isolation_state,"
            " status_snapshot, updated_at, os) VALUES (:id, :t, :h, :g, '{}', 'active', now(), 'not_isolated', '{}',"
            " now(), :os)"
        ),
        {"id": uuid.uuid4(), "t": tenant, "h": hostname, "g": group, "os": os_name},
    )


def test_migration_0042_splits_servers_and_workstations_secures_bases_and_downgrades(scratch):
    cfg = _alembic()
    command.upgrade(cfg, "0041")
    engine = create_engine(scratch)
    mixed, linux_only = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:
        for tenant, slug in ((mixed, "mixed"), (linux_only, "linux")):
            conn.execute(
                text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:id, :s, :s, now())"),
                {"id": tenant, "s": slug},
            )
            for t in TYPES_BEFORE_0070:
                pid = _policy_0041(conn, tenant, f"Política base — {T.TYPE_LABEL[t]}", t, is_base=True)
                _insert_version(conn, pid, tenant, 1, _old_recommended(t), "published")
        _device_0041(conn, mixed, "web-1", "linux", "web")
        _device_0041(conn, mixed, "pc-1", "windows", "default")  # never reported isServer: a workstation
        _device_0041(conn, linux_only, "db-1", "linux", "db")
        # mixed: an administrator already published their own base threat protection (v2): left as it is
        tp_mixed = conn.execute(
            text("SELECT id FROM policy WHERE tenant_id = :t AND is_base AND type = 'threat_protection'"), {"t": mixed}
        ).scalar_one()
        own = {**_old_recommended("threat_protection")}
        own["flags"] = {**own["flags"], "onaccess.block": False}
        conn.execute(text("UPDATE policy_version SET state = 'superseded' WHERE policy_id = :p"), {"p": tp_mixed})
        _insert_version(conn, tp_mixed, mixed, 2, own, "published")
        dc = _policy_0041(conn, mixed, "coleta-web", "data_collection", priority=1)
        _insert_version(conn, dc, mixed, 1, T.recommended("data_collection"), "published")
        conn.execute(
            text(
                "INSERT INTO policy_assignment (id, tenant_id, policy_id, scope, target, created_at)"
                " VALUES (:id, :t, :p, 'group', 'web', now())"
            ),
            {"id": uuid.uuid4(), "t": mixed, "p": dc},
        )
        ex = _policy_0041(conn, mixed, "excecoes", "exclusions", priority=1)
        _insert_version(conn, ex, mixed, 1, T.recommended("exclusions"), "pending_approval")

    command.upgrade(cfg, "0042")
    with engine.connect() as conn:
        rows = _rows(conn, "SELECT * FROM policy WHERE tenant_id = :t", t=linux_only)
        bases = {(p["type"], p["device_type"]): p for p in rows if p["is_base"]}
        assert sorted(bases) == sorted(BASE_PAIRS_BEFORE_0070)
        server_tp = bases[("threat_protection", "server")]
        assert server_tp["name"] == "Política base — Proteção contra ameaças (Servidores)"
        assert server_tp["published_version"] == 2
        [v1, v2] = _rows(conn, "SELECT * FROM policy_version WHERE policy_id = :p ORDER BY version", p=server_tp["id"])
        assert v1["state"] == "superseded" and v2["state"] == "published" and v2["created_by"] is None
        assert v2["content"] == T.recommended("threat_protection")  # the secure defaults of this release
        assert T.normalise_content("threat_protection", v2["content"]) == v2["content"]
        fim = _rows(
            conn,
            "SELECT v.content FROM policy_version v JOIN policy p ON p.id = v.policy_id"
            " AND v.version = p.published_version WHERE p.id = :p",
            p=bases[("file_integrity", "server")]["id"],
        )[0]["content"]
        assert fim["fim"]["enabled"] is True
        ws_tp = bases[("threat_protection", "workstation")]
        assert ws_tp["name"] == "Política base — Proteção contra ameaças (Estações de trabalho)"
        [ws_v] = _rows(conn, "SELECT * FROM policy_version WHERE policy_id = :p", p=ws_tp["id"])
        assert ws_v["state"] == "published" and ws_v["content"] == v2["content"]
        assert not [p for p in rows if not p["is_base"]]  # no workstation: no twins
        # the tenant whose administrator published their own base: kept, copied to the workstation base
        mixed_rows = {p["name"]: p for p in _rows(conn, "SELECT * FROM policy WHERE tenant_id = :t", t=mixed)}
        assert mixed_rows["Política base — Proteção contra ameaças (Servidores)"]["published_version"] == 2
        ws_mixed = mixed_rows["Política base — Proteção contra ameaças (Estações de trabalho)"]
        assert _rows(conn, "SELECT content FROM policy_version WHERE policy_id = :p", p=ws_mixed["id"])[0][
            "content"
        ] == json.loads(json.dumps(own))
        twin = mixed_rows["coleta-web (estações)"]
        assert (twin["device_type"], twin["priority"], twin["published_version"]) == ("workstation", 1, 1)
        assert _rows(conn, "SELECT scope, target FROM policy_assignment WHERE policy_id = :p", p=twin["id"]) == [
            {"scope": "group", "target": "web"}
        ]
        draft_twin = mixed_rows["excecoes (estações)"]
        assert draft_twin["published_version"] is None
        states = _rows(conn, "SELECT state FROM policy_version WHERE policy_id = :p", p=mixed_rows["excecoes"]["id"])
        assert states == [{"state": "draft"}]  # pending_approval -> draft (one administrator)
        groups = _rows(conn, "SELECT tenant_id, name, kind FROM device_group ORDER BY tenant_id, name")
        assert {(g["tenant_id"], g["name"]) for g in groups} == {
            (mixed, "default"),
            (mixed, "web"),
            (linux_only, "db"),
            (linux_only, "default"),
        }
        assert {g["kind"] for g in groups} == {"static"}

    command.downgrade(cfg, "0041")
    with engine.connect() as conn:
        rows = _rows(conn, "SELECT * FROM policy WHERE tenant_id = :t", t=linux_only)
        assert len(rows) == len(TYPES_BEFORE_0070)
        tp = next(p for p in rows if p["type"] == "threat_protection")
        assert tp["name"] == "Política base — Proteção contra ameaças" and tp["published_version"] == 1
        [v1] = _rows(conn, "SELECT * FROM policy_version WHERE policy_id = :p", p=tp["id"])
        assert v1["state"] == "published"
        assert _rows(conn, "SELECT to_regclass('device_group') AS t")[0]["t"] is None
    command.upgrade(cfg, "head")
    engine.dispose()


def test_migration_0052_renames_the_agents_former_query_names_and_downgrades(scratch):
    """The agent's current repository renamed 14 pack queries (segark-edr-agent docs/MIGRATION.md §3): stored data
    collection versions name the current queries, keep their settings and still validate."""
    cfg = _alembic()
    command.upgrade(cfg, "0051")
    engine = create_engine(scratch)
    tenant = uuid.uuid4()
    collision = {"name": "net_arp_neighbors", "sql": "SELECT 1", "interval": 60, "snapshot": False}
    collision.update(description="", category="custom")
    old = {
        **T.recommended("data_collection"),
        "scheduled_queries": {
            "mode": "custom",
            "overrides": {
                "arp_cache": {"enabled": False},
                "linux_packages_without_install_times": {"interval": 7200},
                "persist_at_jobs": {"enabled": False},  # not renamed: untouched
                "running_processes_linux_events": {"interval": 600},
            },
            # allowed before (not a pack name then), a pack name now
            "custom": [collision, {**collision, "name": "net_arp_neighbors_custom"}],
        },
    }
    untouched = T.recommended("data_collection")
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:id, 'acme', 'acme', now())"), {"id": tenant}
        )
        dc = _policy_0041(conn, tenant, "coleta", "data_collection", priority=1)
        _insert_version(conn, dc, tenant, 1, old, "superseded")
        _insert_version(conn, dc, tenant, 2, old, "published")
        plain = _policy_0041(conn, tenant, "coleta-padrao", "data_collection", priority=2)
        _insert_version(conn, plain, tenant, 1, untouched, "published")

    command.upgrade(cfg, "0052")
    with engine.connect() as conn:
        rows = _rows(conn, "SELECT content FROM policy_version WHERE policy_id = :p ORDER BY version", p=dc)
        assert len(rows) == 2 and rows[0]["content"] == rows[1]["content"]
        sq = rows[1]["content"]["scheduled_queries"]
        assert sq["overrides"] == {
            "exec_process_start_events": {"interval": 600},
            "inv_packages_without_install_time": {"interval": 7200},
            "net_arp_neighbors": {"enabled": False},
            "persist_at_jobs": {"enabled": False},
        }
        assert [q["name"] for q in sq["custom"]] == ["net_arp_neighbors_custom2", "net_arp_neighbors_custom"]
        assert all(q["sql"] == "SELECT 1" for q in sq["custom"])
        assert T.normalise_content("data_collection", rows[1]["content"]) == rows[1]["content"]
        assert (
            _rows(conn, "SELECT content FROM policy_version WHERE policy_id = :p", p=plain)[0]["content"] == untouched
        )

    command.downgrade(cfg, "0051")
    with engine.connect() as conn:
        sq = _rows(conn, "SELECT content FROM policy_version WHERE policy_id = :p AND version = 2", p=dc)[0]["content"]
        assert sq["scheduled_queries"]["overrides"] == {
            "arp_cache": {"enabled": False},
            "linux_packages_without_install_times": {"interval": 7200},
            "persist_at_jobs": {"enabled": False},
            "running_processes_linux_events": {"interval": 600},
        }
        # renamed custom queries keep the new name (still valid for the code of 0051)
        assert [q["name"] for q in sq["scheduled_queries"]["custom"]] == [
            "net_arp_neighbors_custom2",
            "net_arp_neighbors_custom",
        ]


def _tp_policy(
    conn: Connection, tenant: uuid.UUID, name: str, device_type: str, is_base: bool, content: Any
) -> uuid.UUID:
    pid = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO policy (id, tenant_id, name, type, device_type, description, priority, enabled, is_base,"
            " created_at, updated_at) VALUES (:id, :t, :n, 'threat_protection', :dt, NULL, :pr, true, :b, now(), now())"
        ),
        {"id": pid, "t": tenant, "n": name, "dt": device_type, "pr": 0 if is_base else 1, "b": is_base},
    )
    _insert_version(conn, pid, tenant, 1, content, "published")
    return pid


def _content_0072(ml: Any) -> dict[str, Any]:
    """A threat protection version as stored before 0073: no ``exec_gate``; ``ml`` as given (None = absent)."""
    content = T.recommended("threat_protection")
    content["antimalware"].pop("exec_gate", None)
    if ml is None:
        content["antimalware"].pop("ml", None)
    else:
        content["antimalware"]["ml"] = ml
    return content


def test_migration_0073_puts_the_elf_ml_in_block_only_in_bases_at_the_former_default(scratch):
    """Lab, 2026-12-09: the ``antimalware`` chunk went without ``ml`` (ELF ML off). Base policies at the former
    default get a published version with ``ml.elf.mode=block``, audited in the tenant's chain; an administrator's
    choice and the customized policies are left as they are."""
    from openedr.audit import GENESIS, _digest, _fields

    cfg = _alembic()
    command.upgrade(cfg, "0072")
    engine = create_engine(scratch)
    acme, other = uuid.uuid4(), uuid.uuid4()
    off = {"elf": {"mode": "off", "features": False}, "pe": {"mode": "report"}}
    with engine.begin() as conn:
        for tenant, slug in ((acme, "acme"), (other, "other")):
            conn.execute(
                text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:id, :s, :s, now())"),
                {"id": tenant, "s": slug},
            )
        legacy = _tp_policy(conn, acme, "base-srv", "server", True, _content_0072(None))
        former = _tp_policy(conn, acme, "base-ws", "workstation", True, _content_0072(off))
        custom = _tp_policy(conn, acme, "custom", "server", False, _content_0072(off))
        chosen = _tp_policy(
            conn, other, "base-srv", "server", True, _content_0072({"elf": {"mode": "alert", "features": False}})
        )

    command.upgrade(cfg, "0073")
    with engine.connect() as conn:

        def published(pid: uuid.UUID) -> dict[str, Any]:
            return _rows(
                conn,
                "SELECT v.version, v.content, v.note, v.state, v.created_by FROM policy p JOIN policy_version v"
                " ON v.policy_id = p.id AND v.version = p.published_version WHERE p.id = :p",
                p=pid,
            )[0]

        for pid, pe in ((legacy, {"mode": "off"}), (former, {"mode": "report"})):
            v = published(pid)
            assert v["version"] == 2 and v["state"] == "published" and v["created_by"] is None
            assert v["note"].endswith("substitui a v1")
            assert v["content"]["antimalware"]["ml"] == {"elf": {"mode": "block", "features": False}, "pe": pe}
            assert "exec_gate" not in v["content"]["antimalware"]  # absent = off, as every agent does today
            assert T.normalise_content("threat_protection", v["content"]) == v["content"]  # a fixed point
            old = _rows(conn, "SELECT state FROM policy_version WHERE policy_id = :p AND version = 1", p=pid)
            assert old == [{"state": "superseded"}]
        assert published(custom)["version"] == 1, "a customized policy is never touched"
        assert published(chosen)["version"] == 1, "an administrator's choice (alert) is kept"
        audit = _rows(conn, "SELECT * FROM audit_event WHERE chain_key = :c ORDER BY id", c=str(acme))
        assert {(a["action"], a["actor_id"]) for a in audit} == {("policy.migrate", "migration:0073")}
        diffs = {a["target_id"]: a["detail"]["diff"] for a in audit}
        assert diffs == {
            str(legacy): [
                {"path": "antimalware.ml.elf.mode", "before": None, "after": "block"},
                {"path": "antimalware.ml.pe.mode", "before": None, "after": "off"},
            ],
            str(former): [{"path": "antimalware.ml.elf.mode", "before": "off", "after": "block"}],
        }
        assert all(a["detail"]["previous_version"] == 1 and a["detail"]["version"] == 2 for a in audit)
        prev = GENESIS
        for a in audit:  # the tenant's hash chain stays verifiable
            fields = _fields(
                tenant_id=a["tenant_id"],
                at=a["at"],
                actor_type=a["actor_type"],
                actor_id=a["actor_id"],
                action=a["action"],
                target_type=a["target_type"],
                target_id=a["target_id"],
                outcome=a["outcome"],
                ip=a["ip"],
                detail=a["detail"],
            )
            assert a["prev_hash"] == prev and a["hash"] == _digest(prev, fields)
            prev = a["hash"]
        assert not _rows(conn, "SELECT id FROM audit_event WHERE chain_key = :c", c=str(other))

    command.downgrade(cfg, "0072")
    with engine.connect() as conn:
        for pid in (legacy, former):
            rows = _rows(conn, "SELECT version, state FROM policy_version WHERE policy_id = :p ORDER BY version", p=pid)
            assert rows == [{"version": 1, "state": "published"}]
            assert _rows(conn, "SELECT published_version FROM policy WHERE id = :p", p=pid) == [
                {"published_version": 1}
            ]
    command.upgrade(cfg, "head")
    engine.dispose()
