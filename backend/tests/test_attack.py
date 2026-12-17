"""ATT&CK Enterprise v20.1 (``openedr/attack.py``) with a fleet in transition: agents on v18.1 next to agents on v20.1.

The table comes from MITRE's official bundle; the ids an agent sends are normalized where the platform stores them to
aggregate, filter and count (``Alert.mitre``), and kept as received where they were always kept (the data lake, the
alert's ``raw``, ``summary.mitre_received``). The platform's own alerts cite v20.1. The console's map
(``web/src/lib/mitre.ts``) is pinned to the same table, and migration 0075 brings the stored alerts to v20.1."""

import importlib.util
import json
import re
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from openedr import alerts, attack, clickhouse, search
from openedr.cli import _alembic
from openedr.models import Alert, Device, Tenant
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_policy_migration import scratch  # noqa: F401 - pytest fixture

ROOT = Path(__file__).resolve().parents[2]
MITRE_TS = ROOT / "web" / "src" / "lib" / "mitre.ts"
# The revocations the owner listed for the agent's migration (ATT&CK v19, kept by v20.1).
EXPECTED_REVOKED = {
    "T1562": "T1685",
    "T1562.001": "T1685",
    "T1562.002": "T1685.001",
    "T1562.003": "T1690",
    "T1562.004": "T1686",
    "T1562.006": "T1685",
    "T1562.012": "T1685.004",
    "T1070.001": "T1685.005",
    "T1070.002": "T1685.006",
}


# The ids the agent emits since its own migration (agent docs/CONTRATO_BACKEND_v1.md §29.2).
AGENT_EMITS = ("T1685", "T1685.001", "T1685.004", "T1685.005", "T1685.006", "T1686", "T1686.003", "T1690")


# ------------------------------------------------------------------------------ the table


def test_the_table_is_the_official_v20_1_bundle():
    t = json.loads(attack.TABLE_FILE.read_text(encoding="utf-8"))
    assert (t["versao"], t["base"]["versao"]) == ("20.1", "18.1")
    assert t["origem"]["arquivo"] == "enterprise-attack/enterprise-attack-20.1.json"
    # sha256 of mitre-attack/attack-stix-data enterprise-attack/enterprise-attack-20.1.json (and of 18.1, the base)
    assert t["origem"]["sha256"] == "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
    assert t["base"]["sha256"] == "f857d8f78f2f0c0b7db321a711a39fba98546c1e3076a657684850c83d0962fb"
    assert "The MITRE Corporation" in t["copyright"] and t["gerado_por"] == "scripts/attack/build_attack_table.py"
    assert len(attack.TECHNIQUES) == 706 and len(attack.TACTICS) == 15
    assert attack.TACTICS["TA0005"] == "Stealth" and attack.TACTICS["TA0112"] == "Defense Impairment"
    for tid, name in {
        "T1685": "Disable or Modify Tools",
        "T1685.007": "Impair Autonomous Defenses",
        "T1686": "Disable or Modify System Firewall",
        "T1686.003": "Windows Host Firewall",
        "T1698": "Indirect Prompt Injection",
        "T1699": "Direct Prompt Injection",
        "T1700": "AI-Enabled Exfiltration",
        "T1608.007": "AI Result Poisoning",
    }.items():
        assert attack.name(tid) == name, tid
    assert attack.TECHNIQUES["T1685"]["taticas"] == ["TA0112"]
    # the agent's new ids are active v20.1 techniques, kept as they come; the de-para of its contract §29.1 is the
    # bundle's (T1562.004 -> T1686: the agent's own Windows firewall rules choose T1686.003 for new detections)
    assert all(t in attack.TECHNIQUES and attack.canonical(t) == t for t in AGENT_EMITS)
    assert {t: attack.name(t) for t in ("T1211", "T1219")} == {
        "T1211": "Exploitation for Stealth",
        "T1219": "Remote Access Tools",
    }
    # every revocation the agent's migration names, every successor active, no revoked id still active
    assert EXPECTED_REVOKED.items() <= attack.REVOKED.items()
    assert len(attack.REVOKED) == 17 and t["descontinuadas"] == []
    assert all(new in attack.TECHNIQUES for new in attack.REVOKED.values())
    assert not set(attack.REVOKED) & set(attack.TECHNIQUES)
    for tid, entry in attack.TECHNIQUES.items():
        assert attack.TECHNIQUE_RE.fullmatch(tid) and set(entry["taticas"]) <= set(attack.TACTICS), tid


def test_the_generator_renders_the_committed_table(tmp_path):
    """``scripts/attack/build_attack_table.py`` writes exactly this file: fed with a bundle built from the table
    itself, it gives back the same tactics, techniques and revocations (the real run needs MITRE's 50 MB bundles)."""
    spec = importlib.util.spec_from_file_location("build_attack_table", ROOT / "scripts/attack/build_attack_table.py")
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    t = json.loads(attack.TABLE_FILE.read_text(encoding="utf-8"))
    short = {tid: f"s-{tid.lower()}" for tid in attack.TACTICS}

    def bundle(version: str, techniques: dict[str, bool], revoked_by: dict[str, str]) -> Path:
        ref = {tid: f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, tid)}" for tid in techniques}
        objs: list[dict[str, Any]] = [
            {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": version, "modified": "m"},
            {"type": "marking-definition", "id": "marking-definition--1", "definition": {"statement": "(c) MITRE"}},
            {
                "type": "x-mitre-matrix",
                "id": "x-mitre-matrix--1",
                "tactic_refs": [f"x-mitre-tactic--{tid}" for tid in attack.TACTICS],
            },
        ]
        objs += [
            {
                "type": "x-mitre-tactic",
                "id": f"x-mitre-tactic--{tid}",
                "name": name,
                "x_mitre_shortname": short[tid],
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            }
            for tid, name in attack.TACTICS.items()
        ]
        for tid, active in techniques.items():
            entry = t["tecnicas"].get(tid, {"nome": tid, "taticas": []})
            objs.append(
                {
                    "type": "attack-pattern",
                    "id": ref[tid],
                    "name": entry["nome"],
                    "revoked": not active,
                    "kill_chain_phases": [
                        {"kill_chain_name": "mitre-attack", "phase_name": short[x]} for x in entry["taticas"]
                    ],
                    "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
                }
            )
        objs += [
            {
                "type": "relationship",
                "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, a)}",
                "relationship_type": "revoked-by",
                "source_ref": ref[a],
                "target_ref": ref[b],
            }
            for a, b in revoked_by.items()
        ]
        path = tmp_path / f"enterprise-attack-{version}.json"
        path.write_text(json.dumps({"type": "bundle", "objects": objs}), encoding="utf-8")
        return path

    v20 = bundle(
        "20.1", {**dict.fromkeys(attack.TECHNIQUES, True), **dict.fromkeys(attack.REVOKED, False)}, attack.REVOKED
    )
    v18 = bundle("18.1", {**dict.fromkeys(attack.REVOKED, True), "T1059": True}, {})
    built = gen.build(gen.Bundle(v20), gen.Bundle(v18))
    assert built["taticas"] == t["taticas"] and built["tecnicas"] == t["tecnicas"]
    assert built["revogadas"] == t["revogadas"] and built["descontinuadas"] == []
    assert json.loads(gen.render(built)) == built


# ------------------------------------------------------------------------------ normalization


def test_a_revoked_id_becomes_its_successor_and_any_other_value_stays_as_it_came():
    for old, new in EXPECTED_REVOKED.items():
        assert attack.canonical(old) == new
    assert attack.canonical(" t1562.001 ") == "T1685"  # the agent's own spelling is upper case; tolerated
    for same in ("T1685", "T1059.004", "T1698", "T1070.004", "T9999", "T1000", "", "não é id", "TA0005"):
        assert attack.canonical(same) == same, same
    # repeats fold, order stays, the agent's limit of 16 holds
    assert attack.canonical_list(["T1562", "T1059", "T1562.001", "T1685", "T1562.006"]) == ["T1685", "T1059"]
    assert attack.canonical_list([f"T{1000 + i}" for i in range(40)]) == [f"T{1000 + i}" for i in range(16)]
    # the ids a filter over data kept as received must accept for one technique
    assert attack.equivalents("T1685") == ["T1685", "T1562", "T1562.001", "T1562.006"]
    assert attack.equivalents("T1562.001") == attack.equivalents("T1685")
    assert attack.equivalents("T1059") == ["T1059"] and attack.equivalents("T9999") == ["T9999"]
    assert attack.name("T1562.001") == "Disable or Modify Tools" and attack.name("T9999") is None


def test_the_detection_keeps_what_the_agent_sent_next_to_the_v20_technique():
    old = ar.detection("o-1", 10, mitre="T1562.001,T1059.004,T1562")["columns"]
    [mitre, received] = alerts.techniques(old)
    assert (mitre, received) == (["T1685", "T1059.004"], {"mitre_received": ["T1562.001", "T1059.004", "T1562"]})
    new = ar.detection("n-1", 10, mitre="T1685,T1059.004")["columns"]
    assert alerts.techniques(new) == (["T1685", "T1059.004"], {})
    assert alerts.techniques({"mitre": ""}) == ([], {})


# ------------------------------------------------------------------------------ the platform's own alerts


def _candidates(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = [
        alerts.FeedRow(
            feed=i["query"],
            columns=i["columns"],
            event_id=uuid.uuid4().hex,
            observed_at=utc_now() - timedelta(seconds=5),
        )
        for i in items
    ]
    return alerts.candidates(rows)


def test_the_platforms_own_alerts_cite_v20_1():
    at = int(time.time())
    stop = ar.detection("s-1", 812, "high", name="SENSOR-STOPPING", mitre="T1562.001", exe="/x", ts=at)
    stop["columns"]["policy_id"] = "SENSOR-STOPPING"
    tamper = ar.detection("t-1", 77, "high", name="SENSOR-TAMPER-FILE", mitre="T1562.001,T1070.002", ts=at)
    tamper["columns"].update(policy_id="SENSOR-TAMPER-FILE", details="categoria=file operacao=chmod alvo=/opt/x")
    quiet = ar.detection("t-2", 78, "high", name="SENSOR-TAMPER-FILE", mitre="", ts=at)
    quiet["columns"].update(policy_id="SENSOR-TAMPER-FILE", details="categoria=file operacao=rm alvo=/opt/y")
    by_id = {a["summary"].get("tamper_target") or a["policy_id"]: a for a in _candidates([stop, tamper, quiet])}
    assert by_id["SENSOR-STOPPING"]["mitre"] == [attack.DISABLE_OR_MODIFY_TOOLS] == ["T1685"]
    # the tamper of an agent on v18.1: T1685 once (its T1562.001 is the same technique), the log clearing in v20.1
    assert by_id["/opt/x"]["mitre"] == ["T1685", "T1685.006"]
    assert by_id["/opt/x"]["summary"]["mitre_received"] == ["T1562.001", "T1070.002"]
    assert by_id["/opt/y"]["mitre"] == ["T1685"] and "mitre_received" not in by_id["/opt/y"]["summary"]
    # nothing in the platform's code still writes an id v19 revoked
    code = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "backend/openedr").rglob("*.py"))
    assert not re.search(r"\"T1562[.0-9]*\"|\"T1070\.00[12]\"", code)


# ------------------------------------------------------------------------------ mixed fleet: one technique


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int = 1) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


@pytest.fixture
def mixed(api, gw):
    """One tenant, an agent on ATT&CK v18.1 and one on v20.1 reporting the same tampering with a defense tool."""
    tenant = make_tenant()
    old = enroll(gw, make_enrollment_token(tenant), hostname="old-agent")
    new = enroll(gw, make_enrollment_token(tenant), hostname="new-agent")
    now = int(time.time())
    _post(gw, old, [ar.detection("mx-old", 41, name="Defesa desligada", mitre="T1562.001,T1059.004", ts=now - 20)])
    _post(gw, new, [ar.detection("mx-new", 42, name="Defesa desligada", mitre="T1685", ts=now - 10)])
    return {"old": old, "new": new, "analyst": login(api, make_user(tenant, "analyst")[1])}


def test_the_aggregation_joins_both_generations_in_one_technique(api, mixed):
    token = mixed["analyst"]
    items = api.get("/api/alerts", params={"status": ""}, headers=auth(token)).json()["items"]
    by_host = {a["hostname"]: a for a in items}
    assert by_host["old-agent"]["mitre"] == ["T1685", "T1059.004"] and by_host["new-agent"]["mitre"] == ["T1685"]
    facets = api.get("/api/alerts/facets", params={"status": ""}, headers=auth(token)).json()["facets"]
    assert {f["value"]: f["count"] for f in facets["mitre"]} == {"T1685": 2, "T1059.004": 1}
    # the filter by the technique finds both, by either of its ids (a link made before v20.1 keeps working)
    for asked in ("T1685", "T1562.001"):
        found = api.get("/api/alerts", params={"status": "", "mitre": asked}, headers=auth(token)).json()["items"]
        assert {a["hostname"] for a in found} == {"old-agent", "new-agent"}, asked
    top = api.get("/api/dashboard", params={"days": 7}, headers=auth(token)).json()["alerts"]["top_mitre"]
    assert top[0] == {"technique": "T1685", "count": 2}
    # the evidence: the alert of the old agent says what it sent, and the data lake keeps the row as received
    old_id = by_host["old-agent"]["id"]
    detail = api.get(f"/api/alerts/{old_id}", headers=auth(token)).json()
    assert detail["summary"]["mitre_received"] == ["T1562.001", "T1059.004"]
    assert detail["raw"]["mitre"] == "T1562.001,T1059.004"
    assert (
        "mitre_received"
        not in api.get(f"/api/alerts/{by_host['new-agent']['id']}", headers=auth(token)).json()["summary"]
    )
    stored = clickhouse.client().query(
        "SELECT alert_id, mitre FROM ev_detection FINAL WHERE alert_id IN ('mx-old', 'mx-new') ORDER BY alert_id"
    )
    assert stored.result_rows == [("mx-new", ["T1685"]), ("mx-old", ["T1562.001", "T1059.004"])]


def test_the_data_lake_search_finds_a_technique_by_any_of_its_ids(api, mixed):
    def found(op: str, value: Any) -> set[str]:
        body = {"feed": "detections", "filters": [{"field": "mitre", "op": op, "value": value}]}
        r = api.post("/api/search/events", json=body, headers=auth(mixed["analyst"]))
        assert r.status_code == 200, r.text
        return {i["columns"]["alert_id"] for i in r.json()["items"]}

    assert found("eq", "T1685") == found("eq", "T1562.001") == found("in", ["T1685"]) == {"mx-old", "mx-new"}
    assert found("neq", "T1685") == set() and found("eq", "T1059.004") == {"mx-old"}
    # the SQL: every equivalent id, bound; an id without another name keeps its plain condition
    q = search.Query(str(uuid.uuid4()))
    [cond] = search._filter_conditions(
        q, search.TYPED["detections"], "detections", [search.Filter("mitre", "eq", "T1685")]
    )
    assert cond == "hasAny(mitre, {p1:Array(String)})" and q.params["p1"] == attack.equivalents("T1685")
    [plain] = search._filter_conditions(
        q, search.TYPED["detections"], "detections", [search.Filter("mitre", "eq", "T1059")]
    )
    assert plain.startswith("has(mitre, ")


def test_the_query_library_speaks_v20_1_and_finds_a_technique_by_either_id(api, mixed):
    data = ROOT / "backend/openedr/data"
    # the agent's pack, vendored unchanged after its own migration (agent contract §29), and the library built on it
    agent_pack = json.loads((data / "agent_default_pack.json").read_text(encoding="utf-8"))
    assert len(agent_pack["queries"]) == 110
    assert {t for q in agent_pack["queries"] for t in q["mitre"]} <= set(attack.TECHNIQUES)
    library = json.loads((data / "live_discover_library.json").read_text(encoding="utf-8"))
    cited = {t for q in library["queries"] for t in q["mitre"]}
    assert not cited & set(attack.REVOKED) and {"T1685", "T1685.004", "T1685.006", "T1690"} <= cited
    for asked in ("T1685", "T1562.001"):
        r = api.get("/api/hunt/library", params={"q": asked}, headers=auth(mixed["analyst"]))
        assert r.status_code == 200, r.text
        refs = {q["ref"] for q in r.json()["queries"]}
        assert any(ref.endswith("evasion_defense_tampering") for ref in refs), (asked, sorted(refs)[:5])


# ------------------------------------------------------------------------------ the stored alerts (migration 0075)


def _migration():
    path = ROOT / "backend/migrations/versions/0075_attack_v20_alert_mitre.py"
    spec = importlib.util.spec_from_file_location("mig0075", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_freezes_the_same_revocations():
    assert _migration().REVOKED == attack.REVOKED


def test_migration_0075_brings_the_stored_alerts_to_v20_1_and_downgrades(scratch):  # noqa: F811
    cfg = _alembic()
    command.upgrade(cfg, "0074")
    engine = create_engine(scratch)
    now = utc_now()
    cases = {
        # mitre stored by the platform before v20.1 -> after 0075
        "tamper": (["T1562.001", "T1222.002"], ["T1685", "T1222.002"]),
        "folded": (["T1562", "T1059", "T1562.001", "T1070.002"], ["T1685", "T1059", "T1685.006"]),
        "current": (["T1059.004"], ["T1059.004"]),
        "empty": ([], []),
    }
    with Session(engine) as db:
        tenant = Tenant(slug="acme", name="Acme")
        db.add(tenant)
        db.flush()
        device = Device(tenant_id=tenant.id, hostname="h-1")
        db.add(device)
        db.flush()
        for key, (mitre, _) in cases.items():
            db.add(
                Alert(
                    tenant_id=tenant.id,
                    device_id=device.id,
                    source="detection",
                    external_id=key,
                    group_key=key,
                    severity="high",
                    severity_rank=4,
                    title=key,
                    policy_id="P",
                    mitre=mitre,
                    summary={"pid": "1"},
                    raw={},
                    event_id="",
                    observed_at=now,
                )
            )
        db.commit()

    def stored() -> dict[str, tuple[list[str], dict[str, Any]]]:
        with Session(engine) as db:
            return {a.external_id: (a.mitre, a.summary) for a in db.scalars(select(Alert))}

    command.upgrade(cfg, "0075")
    after = stored()
    for key, (before, expected) in cases.items():
        mitre, summary = after[key]
        assert mitre == expected, key
        changed = before != expected
        assert summary == ({"pid": "1", "mitre_received": before} if changed else {"pid": "1"}), key
    with engine.begin() as conn:  # again: nothing left to change, the evidence is not overwritten
        conn.execute(text(_migration().UPGRADE), {"revoked": json.dumps(attack.REVOKED)})
    assert stored() == after

    command.downgrade(cfg, "0074")
    for key, (before, _) in cases.items():
        assert stored()[key] == (before, {"pid": "1"}), key
    engine.dispose()


# ------------------------------------------------------------------------------ the console's map


def _ts_map(source: str, name: str) -> dict[str, str]:
    block = re.search(rf"const {name}: Record<string, string> = \{{(.*?)\n\}};", source, re.S)
    assert block is not None, name
    return dict(re.findall(r"^\s+'?([A-Z0-9.]+)'?: '([^']*)',$", block.group(1), re.M))


def test_the_console_map_speaks_the_same_v20_1():
    source = MITRE_TS.read_text(encoding="utf-8")
    names, tactics, revoked = (_ts_map(source, n) for n in ("NAMES", "TACTICS", "REVOKED"))
    assert revoked == attack.REVOKED
    assert tactics == attack.TACTICS and list(tactics) == list(attack.TACTICS)
    wrong = {tid: name for tid, name in names.items() if attack.TECHNIQUES.get(tid, {}).get("nome") != name}
    assert wrong == {}, "web/src/lib/mitre.ts: ids that are not active in v20.1 or names that are not the official ones"
    for tid in ("T1685", "T1685.007", "T1686", "T1686.003", "T1698", "T1699", "T1700", "T1608.007"):
        assert tid in names, tid
    # what the agent emits since its migration (agent contract §29.2), and the names v20.1 changed for the same ids
    for tid in (*AGENT_EMITS, "T1211", "T1219", "T1222.002"):
        assert names.get(tid) == attack.name(tid), tid
