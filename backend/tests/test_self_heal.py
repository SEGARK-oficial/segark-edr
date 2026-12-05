"""Agent K5 (segark-edr-agent docs/contratos/autorreparo-autoprotecao.md): ``<selfHeal>`` and ``<antiTamper>``
(the gateway keeps only recognised tokens), the ``self_heal`` and ``anti_tamper`` checks and their SQL twins, the alerts
``SENSOR-SELF-HEALED``/``SENSOR-SELF-HEAL-FAILED``/``SENSOR-TAMPER-BLOCKED``, and the ``self_protection`` chunk: the
K5 keys only to agents that announce ``<selfHeal policySchema="2">`` (an older agent's strict parser would refuse
them, and its uninstall would then demand a token)."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import device_health
from openedr.alerts import FeedRow, candidates
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_anti_tamper, parse_self_heal, parse_status
from openedr.models import Device
from openedr.policy.compiler import compile_device, self_protection_schema
from openedr.policy.schemas import PolicyContentError, normalise
from openedr.policy.types import RECOMMENDED, normalise_content
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, _chunk, status_xml

NEW_KINDS = ALL_KINDS + ",updating,tls_pins,self_protection"
HEALTHY: dict[str, Any] = {
    "timestamp": "2026-11-02T15:00:00Z",
    "sensorHealth": {"state": "connected", "programsAttached": "80", "lostSamples": "0", "exportDropped": "0"},
    "logSources": {"sources": "0", "active": "0"},
    "policy": {"revApplied": "5-abc", "hasError": "false"},
    "datafeed": {"enabled": "true", "dailyDataLimitExceeded": "false", "droppedRows": "0", "pendingBatches": "0"},
}
NOW = utc_now()
STATUS_AT = NOW - timedelta(seconds=30)
FRESH = str(int(STATUS_AT.timestamp()) - 600)
OLD = str(int(STATUS_AT.timestamp()) - 30 * 3600)
DEVIATED = {"state": "deviated", "checkedAt": FRESH, "deviations": "1"}

# name: (selfHeal, antiTamper, integrity, overall, reasons, self_heal check, anti_tamper check)
CASES: dict[str, tuple[Any, Any, Any, str, list[str], str, str]] = {
    "older agent": (None, None, None, "good", [], "off", "off"),
    "nothing to repair": (
        {"enabled": "true", "result": "not_needed", "last": "", "count24h": "0", "max24h": "1"},
        {"mode": "audit", "mechanism": "bpf_lsm", "state": "active", "denied24h": "0", "audited24h": "2"},
        None,
        "good",
        [],
        "ok",
        "ok",
    ),
    "never decided": ({"enabled": "true", "result": "none", "count24h": "0"}, None, None, "good", [], "ok", "off"),
    "disabled by policy": ({"enabled": "false", "result": "not_needed"}, None, None, "good", [], "ok", "off"),
    "healed recently": (
        {"enabled": "true", "result": "healed", "last": FRESH, "count24h": "1", "max24h": "1"},
        None,
        None,
        "warning",
        ["self_heal_recent"],
        "warning",
        "off",
    ),
    "healed then nothing to do": (
        {"enabled": "true", "result": "not_needed", "last": FRESH, "count24h": "1"},
        None,
        None,
        "warning",
        ["self_heal_recent"],
        "warning",
        "off",
    ),
    "healed long ago": (
        {"enabled": "true", "result": "not_needed", "last": OLD, "count24h": "0"},
        None,
        None,
        "good",
        [],
        "ok",
        "off",
    ),
    "repair failed": (
        {"enabled": "true", "result": "failed", "last": FRESH, "count24h": "1"},
        None,
        DEVIATED,
        "bad",
        ["integrity_deviated", "self_heal_failed"],
        "bad",
        "off",
    ),
    "no retained payload": (
        {"enabled": "true", "result": "no_payload", "count24h": "0"},
        None,
        None,
        "bad",
        ["self_heal_failed"],
        "bad",
        "off",
    ),
    "failed long ago": ({"enabled": "true", "result": "failed", "last": OLD}, None, None, "good", [], "ok", "off"),
    "vetoed while deviated": (
        {"enabled": "false", "result": "vetoed_package", "count24h": "0"},
        None,
        DEVIATED,
        "bad",
        ["integrity_deviated", "self_heal_blocked"],
        "warning",
        "off",
    ),
    "over the ceiling, no deviation": (
        {"enabled": "true", "result": "rate_limited", "last": OLD, "count24h": "0"},
        None,
        None,
        "good",
        [],
        "ok",
        "off",
    ),
    "unknown result": ({"enabled": "true"}, None, None, "unknown", ["self_heal_state_unknown"], "unknown", "off"),
    "anti-tamper error": (
        None,
        {"mode": "enforce", "mechanism": "bpf_lsm", "state": "error"},
        None,
        "warning",
        ["anti_tamper_error"],
        "off",
        "warning",
    ),
    "enforce without a mechanism": (
        None,
        {"mode": "enforce", "mechanism": "none", "state": "unavailable"},
        None,
        "warning",
        ["anti_tamper_unavailable"],
        "off",
        "warning",
    ),
    "audit without a mechanism": (
        None,
        {"mode": "audit", "mechanism": "none", "state": "unavailable"},
        None,
        "good",
        [],
        "off",
        "ok",
    ),
    "anti-tamper off": (None, {"mode": "off", "state": "off"}, None, "good", [], "off", "off"),
    "anti-tamper unknown": (None, {"mode": "audit"}, None, "unknown", ["anti_tamper_state_unknown"], "off", "unknown"),
}


def _device(tenant: uuid.UUID, self_heal: Any, anti_tamper: Any, integrity: Any, hostname: str) -> uuid.UUID:
    snapshot = dict(HEALTHY)
    if self_heal is not None:
        snapshot["selfHeal"] = {k: v for k, v in self_heal.items() if v != ""}
    if anti_tamper is not None:
        snapshot["antiTamper"] = anti_tamper
    if integrity is not None:
        snapshot["integrity"] = integrity
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=hostname,
            state="active",
            enrolled_at=STATUS_AT - timedelta(days=3),
            last_seen_at=STATUS_AT,
            last_status_at=STATUS_AT,
            status_snapshot=snapshot,
        )
        db.add(d)
        db.flush()
        return d.id


@pytest.fixture(scope="module")
def case_devices() -> dict[str, uuid.UUID]:
    tenant = make_tenant()
    return {name: _device(tenant, c[0], c[1], c[2], f"sh-{i:02d}") for i, (name, c) in enumerate(CASES.items())}


@pytest.mark.parametrize("name", list(CASES))
def test_checks_and_their_sql_twins_agree(case_devices, name):
    *_, expected, reasons, heal_state, tamper_state = CASES[name]
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, case_devices[name])
        health = device_health.evaluate(device, NOW, timeout)
        sql = db.execute(
            select(
                device_health.state_expr(NOW, timeout),
                device_health.self_heal_bad_expr(),
                device_health.self_heal_warning_expr(),
                device_health.self_heal_unknown_expr(),
                device_health.anti_tamper_warning_expr(),
                device_health.anti_tamper_unknown_expr(),
            ).where(Device.id == device.id)
        ).one()
    checks = {c.key: c for c in health.checks}
    assert health.state == expected, health.checks
    assert sql[0] == expected
    assert health.reasons == reasons
    assert checks["self_heal"].state == heal_state
    assert checks["anti_tamper"].state == tamper_state
    # the twins of each outcome (a warning twin may also hold under a bad/unknown outcome, tested first)
    assert bool(sql[1]) == (heal_state == "bad")
    if heal_state == "warning":
        assert bool(sql[2])
    if heal_state in ("ok", "off"):
        assert not sql[1] and not sql[2] and not sql[3]
    assert bool(sql[3]) == (heal_state == "unknown")
    assert bool(sql[4]) == (tamper_state == "warning")
    assert bool(sql[5]) == (tamper_state == "unknown")


def test_check_metrics():
    tenant = make_tenant()
    with session_scope() as db:
        dev = db.get(
            Device,
            _device(
                tenant,
                {"enabled": "true", "result": "healed", "last": FRESH, "count24h": "1", "max24h": "1"},
                {"mode": "enforce", "mechanism": "fanotify", "state": "active", "denied24h": "3", "audited24h": "0"},
                None,
                "sh-metrics",
            ),
        )
        assert device_health.self_heal_check(dev).metrics == {
            "selfHealEnabled": "true",
            "selfHealResult": "healed",
            "selfHealLast": int(FRESH),
            "selfHealCount24h": 1,
            "selfHealMax24h": 1,
        }
        assert device_health.anti_tamper_check(dev).metrics == {
            "antiTamperMode": "enforce",
            "antiTamperMechanism": "fanotify",
            "antiTamperState": "active",
            "antiTamperDenied24h": 3,
            "antiTamperAudited24h": 0,
        }
        dev.last_status_at = None
        assert device_health.self_heal_check(dev).codes == ["no_data"]
        assert device_health.anti_tamper_check(dev).codes == ["no_data"]


def test_parsers_keep_only_tokens_and_numbers():
    assert parse_self_heal(None) == {}
    assert parse_self_heal(
        {
            "enabled": "true",
            "last": "1761300000",
            "result": "healed",
            "count24h": "1",
            "max24h": "4",
            "policySchema": "2",
            "x": "y",
        }
    ) == {
        "enabled": "true",
        "last": "1761300000",
        "result": "healed",
        "count24h": "1",
        "max24h": "4",
        "policySchema": "2",
    }
    assert (
        parse_self_heal(
            {"enabled": "yes", "last": "0", "result": "<b>", "count24h": "-1", "max24h": "99999", "policySchema": "²"}
        )
        == {}
    )
    assert parse_anti_tamper(
        {"mode": "enforce", "mechanism": "bpf_lsm", "state": "active", "denied24h": "7", "audited24h": "0", "z": "1"}
    ) == {"mode": "enforce", "mechanism": "bpf_lsm", "state": "active", "denied24h": "7", "audited24h": "0"}
    assert parse_anti_tamper({"mode": "block", "mechanism": "kmod", "state": "on", "denied24h": "x"}) == {}


def test_gateway_stores_the_validated_elements():
    xml = status_xml({"device_id": str(uuid.uuid4()), "tenant_id": str(uuid.uuid4())}, NEW_KINDS).replace(
        "</cs:computerStatus>",
        '<selfHeal enabled="true" last="1761300000" result="healed" count24h="1" max24h="1" policySchema="2" j="x"/>'
        '<antiTamper mode="audit" mechanism="bpf_lsm" state="&lt;b&gt;" denied24h="0" audited24h="3"/>'
        "</cs:computerStatus>",
    )
    report = parse_status(xml.encode())
    assert report.extensions["selfHeal"]["policySchema"] == "2" and "j" not in report.extensions["selfHeal"]
    assert report.extensions["antiTamper"] == {
        "mode": "audit",
        "mechanism": "bpf_lsm",
        "denied24h": "0",
        "audited24h": "3",
    }


# ------------------------------------------------------------------------------ alerts (K5 §1.5, §2.2)


def _rows(rows: list[tuple[str, str, str, str]], at: int) -> list[FeedRow]:
    out = []
    for alert_id, policy, details, severity in rows:
        row = ar.detection(alert_id, 812, severity, name=policy, mitre="T1562.001", exe="/opt/sensor-spl/bin/x", ts=at)
        row["columns"].update(policy_id=policy, details=details, subject="3.2.0")
        out.append(
            FeedRow(
                feed="detections",
                columns=row["columns"],
                event_id=alert_id,
                observed_at=datetime.fromtimestamp(at, UTC),
            )
        )
    return out


HEALED = (
    "resultado=healed tentativa=7 versao=3.2.0 reparados=2 contagem_24h=1/1 caminhos: "
    "/opt/sensor-spl/bin/sensor_daemon (modified); /etc/systemd/system/sensor-ebpf.service (modified)"
)
FAILED = "resultado=payload_invalid motivo=signature tentativa=8 versao=3.2.0 contagem_24h=1/1 caminhos: -"
BLOCKED = "acao=negada operacao=unlink alvo=/opt/sensor-spl/bin/sensor_daemon sinal=0 pid=4242 uid=0 comm=rm"
AUDITED = "acao=auditada operacao=kill alvo=pid:812 sinal=9 pid=4243 uid=0 comm=kill suprimidos=3"


def test_self_heal_and_tamper_alerts_have_their_titles_severities_and_keys():
    at = 1_761_300_000
    out = {
        a["external_id"]: a
        for a in candidates(
            _rows(
                [
                    ("h-1", "SENSOR-SELF-HEALED", HEALED, "medium"),
                    ("h-2", "SENSOR-SELF-HEAL-FAILED", FAILED, "high"),
                    ("h-3", "SENSOR-TAMPER-BLOCKED", BLOCKED, "high"),
                    ("h-4", "SENSOR-TAMPER-BLOCKED", AUDITED, "medium"),
                ],
                at,
            )
        )
    }
    by_policy: dict[str, list[dict[str, Any]]] = {}
    for a in out.values():
        by_policy.setdefault(a["policy_id"], []).append(a)
    healed = by_policy["SENSOR-SELF-HEALED"][0]
    assert (healed["severity"], healed["mitre"], healed["group_key"]) == ("medium", ["T1562.001"], "SENSOR-SELF-HEALED")
    assert healed["title"] == "Agente reparado automaticamente (2 arquivo(s))"
    assert healed["external_id"] == f"SENSOR-SELF-HEALED:3.2.0:7:{at // 86400}"
    s = healed["summary"]
    assert (s["self_heal_result"], s["self_heal_attempt"], s["repaired"], s["count_24h"], s["max_24h"]) == (
        "healed",
        "7",
        "2",
        "1",
        "1",
    )
    assert s["deviated_paths"].startswith("/opt/sensor-spl/bin/sensor_daemon (modified)")
    failed = by_policy["SENSOR-SELF-HEAL-FAILED"][0]
    assert failed["severity"] == "high"
    assert failed["title"] == "Autorreparo do agente falhou: pacote retido inválido"
    assert (failed["summary"]["self_heal_result"], failed["summary"]["self_heal_reason"]) == (
        "payload_invalid",
        "signature",
    )
    tamper = {a["summary"]["tamper_action"]: a for a in by_policy["SENSOR-TAMPER-BLOCKED"]}
    denied, audited = tamper["denied"], tamper["audited"]
    assert (denied["severity"], denied["title"]) == ("high", "Adulteração do agente bloqueada: remoção por rm")
    assert denied["summary"]["tamper_target"] == "/opt/sensor-spl/bin/sensor_daemon"
    assert (audited["severity"], audited["title"]) == (
        "medium",
        "Tentativa de adulteração do agente (auditoria): sinal fatal por kill",
    )
    assert (audited["summary"]["tamper_signal"], audited["summary"]["suppressed"]) == ("9", "3")
    # hostile values never become the title or a result
    odd = candidates(
        _rows([("h-5", "SENSOR-SELF-HEAL-FAILED", "resultado=<x> tentativa=abc", "high")], at)
        + _rows([("h-6", "SENSOR-TAMPER-BLOCKED", "acao=negada operacao=<rm> alvo=\x01", "high")], at)
    )
    heal = next(a for a in odd if a["policy_id"] == "SENSOR-SELF-HEAL-FAILED")
    assert heal["summary"]["self_heal_result"] == "failed" and heal["external_id"] == "SENSOR-SELF-HEAL-FAILED:h-5"
    blk = next(a for a in odd if a["policy_id"] == "SENSOR-TAMPER-BLOCKED")
    assert blk["summary"]["tamper_operation"] == "" and blk["title"] == "Adulteração do agente bloqueada: operação"


def test_one_alert_per_repair_attempt_and_per_tamper_window(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    analyst = login(api, make_user(tenant, "analyst")[1])
    base = (int(datetime.now(UTC).timestamp()) - 7200) // 600 * 600
    rows = [
        ("c-1", "SENSOR-SELF-HEALED", HEALED, "medium", base + 10),
        ("c-2", "SENSOR-SELF-HEALED", HEALED, "medium", base + 20),  # agentd re-read the same attempt: same alert
        ("c-3", "SENSOR-SELF-HEALED", HEALED.replace("tentativa=7", "tentativa=9"), "medium", base + 30),
        ("c-4", "SENSOR-TAMPER-BLOCKED", BLOCKED, "high", base + 40),
        ("c-5", "SENSOR-TAMPER-BLOCKED", BLOCKED, "high", base + 100),  # same key and window
        ("c-6", "SENSOR-TAMPER-BLOCKED", BLOCKED, "high", base + 700),  # next window
    ]

    def agent_rows(batch):
        out = []
        for alert_id, policy, details, severity, ts in batch:
            row = ar.detection(
                alert_id, 812, severity, name=policy, mitre="T1562.001", exe="/opt/sensor-spl/bin/x", ts=ts
            )
            row["columns"].update(policy_id=policy, details=details, subject="3.2.0")
            out.append(row)
        return out

    for i, batch in enumerate([rows[:2], rows]):  # a redelivery of the first batch inside the second
        body, headers = feed_request(device, agent_rows(batch), batch_id=i + 1)
        r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
        assert r.status_code == 202, r.text

    def count(policy: str) -> int:
        items = api.get("/api/alerts", params={"status": "", "policy_id": policy}, headers=auth(analyst)).json()
        return len(items["items"])

    # attempts 7 (twice, and redelivered) and 9; base is aligned to 600 s, so no midnight falls between them
    assert count("SENSOR-SELF-HEALED") == 2
    assert count("SENSOR-TAMPER-BLOCKED") == 2


# ------------------------------------------------------------------------------ policy (K5 §3)


def test_self_protection_schema_mirrors_the_agent():
    assert normalise("self_protection", {"v": 1}) == {"v": 1, "uninstall_requires_token": False}
    full = {
        "v": 1,
        "uninstall_requires_token": True,
        "integrity_self_heal": False,
        "integrity_self_heal_max_per_24h": 4,
        "mode": "enforce",
        "preload_guard": "audit",
    }
    assert normalise("self_protection", full) == full
    for bad in (
        {"v": 1, "integrity_self_heal": "true"},
        {"v": 1, "integrity_self_heal": 1},
        {"v": 1, "integrity_self_heal": None},
        {"v": 1, "integrity_self_heal_max_per_24h": 5},
        {"v": 1, "integrity_self_heal_max_per_24h": -1},
        {"v": 1, "integrity_self_heal_max_per_24h": True},
        {"v": 1, "integrity_self_heal_max_per_24h": 1.0},
        {"v": 1, "mode": "block"},
        {"v": 1, "mode": "Enforce"},
        {"v": 1, "preload_guard": "block"},
        {"v": 1, "preload_guard": True},
        {"v": 1, "extra": 0},
    ):
        with pytest.raises(PolicyContentError):
            normalise("self_protection", bad)
    section = RECOMMENDED["threat_protection"]["self_protection"]
    # tamper protection on by default (migration 0042): uninstall token and the kernel anti-tamper blocking
    assert section == {
        "v": 1,
        "uninstall_requires_token": True,
        "integrity_self_heal": True,
        "integrity_self_heal_max_per_24h": 1,
        "mode": "enforce",
        "preload_guard": "enforce",
    }
    stored = normalise_content("threat_protection", RECOMMENDED["threat_protection"])
    assert normalise_content("threat_protection", stored) == stored, "fixed point"


def _status_with_self_heal(gw, device: dict, schema: str | None) -> None:
    extra = "" if schema is None else f'<selfHeal enabled="true" result="none" count24h="0" policySchema="{schema}"/>'
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=status_xml(device, NEW_KINDS).replace("</cs:computerStatus>", extra + "</cs:computerStatus>"),
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def test_k5_keys_reach_only_agents_that_announce_policy_schema_2(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    token = make_enrollment_token(tenant)
    old, older, new, newest = (enroll(gw, token, hostname=h) for h in ("sp-v1", "sp-schema1", "sp-k5", "sp-preload"))
    api.get("/api/policies", headers=auth(admin))  # base policies exist
    _status_with_self_heal(gw, old, None)
    _status_with_self_heal(gw, older, "1")
    _status_with_self_heal(gw, new, "2")
    _status_with_self_heal(gw, newest, "3")
    v1 = {"v": 1, "uninstall_requires_token": True}
    assert _chunk(old, "self_protection") == v1
    assert _chunk(older, "self_protection") == v1
    full = RECOMMENDED["threat_protection"]["self_protection"]
    # schema 2 never receives the §25.5 key (strict schema); schema 3 gets the whole section
    assert _chunk(new, "self_protection") == {k: v for k, v in full.items() if k != "preload_guard"}
    assert _chunk(newest, "self_protection") == full and full["preload_guard"] == "enforce"
    with session_scope() as db:
        assert self_protection_schema(db.get(Device, uuid.UUID(new["device_id"]))) == 2
        assert self_protection_schema(db.get(Device, uuid.UUID(old["device_id"]))) == 1
        # recompiling an unchanged device keeps its desired manifest
        compile_device(db, db.get(Device, uuid.UUID(old["device_id"])))
    assert _chunk(old, "self_protection") == v1
    # the policy type exposes the three fields
    types = api.get("/api/policy-types", headers=auth(admin)).json()["types"]
    section = next(
        s for t in types if t["type"] == "threat_protection" for s in t["sections"] if s["id"] == "self_protection"
    )
    paths = [f["path"] for f in section["fields"]]
    assert ["self_protection", "integrity_self_heal"] in paths
    assert ["self_protection", "integrity_self_heal_max_per_24h"] in paths
    mode = next(f for f in section["fields"] if f["path"] == ["self_protection", "mode"])
    assert mode["recommended"] == "enforce" and {o["value"] for o in mode["options"]} == {"off", "audit", "enforce"}
    guard = next(f for f in section["fields"] if f["path"] == ["self_protection", "preload_guard"])
    assert guard["recommended"] == "enforce" and {o["value"] for o in guard["options"]} == {"off", "audit", "enforce"}


def test_agent_contract_25_preload_denial_injected_library_and_gateway_fallback():
    """Agent contract §25 (honeypot ubuntu24, 04/12/2026): the kernel denies /etc/ld.so.preload, the denial names the
    exec and its parent, an injected library in the agent's own process is a rootkit (high), and the gateway reached
    through the last good address is an agent-tamper signal."""
    from openedr.alerts import alert_category

    at = 1_761_300_000
    preload = (
        "acao=negada operacao=create alvo=/etc/ld.so.preload sinal=0 pid=4231 uid=0 comm=sh mecanismo=bpf_lsm "
        "suprimidos=21 pai_exe=/root/.16"
    )
    injected = (
        "categoria=preload operacao=biblioteca_injetada via=maps alvo=/usr/local/lib/libcommon.so(ld.so.preload) "
        "componente=agentd repeticoes=4"
    )
    fallback = "gateway=gw.example endereco=203.0.113.7 origem=cache ultima_falha=dns origem_falha=resolver reservas=1"
    rows = _rows(
        [
            ("p-1", "SENSOR-TAMPER-BLOCKED", preload, "high"),
            ("p-2", "SENSOR-TAMPER-PRELOAD", injected, "high"),
            ("p-3", "SENSOR-GATEWAY-DNS-FALLBACK", fallback, "medium"),
        ],
        at,
    )
    rows[0].columns.update(cmdline="sh -c LD_PRELOAD=/usr/local/lib/libcommon.so", parent_exe="-")
    out = {a["policy_id"]: a for a in candidates(rows)}
    denied = out["SENSOR-TAMPER-BLOCKED"]
    assert (denied["severity"], denied["title"]) == (
        "high",
        "Pré-carregamento de biblioteca bloqueado: criação em /etc/ld.so.preload por sh",
    )
    s = denied["summary"]
    assert (s["tamper_operation"], s["parent_exe"], s["suppressed"]) == ("create", "/root/.16", "21")
    assert s["cmdline"] == "sh -c LD_PRELOAD=/usr/local/lib/libcommon.so"
    lib = out["SENSOR-TAMPER-PRELOAD"]
    assert (lib["severity"], lib["title"]) == (
        "high",
        "Biblioteca injetada no processo do agente (rootkit de userland) (agentd)",
    )
    assert lib["summary"]["repetitions"] == "4"
    gw = out["SENSOR-GATEWAY-DNS-FALLBACK"]
    assert gw["severity"] == "medium" and alert_category(gw["policy_id"]) == "agent_tamper"
    # every operation the agent sends has a name
    for op, name in (("mount", "montagem por cima"), ("ptrace", "depuração (ptrace)"), ("config", "configuração")):
        a = candidates(
            _rows([(f"o-{op}", "SENSOR-TAMPER-BLOCKED", f"acao=negada operacao={op} alvo=/x comm=y", "high")], at)
        )
        assert a[0]["title"] == f"Adulteração do agente bloqueada: {name} por y"


def test_package_manager_exemption_is_a_low_alert_of_its_own_and_rlimit_has_a_name():
    """Agent §25.5 (2nd review): an ld.so.preload write let through for a package manager is reported, low, with
    its own title and key; a denied prlimit on the agent is named."""
    at = 1_761_300_000
    permitted = "acao=permitida operacao=write alvo=/etc/ld.so.preload sinal=0 pid=77 uid=0 comm=dpkg mecanismo=bpf_lsm"
    permitted += " suprimidos=0 motivo=gerenciador_de_pacotes"
    denied = "acao=negada operacao=write alvo=/etc/ld.so.preload sinal=0 pid=77 uid=0 comm=dpkg mecanismo=bpf_lsm"
    rlimit = "acao=negada operacao=rlimit alvo=pid:812 sinal=0 pid=90 uid=0 comm=prlimit mecanismo=bpf_lsm"
    out = candidates(
        _rows(
            [
                ("x-1", "SENSOR-TAMPER-BLOCKED", permitted, "low"),
                ("x-2", "SENSOR-TAMPER-BLOCKED", denied, "high"),
                ("x-3", "SENSOR-TAMPER-BLOCKED", rlimit, "high"),
            ],
            at,
        )
    )
    by = {a["summary"]["tamper_action"] + a["summary"]["tamper_operation"]: a for a in out}
    ok = by["permittedwrite"]
    assert (ok["severity"], ok["title"]) == (
        "low",
        "Exceção da autoproteção usada (gerenciador de pacotes): escrita em /etc/ld.so.preload por dpkg",
    )
    assert ok["summary"]["tamper_reason"] == "gerenciador_de_pacotes"
    assert ok["external_id"] != by["deniedwrite"]["external_id"]
    assert by["deniedrlimit"]["title"] == "Adulteração do agente bloqueada: troca de limites (setrlimit) por prlimit"
