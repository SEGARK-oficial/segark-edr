"""Device health (4 states) from presence and the agent's computerStatus extensions, plus the
device list filters, facets and bulk endpoints that use it."""

import copy
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import device_health
from openedr.db import session_scope
from openedr.models import Action, AuditEvent, AvContentPack, Device
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

# The four extensions exactly as crate 14 writes them (every attribute is a string), healthy.
HEALTHY: dict[str, Any] = {
    "timestamp": "2026-10-22T10:00:00Z",
    "products": ["sensor-agentd", "sensor-ebpf"],
    "sensorHealth": {
        "state": "connected",
        "programsLoaded": "179",
        "programsAttached": "159",
        "lostSamples": "0",
        "decodeErrors": "0",
        "rulesLoaded": "133",
        "uptimeSeconds": "3600",
        "alertsReceived": "4",
        "alertsPendingInJournal": "0",
        "exportDropped": "0",
    },
    "logSources": {
        "sources": "3",
        "active": "3",
        "linesRead": "100",
        "eventsEmitted": "10",
        "dropped": "0",
        "parseErrors": "0",
    },
    "policy": {
        "revApplied": "5-abc",
        "revAvailable": "5-abc",
        "lastCheck": "1792384592",
        "hasError": "false",
        "chunksDownloaded": "2",
        "bytesSaved": "0",
        "rollbacks": "0",
        "chunkKinds": "feature_flags,data_collection",
    },
    "datafeed": {
        "enabled": "true",
        "dailyLimitBytes": "524288000",
        "telemetryLimitBytes": "471859200",
        "usedBytes": "69701",
        "dailyDataLimitExceeded": "false",
        "pendingBatches": "0",
        "bufferedRows": "0",
        "droppedRows": "0",
    },
}


def snap(**changes: dict[str, str] | None) -> dict[str, Any]:
    """HEALTHY with some extensions changed (a dict merges, None removes the element)."""
    out = copy.deepcopy(HEALTHY)
    for element, attrs in changes.items():
        if attrs is None:
            out.pop(element, None)
        else:
            out[element] = {**out.get(element, {}), **attrs}
    return out


ONLINE = timedelta(seconds=30)
_NOW_S = int(utc_now().timestamp())
# Agent docs/contratos/crash-reporting.md, exactly as crate 23 writes it.
CRASHES = {
    "count": "2",
    "lastAt": str(_NOW_S - 7200),
    "lastComponent": "sensor-agentd",
    "lastVersion": "3.0.0",
    "lastLocation": "crates/linux/14_agent_daemon/x.rs:10:5",
}
# Políticas de controle: (nome, elementos do snapshot, estado esperado, motivos).
_VOL = {"id": "{v1}", "mount": "C:", "kind": "os", "escrowed": True, "recoveryKeyIds": "{p1}"}
CONTROL_CASES: list[tuple[str, dict[str, Any], str, list[str]]] = [
    (
        "device control ok",
        {"deviceControl": {"rev": "r9", "mode": "enforce", "running": True, "blocked": 2}},
        "good",
        [],
    ),
    (
        "device control stale",
        {"deviceControl": {"mode": "enforce", "running": False, "stale": True, "tamper": "service_not_running"}},
        "warning",
        ["device_control_stale", "device_control_tamper"],
    ),
    (
        "device control policy error",
        {"deviceControl": {"platform": "linux", "mode": "audit", "policyError": "esquema", "lastError": ""}},
        "warning",
        ["device_control_policy_error"],
    ),
    (
        "device control linux empty errors",
        {"deviceControl": {"platform": "linux", "mode": "audit", "policyError": "", "lastError": ""}},
        "good",
        [],
    ),
    ("device control unavailable", {"deviceControl": {"platform": "linux", "state": "unavailable"}}, "good", []),
    ("device control off and stale", {"deviceControl": {"mode": "off", "stale": True}}, "good", []),
    ("firewall applied", {"firewallPolicy": {"state": "applied", "mode": "enforce", "conflicts": "0"}}, "good", []),
    (
        "firewall error",
        {"firewallPolicy": {"state": "error", "mode": "enforce", "conflicts": "0"}},
        "warning",
        ["firewall_error"],
    ),
    ("firewall stale", {"firewallPolicy": {"state": "stale", "mode": "audit"}}, "warning", ["firewall_stale"]),
    (
        "firewall windows error and conflicts",
        {"firewallPolicy": {"mode": "enforce", "hasError": True, "conflicts": "gpo_rule"}},
        "warning",
        ["firewall_error", "firewall_conflicts"],
    ),
    ("firewall windows clean", {"firewallPolicy": {"mode": "enforce", "hasError": False, "conflicts": ""}}, "good", []),
    ("firewall off", {"firewallPolicy": {"state": "off", "mode": "off"}}, "good", []),
    ("firewall unavailable", {"firewallPolicy": {"state": "unavailable", "lastError": "sem nftables"}}, "good", []),
    (
        "disk ok",
        {"diskEncryption": {"mode": "enforce", "error": "", "escrowVerify": "ok", "volumes": [_VOL]}},
        "good",
        [],
    ),
    (
        "disk escrow pending",
        {
            "diskEncryption": {
                "mode": "enforce",
                "error": "",
                "volumes": [_VOL, {**_VOL, "id": "{v2}", "escrowed": False}],
            }
        },
        "warning",
        ["disk_encryption_escrow_pending"],
    ),
    (
        "disk not escrowed without a key",
        {
            "diskEncryption": {
                "mode": "audit",
                "error": "",
                "volumes": [{**_VOL, "escrowed": False, "recoveryKeyIds": ""}],
            }
        },
        "good",
        [],
    ),
    (
        "disk errors",
        {"diskEncryption": {"mode": "enforce", "error": "wmi_access_denied", "escrowVerify": "error"}},
        "warning",
        ["disk_encryption_error", "disk_encryption_escrow_verify_error"],
    ),
    (
        "disk server without the bitlocker feature (old agent error)",
        {
            "diskEncryption": {
                "mode": "enforce",
                "state": "not_supported",
                "capability": "server_feature_missing",
                "error": "BitLocker indisponível: IWbemLocator::ConnectServer: 0x8004100e",
            }
        },
        "good",
        [],
    ),
    (
        "disk managed edition without the namespace",
        {
            "diskEncryption": {
                "mode": "enforce",
                "state": "not_supported",
                "capability": "wmi_namespace_missing",
                "error": "BitLocker indisponível: IWbemLocator::ConnectServer: 0x8004100e",
            }
        },
        "warning",
        ["disk_encryption_error"],
    ),
    (
        "disk linux policy error",
        {"diskEncryption": {"platform": "linux", "mode": "audit", "policyError": "schema", "compliant": False}},
        "warning",
        ["disk_encryption_policy_error"],
    ),
    ("disk linux unavailable", {"diskEncryption": {"platform": "linux", "state": "unavailable"}}, "good", []),
    # o volume do sistema segurado pela BCD (agente criptografia-disco.md §3.3.1; o C: do RF-DC01 em 18/12/2026)
    (
        "disk system volume held by the boot configuration",
        {
            "diskEncryption": {
                "mode": "enforce",
                "state": "unprotected",
                "capability": "available",
                "error": "",
                "volumes": [
                    {
                        **_VOL,
                        "protection": "off",
                        "escrowed": False,
                        "recoveryKeyIds": "",
                        "reason": "boot_config_unknown",
                        "blocked": "boot_config_unknown",
                        "bootDetail": "leitura da BCD falhou: OpenStore: 0x80041006",
                    }
                ],
            }
        },
        "warning",
        ["disk_encryption_boot_config"],
    ),
    (
        "disk system volume with a locate boot entry (reason only)",
        {"diskEncryption": {"mode": "enforce", "volumes": [{**_VOL, "reason": "boot_config_locate", "blocked": ""}]}},
        "warning",
        ["disk_encryption_boot_config"],
    ),
    (
        "disk data volume with a boot reason does not count",
        {
            "diskEncryption": {
                "mode": "enforce",
                "volumes": [_VOL, {**_VOL, "id": "{v2}", "kind": "fixed", "blocked": "boot_config_unknown"}],
            }
        },
        "good",
        [],
    ),
    (
        "disk off with a stale boot reason",
        {"diskEncryption": {"mode": "off", "volumes": [{**_VOL, "blocked": "boot_config_unknown"}]}},
        "good",
        [],
    ),
    ("disk off", {"diskEncryption": {"mode": "off", "volumes": [{**_VOL, "escrowed": False}]}}, "good", []),
    # Bloqueio de rede (contrato do agente bloqueio-rede.md §3; status_xml.parse_network_block).
    (
        "network block applied",
        {"networkBlock": {"state": "applied", "mode": "enforce", "dynamicMode": "audit", "addresses": 5}},
        "good",
        [],
    ),
    (
        "network block error",
        {"networkBlock": {"state": "error", "mode": "enforce", "lastError": "esquema"}},
        "warning",
        ["network_block_error"],
    ),
    (
        "network block applied with a kernel error",
        {"networkBlock": {"state": "applied", "mode": "audit", "lastError": "lote recusado"}},
        "warning",
        ["network_block_error"],
    ),
    ("network block stale", {"networkBlock": {"state": "stale", "mode": "audit"}}, "warning", ["network_block_stale"]),
    ("network block pending", {"networkBlock": {"state": "pending", "mode": "off"}}, "good", []),
    ("network block off", {"networkBlock": {"state": "off", "mode": "off", "lastError": "x"}}, "good", []),
    ("network block unavailable", {"networkBlock": {"state": "unavailable", "lastError": "ilegível"}}, "good", []),
]
# name: (device state, last_seen age, last_status age, snapshot, expected state, expected reason codes)
CASES: dict[str, tuple[str, timedelta | None, timedelta | None, dict[str, Any], str, list[str]]] = {
    "healthy": ("active", ONLINE, ONLINE, snap(), "good", []),
    "never seen": ("active", None, None, {}, "unknown", ["never_seen", "status_missing"]),
    "blocked": ("blocked", ONLINE, ONLINE, snap(), "unknown", ["not_active"]),
    "revoked offline": (
        "revoked",
        timedelta(days=9),
        timedelta(days=9),
        snap(),
        "unknown",
        ["status_stale", "not_active"],
    ),
    "offline 1 h": ("active", timedelta(hours=1), timedelta(hours=1), snap(), "warning", ["offline"]),
    "offline 3 days": ("active", timedelta(days=3), timedelta(days=3), snap(), "bad", ["offline_long", "status_stale"]),
    "online, no status yet": ("active", ONLINE, None, {}, "unknown", ["status_missing"]),
    "status stale": ("active", ONLINE, timedelta(hours=3), snap(), "warning", ["status_stale"]),
    "sensor integration off": ("active", ONLINE, ONLINE, snap(sensorHealth=None), "warning", ["sensor_off"]),
    "sensor disconnected": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"state": "disconnected"}),
        "bad",
        ["sensor_disconnected"],
    ),
    "sensor never connected": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"state": "never_connected"}),
        "bad",
        ["sensor_never_connected"],
    ),
    "sensor unknown state": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"state": "running"}),
        "unknown",
        ["sensor_state_unknown"],
    ),
    # Contract §12.2: judged on the window since the previous status (``sensorWindow``, gateway), not on
    # the lifetime counters; tests/test_sensor_window.py has the rest.
    "sensor lost samples": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"lostSamples": "12"}, sensorWindow={"split": "true", "lostSamples": "12"}),
        "warning",
        ["sensor_data_lost"],
    ),
    "sensor export dropped": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"exportDropped": "3"}, sensorWindow={"split": "false", "exportDropped": "3"}),
        "warning",
        ["sensor_data_lost"],
    ),
    "sensor no programs": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"programsAttached": "0"}),
        "warning",
        ["sensor_no_programs"],
    ),
    "alerts backlog": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"alertsPendingInJournal": "150"}),
        "warning",
        ["sensor_alert_backlog"],
    ),
    "garbage counters are zero": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"lostSamples": "lots", "exportDropped": "-4"}),
        "good",
        [],
    ),
    "log source down": (
        "active",
        ONLINE,
        ONLINE,
        snap(logSources={"active": "2"}),
        "warning",
        ["log_sources_inactive"],
    ),
    "log lines dropped": (
        "active",
        ONLINE,
        ONLINE,
        snap(logSources={"dropped": "7"}, logSourcesWindow={"dropped": "7"}),
        "warning",
        ["log_sources_dropped"],
    ),
    # §12.3: the lifetime counter alone (a burst at boot) never turns the host yellow (lab, 2026-12-11)
    "log lines dropped before the previous status": (
        "active",
        ONLINE,
        ONLINE,
        snap(logSources={"dropped": "790"}, logSourcesWindow={"dropped": "0"}),
        "good",
        [],
    ),
    "log lines dropped, window not computed yet": (
        "active",
        ONLINE,
        ONLINE,
        snap(logSources={"dropped": "790"}),
        "good",
        [],
    ),
    "no log sources": ("active", ONLINE, ONLINE, snap(logSources={"sources": "0", "active": "0"}), "good", []),
    "log sources not reported": ("active", ONLINE, ONLINE, snap(logSources=None), "good", []),
    "telemetry upload off": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"enabled": "false"}),
        "warning",
        ["datafeed_disabled"],
    ),
    "daily quota exceeded": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"dailyDataLimitExceeded": "true"}),
        "warning",
        ["datafeed_quota_exceeded"],
    ),
    "telemetry dropped": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"droppedRows": "40"}),
        "warning",
        ["datafeed_dropped"],
    ),
    "telemetry lost in the queue": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"queueLostBatches": "2", "queueLostItems": "40", "queueDropsQuota": "2"}),
        "warning",
        ["datafeed_queue_lost"],
    ),
    "queue counters at zero": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"queueLostBatches": "0", "queueLostItems": "0", "queueDropsTtl": "0"}),
        "good",
        [],
    ),
    "telemetry backlog": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"pendingBatches": "60"}),
        "warning",
        ["datafeed_backlog"],
    ),
    # An agent that reports the backlog age is judged by it, not by the batch count (a catching-up agent seals
    # fewer, larger batches): 12k batches 2 days old warn; 60 fresh ones do not.
    "telemetry backlog by age": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"pendingBatches": "12379", "oldestPendingAgeSecs": "208405", "catchUp": "true"}),
        "warning",
        ["datafeed_backlog"],
    ),
    "many fresh batches are not a backlog": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"pendingBatches": "60", "oldestPendingAgeSecs": "120"}),
        "good",
        [],
    ),
    "backlog age at the threshold": (
        "active",
        ONLINE,
        ONLINE,
        snap(datafeed={"pendingBatches": "3", "oldestPendingAgeSecs": "900"}),
        "warning",
        ["datafeed_backlog"],
    ),
    "datafeed not reported": ("active", ONLINE, ONLINE, snap(datafeed=None), "good", []),
    "policy error": ("active", ONLINE, ONLINE, snap(policy={"hasError": "true"}), "bad", ["policy_error"]),
    "no policy applied yet": ("active", ONLINE, ONLINE, snap(policy={"revApplied": ""}), "good", []),
    "policy not reported": ("active", ONLINE, ONLINE, snap(policy=None), "good", []),
    "bad beats warning": (
        "active",
        timedelta(hours=1),
        timedelta(hours=1),
        snap(policy={"hasError": "true"}, datafeed={"enabled": "false"}),
        "bad",
        ["policy_error", "offline", "datafeed_disabled"],
    ),
    # The host clock as the gateway measured it (platformClock: host minus platform, seconds).
    "clock within tolerance": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "platformClock": {"skewSeconds": "-120"}},
        "good",
        [],
    ),
    "clock behind": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "platformClock": {"skewSeconds": "-121"}},
        "bad",
        ["clock_behind"],
    ),
    "clock ahead": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "platformClock": {"skewSeconds": "300"}},
        "warning",
        ["clock_ahead"],
    ),
    "clock ahead past any envelope": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "platformClock": {"skewSeconds": "1021"}},
        "bad",
        ["clock_ahead_refused"],
    ),
    "clock ahead at the envelope limit": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "platformClock": {"skewSeconds": "1020"}},
        "warning",
        ["clock_ahead"],
    ),
    "clock garbage": ("active", ONLINE, ONLINE, {**snap(), "platformClock": {"skewSeconds": "soon"}}, "good", []),
    "sensor degraded on purpose": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(sensorHealth=None), "sensorMode": {"state": "degraded", "reasons": "kernel_btf", "since": "1761"}},
        "warning",
        ["sensor_degraded"],
    ),
    "sensor degraded wins over never connected": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(sensorHealth={"state": "never_connected"}), "sensorMode": {"state": "degraded"}},
        "warning",
        ["sensor_degraded"],
    ),
    "sensor degraded wins over an unknown sensor state": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(sensorHealth={"state": "running"}), "sensorMode": {"state": "degraded", "reasons": "lockdown"}},
        "warning",
        ["sensor_degraded"],
    ),
    "sensor mode not recognised": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(sensorHealth={"state": "disconnected"}), "sensorMode": {}},
        "bad",
        ["sensor_disconnected"],
    ),
    "new agent crash": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "crashes": CRASHES, "crashNew": {"at": str(_NOW_S - 3600), "from": "1", "to": "2"}},
        "warning",
        ["crash_new"],
    ),
    "agent crash older than a day": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "crashes": CRASHES, "crashNew": {"at": str(_NOW_S - 25 * 3600), "from": "1", "to": "2"}},
        "good",
        [],
    ),
    "agent crash record garbage": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "crashes": CRASHES, "crashNew": {"at": "soon"}},
        "good",
        [],
    ),
    "crash record without crashes": (
        "active",
        ONLINE,
        ONLINE,
        {**snap(), "crashNew": {"at": str(_NOW_S - 60)}},
        "good",
        [],
    ),
    "warning beats unknown": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"state": "running"}, datafeed={"droppedRows": "1"}),
        "warning",
        ["datafeed_dropped", "sensor_state_unknown"],
    ),
    # Políticas de controle (docs/features/politicas-de-controle.md §3): valores já convertidos pelo gateway.
    **{
        f"control: {name}": ("active", ONLINE, ONLINE, {**snap(), **extra}, expected, reasons)
        for name, extra, expected, reasons in CONTROL_CASES
    },
}


def _device(tenant: uuid.UUID, case: tuple[Any, ...], hostname: str, **extra: Any) -> uuid.UUID:
    state, seen_age, status_age, snapshot, *_ = case
    now = utc_now()
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=hostname,
            state=state,
            last_seen_at=now - seen_age if seen_age is not None else None,
            last_status_at=now - status_age if status_age is not None else None,
            status_snapshot=snapshot,
            **extra,
        )
        db.add(d)
        db.flush()
        return d.id


@pytest.fixture(scope="module")
def case_devices() -> dict[str, uuid.UUID]:
    tenant = make_tenant()
    return {name: _device(tenant, case, f"h-{i:02d}") for i, (name, case) in enumerate(CASES.items())}


@pytest.mark.parametrize("name", list(CASES))
def test_health_rules_and_their_sql_twin_agree(case_devices, name):
    *_, expected, reasons = CASES[name]
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, case_devices[name])
        health = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device.id)
        ).scalar_one()
    assert health.state == expected, health.checks
    assert sql_state == expected
    assert health.reasons == reasons


def test_detail_breakdown_has_every_check_and_the_metrics(case_devices):
    with session_scope() as db:
        device = db.get(Device, case_devices["sensor lost samples"])
        view = device_health.evaluate(device, utc_now(), get_settings().presence_timeout_s).view(utc_now())
    checks = {c["key"]: c for c in view["checks"]}
    assert list(checks) == [
        "presence",
        "status",
        "sensor",
        "log_sources",
        "datafeed",
        "policy",
        "update",
        "av_content",
        "responder",
        "integrity",
        "services",
        "self_heal",
        "anti_tamper",
        "tls_pins",
        "crashes",
        "clock",
        "device_control",
        "firewall",
        "disk_encryption",
        "network_block",
    ]
    assert checks["self_heal"]["state"] == "off" and checks["anti_tamper"]["state"] == "off"  # before K5
    assert checks["crashes"]["state"] == "off"  # an agent before crash reporting (tests/test_crash_reporting.py)
    assert checks["tls_pins"]["state"] == "off"  # an agent before contract §17 (tests/test_tls_pins.py)
    assert checks["responder"]["state"] == "off"  # an agent before contract §13 (tests/test_responder_health.py)
    assert checks["sensor"]["state"] == "warning" and checks["sensor"]["metrics"]["lostSamples"] == 12
    assert checks["datafeed"]["metrics"]["dailyLimitBytes"] == 524288000
    assert checks["policy"]["metrics"]["revApplied"] == "5-abc" and view["state"] == "warning"


# ------------------------------------------------------------------------------ API


@pytest.fixture
def fleet(api):
    """Four devices in one tenant (good, warning, bad, unknown) and one device in another tenant."""
    tenant, other = make_tenant(), make_tenant()
    ids = {
        "good": _device(
            tenant, CASES["healthy"], "web-01", os_name="Ubuntu 24.04", group_name="web", tags={"env": "prod"}
        ),
        "warning": _device(
            tenant,
            CASES["daily quota exceeded"],
            "web-02",
            os_name="Ubuntu 24.04",
            group_name="web",
            tags={"env": "dev"},
        ),
        "bad": _device(
            tenant, CASES["policy error"], "db-01", os_name="Debian 12", group_name="db", tags={"env": "prod"}
        ),
        "unknown": _device(tenant, CASES["never seen"], "db-02", os_name="Debian 12", group_name="db"),
        "foreign": _device(other, CASES["policy error"], "other-01", os_name="Debian 12", group_name="db"),
    }
    users = {role: login(api, make_user(tenant, role)[1]) for role in ("viewer", "analyst", "responder", "admin")}
    return {"tenant": tenant, "other": other, "ids": ids, **users}


def _get(api, token, path, **params):
    r = api.get(path, params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def test_list_carries_health_and_filters_by_it(api, fleet):
    items = _get(api, fleet["viewer"], "/api/devices")["items"]
    assert {d["hostname"]: d["health"]["state"] for d in items} == {
        "web-01": "good",
        "web-02": "warning",
        "db-01": "bad",
        "db-02": "unknown",
    }
    assert next(d for d in items if d["hostname"] == "db-01")["health"]["reasons"] == ["policy_error"]
    assert "checks" not in items[0]["health"]  # the breakdown is for the detail page
    bad = _get(api, fleet["viewer"], "/api/devices", health="bad,warning")
    assert bad["total"] == 2 and {d["hostname"] for d in bad["items"]} == {"db-01", "web-02"}
    by_health = _get(api, fleet["viewer"], "/api/devices", sort="health")["items"]
    assert [d["hostname"] for d in by_health] == ["db-01", "web-02", "db-02", "web-01"]


def test_list_filters_os_group_tag_online_isolation(api, fleet):
    t = fleet["viewer"]
    assert {d["hostname"] for d in _get(api, t, "/api/devices", os="Debian 12")["items"]} == {"db-01", "db-02"}
    assert {d["hostname"] for d in _get(api, t, "/api/devices", tag="env:prod")["items"]} == {"web-01", "db-01"}
    assert {d["hostname"] for d in _get(api, t, "/api/devices", tag="env")["items"]} == {"web-01", "web-02", "db-01"}
    assert {d["hostname"] for d in _get(api, t, "/api/devices", online="false")["items"]} == {"db-02"}
    assert _get(api, t, "/api/devices", online="true", group="web")["total"] == 2
    assert _get(api, t, "/api/devices", isolation="isolated")["total"] == 0
    assert _get(api, t, "/api/devices", state="active,blocked")["total"] == 4


@pytest.mark.parametrize(
    "params",
    [
        {"health": "great"},
        {"state": "gone"},
        {"isolation": "maybe"},
        {"tag": "bad key!"},
        {"sort": "name"},
        {"os": "x" * 300},
    ],
)
def test_list_rejects_bad_filters(api, fleet, params):
    for path in ("/api/devices", "/api/devices/facets"):
        if path.endswith("facets") and "sort" in params:
            continue
        r = api.get(path, params=params, headers=auth(fleet["viewer"]))
        assert r.status_code == 400, (path, params, r.text)


def test_facets_count_within_the_other_filters(api, fleet):
    facets = _get(api, fleet["viewer"], "/api/devices/facets")
    f = facets["facets"]
    assert facets["total"] == 4
    assert f["health"] == [
        {"value": "good", "count": 1},
        {"value": "warning", "count": 1},
        {"value": "bad", "count": 1},
        {"value": "unknown", "count": 1},
    ]
    assert {x["value"]: x["count"] for x in f["os"]} == {"Ubuntu 24.04": 2, "Debian 12": 2}  # other tenant not counted
    assert {x["value"]: x["count"] for x in f["tag"]} == {"env:prod": 2, "env:dev": 1}
    assert {x["value"]: x["count"] for x in f["online"]} == {"true": 3, "false": 1}
    assert {x["value"]: x["count"] for x in f["isolation"]}["not_isolated"] == 4

    # Disjunctive: filtering by health=bad narrows the OTHER facets but keeps every health count.
    narrowed = _get(api, fleet["viewer"], "/api/devices/facets", health="bad")
    assert narrowed["total"] == 1
    assert {x["value"]: x["count"] for x in narrowed["facets"]["health"]} == {
        "good": 1,
        "warning": 1,
        "bad": 1,
        "unknown": 1,
    }
    assert narrowed["facets"]["os"] == [{"value": "Debian 12", "count": 1}]
    assert narrowed["facets"]["group"] == [{"value": "db", "count": 1}]


def test_detail_has_the_breakdown_and_open_alerts(api, gw):
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    token = login(api, analyst)
    device = enroll(gw, make_enrollment_token(tenant), hostname="srv-9")
    body, headers = feed_request(
        device,
        [
            ar.detection(f"x-{i + 1}", 10 + i, sev, ppid=str(100 + i))
            for i, sev in enumerate(("high", "critical", "low"))
        ],
    )
    assert (
        gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code
        == 202
    )
    detail = _get(api, token, f"/api/devices/{device['device_id']}")
    assert detail["health"]["state"] == "unknown" and "status_missing" in detail["health"]["reasons"]
    assert [c["key"] for c in detail["health"]["checks"]][:2] == ["presence", "status"]
    assert detail["open_alerts"]["count"] == 3 and detail["open_alerts"]["max_severity"] == "critical"
    assert detail["open_alerts"]["top"]["severity"] == "critical"
    listed = _get(api, token, "/api/devices")["items"][0]
    assert listed["open_alerts"] == {"count": 3, "max_severity": "critical"}


def test_another_tenants_device_is_invisible(api, fleet):
    assert api.get(f"/api/devices/{fleet['ids']['foreign']}", headers=auth(fleet["admin"])).status_code == 404
    assert "other-01" not in {d["hostname"] for d in _get(api, fleet["admin"], "/api/devices", q="01")["items"]}


# ------------------------------------------------------------------------------ bulk


def test_bulk_update_merges_tags_moves_group_and_is_audited(api, fleet):
    ids = [str(fleet["ids"]["good"]), str(fleet["ids"]["bad"])]
    body = {"device_ids": ids, "group": "linux", "add_tags": {"team": "blue"}, "remove_tags": ["env"]}
    for role in ("viewer", "analyst", "responder"):
        assert api.post("/api/devices/bulk-update", json=body, headers=auth(fleet[role])).status_code == 403
    r = api.post("/api/devices/bulk-update", json=body, headers=auth(fleet["admin"]))
    assert r.status_code == 200, r.text
    assert r.json() == {"updated": 2, "matched": 2}
    with session_scope() as db:
        for i in ids:
            d = db.get(Device, uuid.UUID(i))
            assert d.group_name == "linux" and d.tags == {"team": "blue"}
        event = (
            db.execute(
                select(AuditEvent).where(AuditEvent.action == "device.bulk_update").order_by(AuditEvent.id.desc())
            )
            .scalars()
            .first()
        )
        assert event is not None and sorted(event.detail["devices"]) == sorted(ids) and event.detail["group"] == "linux"


def test_bulk_update_is_all_or_nothing_across_tenants_and_validated(api, fleet):
    mine, foreign = str(fleet["ids"]["good"]), str(fleet["ids"]["foreign"])
    r = api.post(
        "/api/devices/bulk-update",
        json={"device_ids": [mine, foreign], "add_tags": {"x": "1"}},
        headers=auth(fleet["admin"]),
    )
    assert r.status_code == 404
    with session_scope() as db:
        assert "x" not in db.get(Device, uuid.UUID(mine)).tags
        assert "x" not in (db.get(Device, uuid.UUID(foreign)).tags or {})
    for bad in (
        {"device_ids": [mine]},
        {"device_ids": [], "group": "g"},
        {"device_ids": [mine], "add_tags": {"bad key": "v"}},
        {"device_ids": [mine], "remove_tags": ["no spaces"]},
        {"device_ids": [mine], "add_tags": {f"k{i}": "v" for i in range(40)}},
    ):
        assert api.post("/api/devices/bulk-update", json=bad, headers=auth(fleet["admin"])).status_code in (400, 422), (
            bad
        )


def test_bulk_isolation_and_scan(api, fleet):
    ids = [str(fleet["ids"]["good"]), str(fleet["ids"]["warning"])]
    iso = {
        "device_ids": ids,
        "app_id": "ISOLATION",
        "kind": "Isolation",
        "payload": {"enabled": True},
        "reason": "surto",
    }
    assert api.post("/api/devices/bulk-actions", json=iso, headers=auth(fleet["viewer"])).status_code == 403
    assert api.post("/api/devices/bulk-actions", json=iso, headers=auth(fleet["analyst"])).status_code == 403
    r = api.post("/api/devices/bulk-actions", json=iso, headers=auth(fleet["responder"]))
    assert r.status_code == 201, r.text
    created = r.json()["created"]
    assert len(created) == 2 and {a["state"] for a in created} == {"queued"} and r.json()["skipped"] == []
    with session_scope() as db:
        for i in ids:
            assert db.get(Device, uuid.UUID(i)).isolation_state == "isolation_pending"
        actions = db.execute(select(Action).where(Action.id.in_([uuid.UUID(a["id"]) for a in created]))).scalars().all()
        assert {str(a.device_id) for a in actions} == set(ids)
        event = (
            db.execute(
                select(AuditEvent).where(AuditEvent.action == "action.bulk_create").order_by(AuditEvent.id.desc())
            )
            .scalars()
            .first()
        )
        assert event.detail["kind"] == "ISOLATION/Isolation" and len(event.detail["actions"]) == 2

    # A blocked device is skipped, the others get the scan.
    blocked = _device(fleet["tenant"], CASES["blocked"], "blk-01")
    scan = {
        "device_ids": [*ids, str(blocked)],
        "app_id": "AV",
        "kind": "ScanNow",
        "payload": {"paths": ["/tmp"]},
        "reason": "varredura",
    }
    r = api.post("/api/devices/bulk-actions", json=scan, headers=auth(fleet["responder"]))
    assert r.status_code == 201 and len(r.json()["created"]) == 2
    assert r.json()["skipped"] == [{"device_id": str(blocked), "reason": "device is blocked"}]


def test_bulk_actions_refuse_other_kinds_payloads_and_tenants(api, fleet):
    mine, foreign = str(fleet["ids"]["good"]), str(fleet["ids"]["foreign"])
    base = {"reason": "teste de lote", "device_ids": [mine]}
    cases = [
        ({**base, "app_id": "LiveQuery", "kind": "LiveQuery", "payload": {"sql": "select 1"}}, 400),
        ({**base, "app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["x"]}}, 400),
        ({**base, "app_id": "AV", "kind": "ScanNow", "payload": {"paths": ["relative"]}}, 400),
        ({**base, "app_id": "ISOLATION", "kind": "Isolation", "payload": {}}, 400),
        ({**base, "device_ids": [mine, foreign], "app_id": "AV", "kind": "ScanNow", "payload": {}}, 404),
        ({**base, "device_ids": [], "app_id": "AV", "kind": "ScanNow", "payload": {}}, 400),
    ]
    for body, status in cases:
        r = api.post("/api/devices/bulk-actions", json=body, headers=auth(fleet["admin"]))
        assert r.status_code == status, (body, r.text)
    with session_scope() as db:
        assert db.execute(select(Action).where(Action.device_id == uuid.UUID(foreign))).first() is None


def test_list_facets_and_dashboard_use_a_constant_number_of_queries(api, fleet):
    """No N+1: the statement count does not grow with the number of devices on the page."""
    from sqlalchemy import event

    from openedr.db import get_engine

    def statements(path: str) -> int:
        seen: list[str] = []

        def count(_conn, _cursor, statement, *_args):  # type: ignore[no-untyped-def]
            seen.append(statement)

        event.listen(get_engine(), "before_cursor_execute", count)
        try:
            assert api.get(path, headers=auth(fleet["viewer"])).status_code == 200
        finally:
            event.remove(get_engine(), "before_cursor_execute", count)
        return len(seen)

    paths = ("/api/devices?limit=200", "/api/devices/facets", "/api/dashboard")
    before = {p: statements(p) for p in paths}
    for i in range(25):
        _device(fleet["tenant"], CASES["telemetry dropped"], f"bulk-{i:02d}", tags={"n": str(i)})
    after = {p: statements(p) for p in paths}
    assert all(n > 2 for n in before.values()) and after == before


def _status_at(gw, device: dict[str, Any], timestamp: str | None, extra: str = "", os_name: str = "Ubuntu 24.04"):
    meta = f'<meta timestamp="{timestamp}" softwareVersion="3.1.0"/>' if timestamp is not None else ""
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f"{meta}<computerName>h</computerName><operatingSystem>{os_name}</operatingSystem>{extra}"
        f"<deviceId>{device['device_id']}</deviceId><tenantId>{device['tenant_id']}</tenantId>"
        "</cs:computerStatus>"
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def _clock(api, token: str, device_id: str) -> dict[str, Any]:
    view = api.get(f"/api/devices/{device_id}", headers=auth(token)).json()
    return {**{c["key"]: c for c in view["health"]["checks"]}["clock"], "reasons": view["health"]["reasons"]}


@pytest.mark.parametrize("os_name", ["Ubuntu 24.04", "Windows Server 2022 Standard"])
def test_the_gateway_measures_the_host_clock_on_each_status(api, gw, os_name):
    """The gateway compares ``<meta timestamp>`` with the moment the status arrived (Linux and Windows send the
    same document): beyond the agent's 120 s the device is unhealthy with a clear reason and the difference."""
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    token = login(api, name)
    device = enroll(gw, make_enrollment_token(tenant), os="windows" if "Windows" in os_name else "linux")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    _status_at(gw, device, (utc_now() - timedelta(seconds=600)).strftime(fmt), os_name=os_name)
    clock = _clock(api, token, device["device_id"])
    assert clock["state"] == "bad" and clock["codes"] == ["clock_behind"] and "clock_behind" in clock["reasons"]
    assert -605 <= clock["metrics"]["clockSkewSeconds"] <= -595 and clock["metrics"]["clockSkewLimitSeconds"] == 120
    _status_at(gw, device, (utc_now() + timedelta(seconds=400)).strftime(fmt), os_name=os_name)
    clock = _clock(api, token, device["device_id"])
    assert clock["state"] == "warning" and clock["codes"] == ["clock_ahead"]
    assert 395 <= clock["metrics"]["clockSkewSeconds"] <= 405
    # Corrected: fine again. An agent that also reports its own measurement keeps it (an extension like any other);
    # one that sends the platform's own key is ignored (it can never pose as the gateway's measurement).
    own = '<clock skewSeconds="1" source="ntp"/><platformClock skewSeconds="0"/>'
    _status_at(gw, device, utc_now().strftime(fmt), extra=own, os_name=os_name)
    clock = _clock(api, token, device["device_id"])
    assert clock["state"] == "ok" and clock["codes"] == ["clock_ok"] and abs(clock["metrics"]["clockSkewSeconds"]) <= 5
    with session_scope() as db:
        snapshot = db.get(Device, uuid.UUID(device["device_id"])).status_snapshot
    assert snapshot["clock"] == {"skewSeconds": "1", "source": "ntp"}
    assert clock["metrics"]["agentClockSkewSeconds"] == 1  # shown next to the gateway's, never the verdict
    _status_at(gw, device, utc_now().strftime(fmt), extra='<clock skewSeconds="-900"/>', os_name=os_name)
    clock = _clock(api, token, device["device_id"])
    assert clock["state"] == "ok" and clock["metrics"]["agentClockSkewSeconds"] == -900
    assert set(snapshot["platformClock"]) == {"skewSeconds"}
    # A status without a readable timestamp: not measured (never a false alarm).
    _status_at(gw, device, None, os_name=os_name)
    assert _clock(api, token, device["device_id"])["codes"] == ["clock_unreported"]
    _status_at(gw, device, "yesterday", os_name=os_name)
    assert _clock(api, token, device["device_id"])["state"] == "off"


def test_clock_skew_parsing():
    at = utc_now().replace(microsecond=0)
    assert device_health.clock_skew_s(at.strftime("%Y-%m-%dT%H:%M:%SZ"), at + timedelta(seconds=30)) == -30
    assert device_health.clock_skew_s((at + timedelta(seconds=5)).isoformat(), at) == 5
    assert (
        device_health.clock_skew_s(
            "2026-10-25T10:00:00", at.replace(year=2026, month=10, day=25, hour=10, minute=0, second=1)
        )
        == -1
    )
    assert device_health.clock_skew_s("0001-01-01T00:00:00Z", at) == -device_health.CLOCK_SKEW_BOUND_S
    for bad in ("", "t", None, 12, "x" * 65):
        assert device_health.clock_skew_s(bad, at) is None


@pytest.mark.parametrize(
    ("os_name", "expected", "check", "codes"),
    [("windows", "good", "off", ["sensor_not_applicable"]), ("linux", "warning", "warning", ["sensor_off"])],
)
def test_no_sensor_health_is_not_applicable_on_windows_only(os_name, expected, check, codes):
    """The Windows agent has no eBPF sensor and sends no <sensorHealth>: not a warning there (Python and SQL);
    the same snapshot on Linux is still "sensor off"."""
    case = ("active", ONLINE, ONLINE, snap(sensorHealth=None), expected, [])
    device_id = _device(make_tenant(), case, f"no-sensor-{os_name}", os=os_name)
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, device_id)
        health = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device_id)
        ).scalar_one()
    sensor = next(c for c in health.checks if c.key == "sensor")
    assert (health.state, sql_state, sensor.state, sensor.codes) == (expected, expected, check, codes)
    assert health.reasons == ([] if os_name == "windows" else ["sensor_off"])


def test_the_agent_clock_measurement_never_decides():
    """``<clock skewSeconds>`` (the Windows agent's own measurement) is a metric; the gateway's decides."""
    base = {**snap(), "platformClock": {"skewSeconds": "3"}}
    for own, metric in (({"skewSeconds": "-5000"}, -5000), ({"skewSeconds": "x"}, None), (None, None)):
        snapshot = {**base, **({"clock": own} if own else {})}
        device = Device(state="active", last_seen_at=utc_now(), last_status_at=utc_now(), status_snapshot=snapshot)
        check = device_health.clock_check(device)
        assert check.state == "ok" and check.metrics.get("agentClockSkewSeconds") == metric
    alone = Device(state="active", last_status_at=utc_now(), status_snapshot={"clock": {"skewSeconds": "7"}})
    check = device_health.clock_check(alone)
    assert (check.state, check.codes, check.metrics) == ("off", ["clock_unreported"], {"agentClockSkewSeconds": 7})


@pytest.mark.parametrize(
    ("os_name", "raw", "expected", "check_state"),
    [
        ("windows", None, "good", "off"),
        ("windows", {"schema": "1", "coverage": "runtime", "state": "good", "at": "1000"}, "good", "ok"),
        ("windows", {"schema": "1", "coverage": "runtime", "state": "suspicious", "at": "1000"}, "warning", "warning"),
        ("windows", {"schema": "1", "coverage": "runtime", "state": "bad", "at": "0"}, "bad", "bad"),
        ("windows", {"schema": "1", "coverage": "runtime", "state": "good", "at": "0"}, "unknown", "unknown"),
        ("windows", {"schema": "2", "coverage": "runtime", "state": "bad"}, "unknown", "unknown"),
        ("windows", {"schema": "1", "coverage": "all", "state": "good"}, "unknown", "unknown"),
        ("windows", {"schema": "1", "coverage": "runtime", "state": []}, "unknown", "unknown"),
        ("windows", "good", "unknown", "unknown"),
        ("linux", {"schema": "1", "coverage": "runtime", "state": "bad", "at": "1000"}, "good", "off"),
    ],
)
def test_windows_runtime_evidence_matches_filter_and_preserves_other_os(os_name, raw, expected, check_state):
    snapshot = snap()
    snapshot["health"] = raw
    device_id = _device(
        make_tenant(), ("active", ONLINE, ONLINE, snapshot, expected, []), f"runtime-{uuid.uuid4().hex[:8]}", os=os_name
    )
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, device_id)
        health = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device_id)
        ).scalar_one()
        check = device_health.windows_runtime_check(device)
    assert (health.state, sql_state, check.state) == (expected, expected, check_state)


@pytest.mark.parametrize(
    ("os_name", "policy", "state", "codes"),
    [
        ("windows", {"enforcedKinds": "", "storedKinds": "data_collection"}, "off", ["policy_not_enforced"]),
        ("windows", {}, "off", ["policy_not_enforced"]),  # an older Windows build: nothing imposed
        ("windows", {"enforcedKinds": "data_collection", "storedKinds": "data_collection"}, "ok", ["policy_applied"]),
        ("windows", {"enforcedKinds": "a", "storedKinds": "a,b"}, "off", ["policy_not_enforced"]),
        ("linux", {}, "ok", ["policy_applied"]),  # agentd: unchanged
        ("windows", {"hasError": "true", "enforcedKinds": ""}, "bad", ["policy_error"]),  # an error still wins
    ],
)
def test_a_policy_received_but_not_imposed_is_informative_python_and_sql(os_name, policy, state, codes):
    expected = {"off": "good", "ok": "good", "bad": "bad"}[state]
    case = ("active", ONLINE, ONLINE, snap(policy=policy), expected, [])
    device_id = _device(make_tenant(), case, f"pol-{os_name}-{uuid.uuid4().hex[:6]}", os=os_name)
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, device_id)
        health = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device_id)
        ).scalar_one()
    check = next(c for c in health.checks if c.key == "policy")
    assert (check.state, check.codes) == (state, codes)
    assert health.state == sql_state == expected
    if codes == ["policy_not_enforced"]:
        assert check.metrics["storedKinds"] == device_health._kinds(policy.get("storedKinds"))


# ------------------------------------------------------------------------------ av_content (K3 feeds)
FEEDS = frozenset(device_health.FEEDS_SLOTS)


@pytest.mark.parametrize(
    ("os_name", "content", "published", "state", "codes", "missing"),
    [
        # o caso do DTNTESTAV01: só os canais autorais instalados, a plataforma publica os feeds
        (
            "linux",
            "signatures:42478568107009,hashes:42478568107009",
            FEEDS,
            "warning",
            ["av_feeds_missing"],
            ["signatures-feeds", "hashes-feeds"],
        ),
        (
            "linux",
            "signatures:1,signatures-feeds:3,hashes:2,hashes-feeds:4,model-elf:5",
            FEEDS,
            "ok",
            ["av_content_ok"],
            None,
        ),
        ("linux", "signatures:1,signatures-feeds:3,hashes:2", FEEDS, "warning", ["av_feeds_missing"], ["hashes-feeds"]),
        (
            "linux",
            "signatures:1,hashes:2",
            frozenset({"signatures-feeds"}),
            "warning",
            ["av_feeds_missing"],
            ["signatures-feeds"],
        ),
        # a plataforma não publica feeds: nada a cobrar
        ("linux", "signatures:1,hashes:2", frozenset(), "ok", ["av_content_ok"], None),
        # um slot com nome parecido não conta como o canal
        (
            "linux",
            "xsignatures-feeds:1,hashes:2",
            frozenset({"signatures-feeds"}),
            "warning",
            ["av_feeds_missing"],
            ["signatures-feeds"],
        ),
        ("linux", "", FEEDS, "warning", ["av_feeds_missing"], ["signatures-feeds", "hashes-feeds"]),
        # agente antes do K3 (sem o atributo) e Windows (não recebe os feeds ainda): fora do check
        ("linux", None, FEEDS, "off", ["av_content_unreported"], None),
        ("windows", "signatures:1", FEEDS, "off", ["av_content_unreported"], None),
    ],
)
def test_av_content_flags_published_feeds_that_are_not_installed_python_and_sql(
    os_name, content, published, state, codes, missing
):
    update = {} if content is None else {"content": content}
    expected = "warning" if state == "warning" else "good"
    case = ("active", ONLINE, ONLINE, snap(update=update), expected, [])
    device_id = _device(make_tenant(), case, f"avc-{uuid.uuid4().hex[:8]}", os=os_name)
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, device_id)
        health = device_health.evaluate(device, now, timeout, feeds_published=published)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout, published)).where(Device.id == device_id)
        ).scalar_one()
    check = next(c for c in health.checks if c.key == "av_content")
    assert (check.state, check.codes) == (state, codes)
    assert check.metrics.get("feedsMissing") == missing
    assert health.state == sql_state == expected, health.checks


_PE = device_health.PublishedContent(
    feeds=FEEDS,
    windows=(("broad", frozenset({"model-pe"})), ("canary", frozenset({"hashes-feeds", "model-pe"}))),
    rings=frozenset({"broad", "canary", "late"}),
    default_ring="broad",
)


@pytest.mark.parametrize(
    ("os_name", "abi", "content", "ring", "state", "codes", "missing"),
    [
        # Windows que declara a ABI 4, o anel oferece model-pe e ele não instalou
        ("windows", "4", "signatures:1", "", "warning", ["av_model_missing"], ["model-pe"]),
        ("windows", "4", "signatures:1,model-pe:9", "", "ok", ["av_content_ok"], None),
        ("windows", "4", "signatures:1,model-pe:9", "broad", "ok", ["av_content_ok"], None),
        # ABI 3: model-pe nunca é cobrado (o scanner não conhece o canal)
        ("windows", "3", "signatures:1", "", "ok", ["av_content_ok"], None),
        ("windows", "3", "", "canary", "warning", ["av_feeds_missing"], ["hashes-feeds"]),
        (
            "windows",
            "4",
            "",
            "canary",
            "warning",
            ["av_feeds_missing", "av_model_missing"],
            ["hashes-feeds", "model-pe"],
        ),
        # o catálogo do anel dele não lista model-pe (frota com host antigo): nada a cobrar
        ("windows", "4", "", "late", "ok", ["av_content_ok"], None),
        # anel desconhecido = o padrão
        ("windows", "4", "", "ghost", "warning", ["av_model_missing"], ["model-pe"]),
        # não declara (ou declara lixo): o agente de hoje manda content vazio, fora do check
        ("windows", None, "", "", "off", ["av_content_unreported"], None),
        ("windows", "4a", "", "", "off", ["av_content_unreported"], None),
        ("windows", "4", None, "", "off", ["av_content_unreported"], None),
        # Linux nunca é cobrado por model-pe (o canal não é do alvo), só pelos feeds
        ("linux", "4", "signatures-feeds:1,hashes-feeds:2", "", "ok", ["av_content_ok"], None),
    ],
)
def test_av_content_charges_model_pe_only_where_it_can_be_received_python_and_sql(
    os_name, abi, content, ring, state, codes, missing
):
    update: dict[str, str] = {"ring": ring}
    if content is not None:
        update["content"] = content
    caps = {"engineAbi": abi} if abi is not None else {}
    expected = "warning" if state == "warning" else "good"
    case = ("active", ONLINE, ONLINE, snap(update=update, capabilities=caps), expected, [])
    device_id = _device(make_tenant(), case, f"avpe-{uuid.uuid4().hex[:8]}", os=os_name)
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, device_id)
        health = device_health.evaluate(device, now, timeout, feeds_published=_PE)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout, _PE)).where(Device.id == device_id)
        ).scalar_one()
    check = next(c for c in health.checks if c.key == "av_content")
    assert (check.state, check.codes) == (state, codes)
    assert check.metrics.get("contentMissing") == missing
    assert health.state == sql_state == expected, health.checks


def test_update_content_keeps_every_slot_the_linux_agent_reports():
    """O agente manda 7 slots hoje; o teto antigo (8) não deixava folga e cortava sem aviso."""
    from openedr.gateway.status_xml import MAX_CONTENT_CHANNELS, parse_update

    slots = [
        "signatures",
        "signatures-feeds",
        "hashes",
        "hashes-feeds",
        "reputation",
        "model",
        "model-elf",
        "future-a",
        "future-b",
        "future-c",
    ]
    upd = parse_update({"content": ",".join(f"{s}:{i + 1}" for i, s in enumerate(slots))})
    assert upd is not None and list(upd.content) == slots
    assert MAX_CONTENT_CHANNELS >= 16


def test_published_feeds_lists_only_feeds_slots_still_served():
    seq = 10**12 + uuid.uuid4().int % 10**9
    rows = [
        ("signatures-feeds", None),
        ("hashes-feeds", utc_now()),  # retirado: não conta
        ("signatures", None),  # autoral: não é feed
    ]
    ids = []
    with session_scope() as db:
        for i, (channel, withdrawn) in enumerate(rows):
            p = AvContentPack(
                channel=channel,
                sequence=seq + i,
                version="t",
                min_engine=1,
                sha256=uuid.uuid4().hex + uuid.uuid4().hex,
                size=1,
                release_version="t",
                source="github",
                withdrawn_at=withdrawn,
            )
            db.add(p)
            db.flush()
            ids.append(p.id)
    try:
        with session_scope() as db:
            assert device_health.published_feeds(db).feeds == frozenset({"signatures-feeds"})
    finally:
        with session_scope() as db:
            for pid in ids:
                db.delete(db.get(AvContentPack, pid))
