"""Eventos e alertas das políticas de controle (docs/features/politicas-de-controle.md §4): fonte ``policy``,
categorias device_control / disk_encryption / firewall, deduplicação de 1 h dos ``low`` de dispositivos, o firewall
derivado do status, ``alert.details`` e as colunas tipadas do data lake (ClickHouse 0018)."""

import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from openedr import clickhouse
from openedr.alerts import (
    ALERT_CATEGORIES,
    FeedRow,
    alert_category,
    candidates,
    firewall_problems,
    network_block_problems,
)
from openedr.api.routes_alerts import ALERT_SOURCES
from openedr.auto_cases import NEVER_OPENS
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, status_xml

NOW = datetime(2026, 12, 8, 10, 0, tzinfo=UTC)


def win_device(action: str, **columns: str) -> dict[str, str]:
    """Uma linha ``security_policy_events`` do controle de dispositivos do Windows: o ``row`` de
    27_device_control/events.rs (coluna vazia é omitida, VID/PID em 4 hex maiúsculos, série só se real) mais o que o
    uploader (13_cloud_agent/uploader.rs) acrescenta: ``win_subject`` e ``journal_seq`` (não há ``eid``)."""
    return {
        "module": "device_control",
        "action": action,
        "detail": f"{action} Kingston DataTraveler 3.0 (removable_storage)",
        "device_category": "removable_storage",
        "device_vid": "0951",
        "device_pid": "1666",
        "device_serial": "001A",
        "device_instance_id": r"USB\VID_0951&PID_1666\001A",
        "device_devnode": r"USBSTOR\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\001A&0",
        "device_name": "Kingston DataTraveler 3.0",
        "device_layer": "pnp_disable",
        "device_access": "block",
        "device_mode": "enforce",
        "device_policy_rev": "r9",
        "device_user": "CORP\\ana",
        "device_bus": "usb",
        "time": "1765188000",
        "win_subject": "UnauthorizedActions",
        "journal_seq": "1",
        **columns,
    }


def win_disk(action: str, severity: str = "alert", **columns: str) -> dict[str, str]:
    """Uma linha ``security_policy_events`` da criptografia de disco do Windows (crate 26 events.rs)."""
    return {
        "module": "disk_encryption",
        "action": action,
        "detail": f"{action} C:",
        "severity": severity,
        "disk_volume_id": "{v1}",
        "disk_mount": "C:",
        "disk_volume_kind": "os",
        "disk_mode": "enforce",
        "disk_policy_rev": "r3",
        **columns,
    }


LINUX_PRODUCER = "5f0c1d3e-7a42-4c1b-9d0e-2b6a8f4e1c37"


def linux_device(event_type: str, seq: int, **columns: str) -> dict[str, str]:
    """Uma linha do feed ``device_control`` do Linux (usb_control.rs ``event_row``): todas as colunas, ``""`` quando
    vazio, VID/PID em 4 hex minúsculos, ``instance_id`` = nome do dispositivo no sysfs, ``producer`` = UUID."""
    return {
        "event_type": event_type,
        "category": "removable_storage",
        "vendor_id": "0951",
        "product_id": "1666",
        "serial": "001A",
        "instance_id": "1-2",
        "name": "Kingston DataTraveler 3.0",
        "exception_id": "",
        "layer": "usb_device",
        "reason": "",
        "policy_rev": "r9",
        "event_ts": "1765188000",
        "seq": str(seq),
        "producer": LINUX_PRODUCER,
        **columns,
    }


def _row(feed: str, columns: dict[str, str], event_id: str = "e" * 64, at: datetime = NOW) -> FeedRow:
    return FeedRow(feed, columns, event_id, at)


# ------------------------------------------------------------------------------ candidatos (puros)


@pytest.mark.parametrize(
    ("columns", "severity", "policy_id"),
    [
        (win_device("access_requested"), "medium", "device_control.access_requested"),
        (win_device("blocked"), "low", "device_control.blocked"),
        (
            win_device("write_denied", device_process="C:\\x.exe", device_count="7"),
            "low",
            "device_control.write_denied",
        ),
        (win_disk("decryption_started"), "high", "disk_encryption.decryption_started"),
        (win_disk("protection_disabled"), "high", "disk_encryption.protection_disabled"),
        (win_disk("protector_removed_externally"), "high", "disk_encryption.protector_removed_externally"),
        (win_disk("unknown_recovery_password"), "critical", "disk_encryption.unknown_recovery_password"),
        (win_disk("escrow_missing_on_platform", "info"), "medium", "disk_encryption.escrow_missing_on_platform"),
        (
            win_disk("encryption_blocked_by_boot_config", "info"),
            "medium",
            "disk_encryption.encryption_blocked_by_boot_config",
        ),
    ],
)
def test_the_contract_events_become_policy_alerts(columns, severity, policy_id):
    [alert] = candidates([_row("security_policy_events", columns)])
    assert alert["source"] == "policy" and alert["severity"] == severity and alert["policy_id"] == policy_id
    assert alert["summary"]["module"] == policy_id.split(".")[0]
    assert alert["summary"]["event"]["action"] == columns["action"]
    assert alert_category(policy_id) == policy_id.split(".")[0]
    assert alert["title"]


@pytest.mark.parametrize(
    ("feed", "columns"),
    [
        ("security_policy_events", win_device("would_block")),
        ("security_policy_events", win_device("connected")),
        ("security_policy_events", win_device("allowed_by_exception")),
        ("security_policy_events", win_device("read_only")),
        ("security_policy_events", win_disk("encryption_started", "info")),
        ("security_policy_events", {"module": "applocker", "action": "blocked"}),
        ("security_policy_events", {"action": "blocked"}),
        ("device_control", linux_device("would_block", 1)),
        ("device_control", linux_device("connected", 2)),
    ],
)
def test_the_rest_stays_in_the_data_lake(feed, columns):
    assert candidates([_row(feed, columns)]) == []


def test_low_device_alerts_are_one_per_instance_rev_and_hour():
    first = candidates([_row("security_policy_events", win_device("blocked"), "a" * 64)])[0]
    same_hour = candidates(
        [_row("security_policy_events", win_device("blocked"), "b" * 64, NOW + timedelta(minutes=30))]
    )[0]
    next_hour = candidates([_row("security_policy_events", win_device("blocked"), "c" * 64, NOW + timedelta(hours=1))])[
        0
    ]
    other_rev = candidates([_row("security_policy_events", win_device("blocked", device_policy_rev="r10"), "d" * 64)])[
        0
    ]
    assert first["external_id"] == same_hour["external_id"]
    assert len({first["external_id"], next_hour["external_id"], other_rev["external_id"]}) == 3
    # dois no mesmo lote: um alerta
    rows = [_row("security_policy_events", win_device("blocked"), x * 64) for x in "ef"]
    assert len(candidates(rows)) == 1
    # os medium e acima são um por evento
    rows = [_row("security_policy_events", win_device("access_requested"), x * 64) for x in "ef"]
    assert len(candidates(rows)) == 2


def test_the_linux_feed_reads_as_the_windows_columns():
    [alert] = candidates([_row("device_control", linux_device("blocked", 5))])
    assert alert["policy_id"] == "device_control.blocked" and alert["severity"] == "low"
    event = alert["summary"]["event"]
    assert event["device_vid"] == "0951" and event["device_instance_id"] == "1-2"
    assert event["module"] == "device_control" and event["action"] == "blocked" and event["vendor_id"] == "0951"
    assert "Kingston" in alert["title"]


def test_categories_sources_and_never_opens():
    assert {"device_control", "disk_encryption", "firewall"} <= set(ALERT_CATEGORIES)
    assert "policy" in ALERT_SOURCES
    assert {"device_control.access_requested", "device_control.blocked", "device_control.write_denied"} <= NEVER_OPENS
    assert alert_category("firewall.error") == "firewall"
    assert "network_block" in ALERT_CATEGORIES
    assert alert_category("network_block.stale") == "network_block"
    assert alert_category("device_control.would_block") is None
    assert alert_category("SENSOR-DOWN") == "agent_tamper"


@pytest.mark.parametrize(
    ("snapshot", "expected"),
    [
        ({}, set()),
        ({"firewallPolicy": "x"}, set()),
        ({"firewallPolicy": {"state": "error", "mode": "enforce", "conflicts": "0"}}, {"firewall.error"}),
        ({"firewallPolicy": {"state": "stale", "mode": "audit"}}, {"firewall.stale"}),
        (
            {"firewallPolicy": {"mode": "enforce", "hasError": True, "conflicts": "gpo"}},
            {"firewall.error", "firewall.conflicts"},
        ),
        ({"firewallPolicy": {"state": "error", "mode": "off"}}, set()),
        ({"firewallPolicy": {"state": "unavailable"}}, set()),
    ],
)
def test_firewall_problems(snapshot, expected):
    assert firewall_problems(snapshot) == expected


@pytest.mark.parametrize(
    ("snapshot", "expected"),
    [
        ({}, set()),
        ({"networkBlock": "x"}, set()),
        ({"networkBlock": {"state": "applied", "mode": "enforce"}}, set()),
        ({"networkBlock": {"state": "error", "mode": "enforce"}}, {"network_block.error"}),
        (
            {"networkBlock": {"state": "applied", "mode": "audit", "lastError": "lote recusado"}},
            {"network_block.error"},
        ),
        ({"networkBlock": {"state": "stale", "mode": "audit"}}, {"network_block.stale"}),
        ({"networkBlock": {"state": "error", "mode": "off"}}, set()),
        ({"networkBlock": {"state": "off", "mode": "enforce", "lastError": "x"}}, set()),
        ({"networkBlock": {"state": "unavailable", "lastError": "ilegível"}}, set()),
        ({"networkBlock": {"state": "pending", "mode": "audit"}}, set()),
    ],
)
def test_network_block_problems(snapshot, expected):
    assert network_block_problems(snapshot) == expected


# ------------------------------------------------------------------------------ ponta a ponta


@pytest.fixture
def org(api, gw) -> dict[str, Any]:
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="pc-1")
    return {"tenant": tenant, "device": device, "analyst": login(api, make_user(tenant, "analyst")[1])}


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _alerts(api, token: str, **params: str) -> list[dict[str, Any]]:
    r = api.get("/api/alerts", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()["items"]


def test_feed_rows_become_alerts_with_details_and_typed_columns(api, gw, org):
    now = int(time.time()) - 60
    dev = org["device"]
    _post(
        gw,
        dev,
        [
            ar.item("security_policy_events", win_device("blocked", journal_seq="1"), now),
            ar.item("security_policy_events", win_device("blocked", journal_seq="2"), now + 1),
            ar.item("security_policy_events", win_device("would_block", journal_seq="3"), now + 2),
            ar.item("security_policy_events", win_disk(journal_seq="4", action="unknown_recovery_password"), now + 3),
            ar.item("device_control", linux_device("blocked", 9, instance_id="2-1.3"), now + 4),
        ],
        1,
    )
    # o mesmo evento Linux reenviado noutro lote (producer + seq): uma linha só no data lake
    _post(gw, dev, [ar.item("device_control", linux_device("blocked", 9, instance_id="2-1.3"), now + 4)], 2)
    items = _alerts(api, org["analyst"], source="policy")
    assert sorted(a["policy_id"] for a in items) == [
        "device_control.blocked",
        "device_control.blocked",
        "disk_encryption.unknown_recovery_password",
    ]
    critical = next(a for a in items if a["severity"] == "critical")
    assert critical["category"] == "disk_encryption"
    assert critical["details"]["module"] == "disk_encryption"
    assert critical["details"]["event"]["disk_mount"] == "C:"
    assert [a["policy_id"] for a in _alerts(api, org["analyst"], category="device_control")] == [
        "device_control.blocked",
        "device_control.blocked",
    ]
    detail = api.get(f"/api/alerts/{critical['id']}", headers=auth(org["analyst"])).json()
    assert detail["details"]["event"]["action"] == "unknown_recovery_password"
    ch = clickhouse.client()
    rows = ch.query(
        "SELECT action, device_vid, device_instance_id, device_mode, disk_mount, severity FROM ev_secpolicy FINAL "
        "WHERE device_id = {d:String} ORDER BY observed_at",
        parameters={"d": dev["device_id"]},
    ).result_rows
    assert rows[0][:4] == ("blocked", "0951", r"USB\VID_0951&PID_1666\001A", "enforce")
    assert rows[-1][4:] == ("C:", "alert")
    linux = ch.query(
        "SELECT event_type, vendor_id, instance_id, seq, producer FROM ev_device_control FINAL "
        "WHERE device_id = {d:String}",
        parameters={"d": dev["device_id"]},
    ).result_rows
    assert linux == [("blocked", "0951", "2-1.3", 9, LINUX_PRODUCER)]
    # e a busca tipada
    body = {"feed": "device_control", "filters": [{"field": "instance_id", "op": "eq", "value": "2-1.3"}]}
    r = api.post("/api/search/events", json=body, headers=auth(org["analyst"]))
    assert r.status_code == 200 and len(r.json()["items"]) == 1, r.text
    body = {"feed": "security_policy_events", "filters": [{"field": "device_vid", "op": "eq", "value": "0951"}]}
    r = api.post("/api/search/events", json=body, headers=auth(org["analyst"]))
    assert r.status_code == 200 and len(r.json()["items"]) == 3, r.text


def _status(gw, device: dict[str, Any], firewall: str) -> None:
    body = status_xml(device, f"{ALL_KINDS},firewall_rules", extra=f"/><firewallPolicy {firewall}")
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=body,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def test_the_firewall_entering_a_problem_is_one_platform_alert(api, gw, org):
    dev = org["device"]
    _status(gw, dev, 'state="applied" mode="enforce" rev="r7" conflicts="0"')
    assert _alerts(api, org["analyst"], category="firewall") == []
    _status(gw, dev, 'state="error" mode="enforce" rev="r7" conflicts="0" lastError="nft: falhou"')
    _status(gw, dev, 'state="error" mode="enforce" rev="r7" conflicts="0" lastError="nft: falhou"')  # segue
    [alert] = _alerts(api, org["analyst"], category="firewall")
    assert alert["source"] == "platform" and alert["severity"] == "medium" and alert["policy_id"] == "firewall.error"
    assert alert["details"] == {
        "module": "firewall",
        "event": {"state": "error", "mode": "enforce", "rev": "r7", "conflicts": "0", "lastError": "nft: falhou"},
    }
    # resolve e volta: outro alerta
    _status(gw, dev, 'state="applied" mode="enforce" rev="r7" conflicts="0"')
    _status(gw, dev, 'state="stale" mode="enforce" rev="r7" conflicts="0"')
    _status(gw, dev, 'state="error" mode="enforce" rev="r8" conflicts="0"')
    assert sorted(a["policy_id"] for a in _alerts(api, org["analyst"], category="firewall")) == [
        "firewall.error",
        "firewall.error",
        "firewall.stale",
    ]


def _nb_status(gw, device: dict[str, Any], network_block: str) -> None:
    body = status_xml(device, f"{ALL_KINDS},network_block", extra=f"/><networkBlock {network_block}")
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=body,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def test_the_network_block_entering_a_problem_is_one_platform_alert(api, gw, org):
    dev = org["device"]
    _nb_status(gw, dev, 'state="applied" mode="enforce" dynamicMode="audit" rev="r3" updatedAt="1765000000"')
    assert _alerts(api, org["analyst"], category="network_block") == []
    _nb_status(gw, dev, 'state="error" mode="enforce" dynamicMode="audit" rev="r3" lastError="esquema"')
    _nb_status(gw, dev, 'state="error" mode="enforce" dynamicMode="audit" rev="r3" lastError="esquema"')  # segue
    [alert] = _alerts(api, org["analyst"], category="network_block")
    assert alert["source"] == "platform" and alert["severity"] == "medium"
    assert alert["policy_id"] == "network_block.error" and alert["title"] == "Bloqueio de rede com erro no dispositivo"
    assert alert["details"] == {
        "module": "network_block",
        "event": {"state": "error", "mode": "enforce", "dynamicMode": "audit", "rev": "r3", "lastError": "esquema"},
    }
    # resolve e volta: outro alerta; desligado não alerta
    _nb_status(gw, dev, 'state="applied" mode="enforce" rev="r3"')
    _nb_status(gw, dev, 'state="stale" mode="enforce" rev="r3"')
    _nb_status(gw, dev, 'state="off" mode="off"')
    _nb_status(gw, dev, 'state="unavailable" lastError="ilegível"')
    assert sorted(a["policy_id"] for a in _alerts(api, org["analyst"], category="network_block")) == [
        "network_block.error",
        "network_block.stale",
    ]
    assert _alerts(api, org["analyst"], category="firewall") == []
