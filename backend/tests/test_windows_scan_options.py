"""Varredura do Windows com memória e boot (agent PR #137): ScanNow ``memory``/``boot`` e agenda
``scan_memory``/``scan_boot`` só para quem anuncia ``scanMemory``/``scanBoot`` em ``<capabilities schema="1">`` (os
agentes anteriores recusam campos desconhecidos), a forma canônica sem falso, e as linhas de ``av_events`` de memória
(``target_kind=process``, ``pid``, ``scan_type=memory``, ``region``) e de boot (``target_kind=boot``) no Data Lake,
no alerta e na busca."""

import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from openedr import actions, alerts, clickhouse
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import Device, DevicePolicy, PolicyChunk
from openedr.policy import compiler
from openedr.policy import types as T
from openedr.policy.schemas import normalise
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

CAPS_OLD = '<capabilities schema="1" liveQuery="true" quarantine="true" scan="true" isolationExpiry="true"/>'
CAPS_MEM = '<capabilities schema="1" scan="true" scanMemory="true"/>'
CAPS_BOTH = '<capabilities schema="1" scan="true" scanMemory="true" scanBoot="true"/>'


def _status(gw, device: dict, extra: str, os_name: str = "Windows 11", kinds: str = "antimalware") -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="2026-11-09T10:00:00Z" softwareVersion="1.0.0"/>'
        f"<computerName>WIN-01</computerName><operatingSystem>{os_name}</operatingSystem>{extra}"
        f'<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
        f'rollbacks="0" chunkKinds="{kinds}"/>'
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device['device_id']}</deviceId>"
        f"<tenantId>{device['tenant_id']}</tenantId>"
        "</cs:computerStatus>"
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------------------ ScanNow (ação)


def test_the_payload_omits_false_and_takes_only_real_booleans():
    v = actions.validate_payload
    assert v("AV", "ScanNow", {"memory": False, "boot": False})[0] == {}, "falso é a forma antiga: fora do JSON"
    assert v("AV", "ScanNow", {"name": "quick", "memory": True})[0] == {"name": "quick", "memory": True}
    assert v("AV", "ScanNow", {"memory": True, "boot": True})[0] == {"memory": True, "boot": True}
    for bad in ({"memory": "yes"}, {"boot": 1}, {"memory": "true"}, {"process": True}):
        with pytest.raises(ApiError) as exc:
            v("AV", "ScanNow", bad)
        assert exc.value.code == "invalid_payload", bad


def test_the_options_follow_the_announced_capabilities():
    both = {"schema": "1", "scanMemory": "true", "scanBoot": "true"}
    err = actions.scan_option_error
    assert err("windows", "AV", "ScanNow", {"memory": True, "boot": True}, both) is None
    assert err("windows", "AV", "ScanNow", {}, {}) is None, "sem os membros: a varredura de sempre"
    assert "scanMemory" in err("windows", "AV", "ScanNow", {"memory": True}, {"schema": "1", "scan": "true"})
    assert "scanBoot" in err("windows", "AV", "ScanNow", {"boot": True}, {"schema": "1", "scanMemory": "true"})
    assert err("windows", "AV", "ScanNow", {"memory": True}, {"schema": "2", "scanMemory": "true"}) is not None
    assert err("windows", "AV", "ScanNow", {"memory": True}, None) is not None, "sem anúncio = não suporta"
    assert "Windows" in err("linux", "AV", "ScanNow", {"memory": True}, both)
    assert err("windows", "CORE", "Cancel", {"memory": True}, {}) is None
    assert actions.scan_options_supported("windows", both) == {"memory": True, "boot": True}
    assert actions.scan_options_supported("linux", both) == {"memory": False, "boot": False}
    assert actions.platform_payload_code("windows", "AV", "ScanNow", {"memory": True}, {}) == "scan_option_unsupported"
    assert actions.platform_payload_code("windows", "AV", "ScanNow", {"paths": ["/x"]}, {}) == "unsupported_on_windows"


def test_scan_now_with_memory_and_boot_is_queued_only_for_an_agent_that_announces_them(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    win = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="win-scan")
    linux = enroll(gw, make_enrollment_token(tenant), hostname="lnx-scan")
    url = f"/api/devices/{win['device_id']}/actions"

    def post(device_url: str, payload: dict[str, Any]):
        body = {"app_id": "AV", "kind": "ScanNow", "payload": payload, "reason": "varredura completa"}
        return api.post(device_url, headers=auth(admin), json=body)

    _status(gw, win, CAPS_OLD)
    r = post(url, {"memory": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "scan_option_unsupported", r.text
    assert "scanMemory" in r.text
    r = post(url, {"memory": False, "boot": False})
    assert r.status_code == 201, r.text
    assert r.json()["payload"] == {}, "o agente anterior recebe exatamente a forma antiga"

    _status(gw, win, CAPS_MEM)
    assert post(url, {"memory": True}).status_code == 201
    r = post(url, {"memory": True, "boot": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "scan_option_unsupported", r.text
    assert "scanBoot" in r.text

    _status(gw, win, CAPS_BOTH)
    r = post(url, {"name": "quick", "memory": True, "boot": True})
    assert r.status_code == 201, r.text
    assert r.json()["payload"] == {"name": "quick", "memory": True, "boot": True}

    r = post(f"/api/devices/{linux['device_id']}/actions", {"boot": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "scan_option_unsupported", r.text

    # em lote: o mesmo portão, por dispositivo, com o motivo claro
    old = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="win-old")
    _status(gw, old, CAPS_OLD)
    bulk = {
        "app_id": "AV",
        "kind": "ScanNow",
        "reason": "frota",
        "payload": {"memory": True},
        "device_ids": [win["device_id"], old["device_id"]],
    }
    r = api.post("/api/devices/bulk-actions", headers=auth(admin), json=bulk)
    assert r.status_code == 201, r.text
    assert [a["device_id"] for a in r.json()["created"]] == [win["device_id"]]
    assert r.json()["skipped"] == [{"device_id": old["device_id"], "reason": "scan_option_unsupported"}]


# ------------------------------------------------------------------------------ agenda (política)


def test_the_stored_schedule_is_explicit_and_a_fixed_point_while_the_shared_chunk_keeps_the_old_shape():
    content = T.normalise_content(
        "threat_protection", {"antimalware": {"scheduled": {"enabled": True, "scan_memory": True}}}
    )
    scheduled = content["antimalware"]["scheduled"]
    assert (scheduled["scan_memory"], scheduled["scan_boot"]) == (True, False), "guardados explícitos"
    assert T.normalise_content("threat_protection", content) == content
    chunk = T.chunks_for("threat_protection", content)["antimalware"]
    assert "scan_memory" not in chunk["scheduled"] and "scan_boot" not in chunk["scheduled"]
    # uma versão salva antes dos campos continua igual (ausente = falso)
    legacy = json.loads(json.dumps(content))
    del legacy["antimalware"]["scheduled"]["scan_memory"], legacy["antimalware"]["scheduled"]["scan_boot"]
    assert T.normalise_content("threat_protection", legacy) == legacy
    # o espelho do chunk: falso sai do JSON, verdadeiro fica (sensor_wire skip_serializing_if = is_false)
    base = {"v": 1, "scheduled": {"name": "s", "days": ["monday"], "time": "02:30"}}
    assert (
        "scan_memory"
        not in normalise("antimalware", {**base, "scheduled": {**base["scheduled"], "scan_memory": False}})["scheduled"]
    )
    out = normalise("antimalware", {**base, "scheduled": {**base["scheduled"], "scan_memory": True, "scan_boot": True}})
    assert (out["scheduled"]["scan_memory"], out["scheduled"]["scan_boot"]) == (True, True)
    with pytest.raises(Exception, match="scan_boot"):
        normalise("antimalware", {**base, "scheduled": {**base["scheduled"], "scan_boot": "yes"}})


def test_the_console_form_marks_the_members_as_windows_only():
    fields = {tuple(f["path"]): f for f in T.fields("threat_protection")}
    for key in ("scan_memory", "scan_boot"):
        f = fields[("antimalware", "scheduled", key)]
        assert (f["type"], f["platforms"], f["recommended"], f["absent"]) == ("bool", ["windows"], False, False)
        assert "no_effect" not in f  # every supported Windows agent announces scanMemory/scanBoot


def _chunk(device: dict[str, Any], kind: str = "antimalware") -> dict[str, Any] | None:
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == kind), None)
        return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content)


def test_only_a_windows_agent_that_announces_them_gets_the_members_in_its_chunk(api, gw):
    tenant = make_tenant()
    h = auth(login(api, make_user(tenant, "admin")[1]))
    assert api.get("/api/policies", headers=h).status_code == 200  # políticas base
    able = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="win-able")
    mem_only = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="win-mem")
    old = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="win-old")
    for device, caps in ((able, CAPS_BOTH), (mem_only, CAPS_MEM), (old, CAPS_OLD)):
        _status(gw, device, caps)
        assert "scan_memory" not in json.dumps(_chunk(device)), "a política base não pede memória"

    p = api.post(
        "/api/policies", json={"name": "win", "type": "threat_protection", "device_type": "workstation"}, headers=h
    )
    assert p.status_code == 201, p.text
    pid = p.json()["id"]
    r = api.put(f"/api/policies/{pid}/targets", json={"targets": [{"type": "all", "value": ""}]}, headers=h)
    assert r.status_code == 200, r.text
    scheduled = {"enabled": True, "days": ["sunday"], "time": "03:00", "scan_memory": True, "scan_boot": True}
    r = api.post(
        f"/api/policies/{pid}/versions",
        json={"content": {"antimalware": {"scheduled": scheduled}}, "note": "m"},
        headers=h,
    )
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{pid}/versions/2/publish", headers=h)
    assert r.status_code == 200, r.text

    shared = _chunk(old)
    assert "scan_memory" not in shared["scheduled"], "o agente anterior recusaria o chunk"
    assert shared["scheduled"]["enabled"] is True
    assert _chunk(able) == {**shared, "scheduled": {**shared["scheduled"], "scan_memory": True, "scan_boot": True}}
    assert _chunk(mem_only) == {**shared, "scheduled": {**shared["scheduled"], "scan_memory": True}}
    # o agente anuncia depois de atualizado: recompilado no mesmo relatório
    _status(gw, old, CAPS_BOTH)
    assert _chunk(old) == _chunk(able)


def test_the_linux_agent_never_gets_the_members_whatever_it_announces():
    announced = compiler.scan_options_announced
    caps = {"schema": "1", "scanMemory": "true", "scanBoot": "true"}
    assert announced(Device(os="linux", status_snapshot={"capabilities": caps})) == ()
    assert announced(Device(os="windows", status_snapshot={"capabilities": {**caps, "schema": "2"}})) == ()
    assert announced(Device(os="windows", status_snapshot=None)) == ()
    assert announced(Device(os="windows", status_snapshot={"capabilities": {"schema": "1", "scanBoot": "true"}})) == (
        "scan_boot",
    )


# ------------------------------------------------------------------------------ av_events de memória e boot


def _row(columns: dict[str, str]) -> alerts.FeedRow:
    return alerts.FeedRow("av_events", columns, "e-scan-1", datetime.now(UTC))


SCAN = {"schema": "1", "kind": "clean", "threat_type": "malware", "succeeded": "false", "trigger": "scan_now"}
MEMORY = {
    **SCAN,
    "event_id": "win-scan-a-d1",
    "threat_name": "Test/Memory",
    "path": r"C:\Windows\notepad.exe",
    "target_kind": "process",
    "target_path": r"C:\Windows\notepad.exe",
    "scan_type": "memory",
    "region": "0x1f0000",
    "pid": "4242",
}
BOOT_ROW = {
    **SCAN,
    "event_id": "win-scan-a-d2",
    "threat_name": "Test/Boot",
    "path": r"\\.\PhysicalDrive0",
    "target_kind": "boot",
    "target_path": r"\\.\PhysicalDrive0",
    "scan_type": "boot",
    "region": "mbr",
}


def test_a_memory_detection_targets_the_scanned_process_and_a_boot_one_the_disk():
    mem = alerts._from_av(MEMORY, _row(MEMORY))
    assert mem["title"] == "Malware na memória de um processo: Test/Memory" and mem["severity"] == "critical"
    ctx = mem["summary"]["context"]
    assert ctx["target"] == {
        "kind": "process",
        "path": r"C:\Windows\notepad.exe",
        "address": "",
        "port": "",
        "region": "0x1f0000",
        "pid": 4242,
    }
    assert ctx["process"]["pid"] is None, "o processo varrido é o alvo, não um ator"
    assert (mem["summary"]["target_kind"], mem["summary"]["region"], mem["summary"]["scan_type"]) == (
        "process",
        "0x1f0000",
        "memory",
    )
    boot = alerts._from_av(BOOT_ROW, _row(BOOT_ROW))
    assert boot["title"] == "Malware no setor de boot: Test/Boot"
    assert boot["summary"]["context"]["target"] == {
        "kind": "boot",
        "path": r"\\.\PhysicalDrive0",
        "address": "",
        "port": "",
        "region": "mbr",
    }
    # a linha de arquivo não muda
    file_row = {**SCAN, "threat_name": "EICAR", "path": r"C:\x.exe", "target_kind": "file", "target_path": r"C:\x.exe"}
    a = alerts._from_av(file_row, _row(file_row))
    assert a["title"] == "Malware: EICAR (não removido)"
    assert "region" not in a["summary"] and "region" not in a["summary"]["context"]["target"]
    # target_kind sem o scan_type correspondente não vira varredura de memória
    assert alerts.scan_target({"target_kind": "process", "scan_type": "on_demand"}) is None
    assert alerts.scan_target({"target_kind": "file", "scan_type": "memory"}) is None


def test_memory_and_boot_rows_reach_the_data_lake_the_alert_and_the_search(api, gw):
    tenant = make_tenant()
    analyst = login(api, make_user(tenant, "analyst")[1])
    win = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="win-lake")
    now = int(time.time())
    items = [ar.item("av_events", MEMORY, now), ar.item("av_events", BOOT_ROW, now)]
    body, headers = feed_request(win, items)
    r = gw.post(f"/devices/{win['device_id']}/feeds/x", content=body, headers=headers)
    assert r.status_code == 202, r.text

    rows = (
        clickhouse.client()
        .query(
            "SELECT agent_event_id, target_kind, pid, scan_type, region, target_path FROM ev_av FINAL "
            "WHERE device_id = {d:String} ORDER BY agent_event_id",
            parameters={"d": win["device_id"]},
        )
        .result_rows
    )
    assert rows == [
        ("win-scan-a-d1", "process", 4242, "memory", "0x1f0000", r"C:\Windows\notepad.exe"),
        ("win-scan-a-d2", "boot", 0, "boot", "mbr", r"\\.\PhysicalDrive0"),
    ]

    r = api.get("/api/alerts", params={"status": ""}, headers=auth(analyst))
    assert r.status_code == 200, r.text
    listed = {a["external_id"]: a for a in r.json()["items"]}
    assert listed["win-scan-a-d1"]["summary"]["region"] == "0x1f0000"
    detail = api.get(f"/api/alerts/{listed['win-scan-a-d2']['id']}", headers=auth(analyst)).json()
    assert detail["context"]["target"]["kind"] == "boot" and detail["context"]["target"]["region"] == "mbr"

    schema = api.get("/api/search/schema", headers=auth(analyst)).json()["feeds"]
    assert {"region", "target_kind", "scan_type", "pid"} <= {f["name"] for f in schema["av_events"]["fields"]}
