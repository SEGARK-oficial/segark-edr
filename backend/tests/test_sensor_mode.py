"""Agent contract §14.2 ``<sensorMode state="degraded" reasons since/>`` (agent docs/COMPATIBILIDADE_KERNEL.md §1):
a host installed with ``--allow-degraded`` on a kernel without the eBPF sensor's minimum runs without the sensor on
purpose and agentd raises no SENSOR-DOWN. The platform shows "sensor em modo degradado: <motivos>" (warning), never
a sensor that went down; without the element the host is in the normal mode."""

import uuid

from openedr.db import session_scope
from openedr.gateway.status_xml import parse_sensor_mode, parse_status
from openedr.models import Device
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_gateway_status import agent_status_xml


def test_the_parser_keeps_the_contract_tokens():
    assert parse_sensor_mode({"state": "degraded", "reasons": "kernel_btf,lockdown", "since": "1761300000"}) == {
        "state": "degraded",
        "reasons": "kernel_btf,lockdown",
        "since": "1761300000",
    }
    # Unknown reason tokens are kept (the list may grow); garbage, duplicates and extra attributes are not.
    assert parse_sensor_mode(
        {"state": "degraded", "reasons": "kernel_btf,<x>,kernel_btf,new_check", "since": "0", "evil": "1"}
    ) == {"state": "degraded", "reasons": "kernel_btf,new_check"}
    assert parse_sensor_mode({"state": "degraded", "reasons": ",".join(f"r{i}" for i in range(20))})["reasons"] == (
        ",".join(f"r{i}" for i in range(8))
    )
    assert parse_sensor_mode({"state": "normal", "reasons": "kernel_btf"}) == {}
    assert parse_sensor_mode({"reasons": "kernel_btf"}) == {}
    assert parse_sensor_mode("x") == {}


def _post(gw, device: dict, fragment: str, sensor: bool) -> None:
    xml = agent_status_xml(device["device_id"], device["tenant_id"])
    if not sensor:  # a degraded host: the sensor service is disabled, agentd has no sensor to report
        start = xml.index("<sensorHealth ")
        xml = xml[:start] + xml[xml.index("/>", start) + 2 :]
    xml = xml.replace("</cs:computerStatus>", f"{fragment}</cs:computerStatus>")
    assert ("sensorHealth" in parse_status(xml.encode()).extensions) is sensor
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def test_a_degraded_host_is_a_warning_with_its_reasons_not_a_sensor_down(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    host = enroll(gw, make_enrollment_token(tenant), hostname="old-kernel")

    def view() -> dict:
        r = api.get(f"/api/devices/{host['device_id']}", headers=auth(admin))
        assert r.status_code == 200, r.text
        return r.json()

    _post(gw, host, '<sensorMode state="degraded" reasons="kernel_btf,lockdown" since="1761300000"/>', sensor=False)
    v = view()
    sensor = {c["key"]: c for c in v["health"]["checks"]}["sensor"]
    assert sensor == {
        "key": "sensor",
        "state": "warning",
        "codes": ["sensor_degraded"],
        "metrics": {"sensorModeReasons": ["kernel_btf", "lockdown"], "sensorModeSince": 1761300000},
    }
    assert v["health"]["state"] == "warning" and v["health"]["reasons"] == ["sensor_degraded"]
    assert v["status"]["sensorMode"] == {"state": "degraded", "reasons": "kernel_btf,lockdown", "since": "1761300000"}
    # The list (SQL twin) agrees: a warning, not bad.
    listed = api.get("/api/devices", params={"health": "warning"}, headers=auth(admin)).json()["items"]
    assert [d["id"] for d in listed] == [host["device_id"]]

    # Fixed kernel, reinstalled without the flag: the element is gone and the sensor is judged again.
    _post(gw, host, "", sensor=True)
    with session_scope() as db:
        assert "sensorMode" not in (db.get(Device, uuid.UUID(host["device_id"])).status_snapshot or {})
    sensor = {c["key"]: c for c in view()["health"]["checks"]}["sensor"]
    assert sensor["codes"] != ["sensor_degraded"]
