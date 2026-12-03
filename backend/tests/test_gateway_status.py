"""computerStatus parsing: the agent's real document, extensions, and hostile XML."""

import uuid

import pytest

from openedr.db import session_scope
from openedr.models import Device
from openedr.timeutil import utc_now
from tests.conftest import enroll, make_enrollment_token, make_tenant


def agent_status_xml(device_id: str, tenant_id: str) -> str:
    """Byte-for-byte the layout of crate 09 mcs_protocol.rs + crate 14 extensions. ``<meta timestamp>`` is the
    host's clock when it sends (loops.rs), so "now" here: a fixed date would be a host whose clock is off
    (device_health ``clock``)."""
    now = utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{now}" softwareVersion="3.0.0"/>'
        "<computerName>web-01</computerName><isServer>false</isServer>"
        "<operatingSystem>Ubuntu 24.04.1 LTS</operatingSystem><kernelVersion>6.8.0-45-generic</kernelVersion>"
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device_id}</deviceId>"
        f"<tenantId>{tenant_id}</tenantId><ipAddresses></ipAddresses><macAddresses></macAddresses>"
        "<products><product>sensor-agentd</product><product>sensor-ebpf</product></products>"
        '<sensorHealth state="running" programsLoaded="179" programsAttached="159" lostSamples="0" '
        'decodeErrors="0" rulesLoaded="133" uptimeSeconds="3600" alertsReceived="4" alertsPendingInJournal="0" '
        'exportDropped="0"/>'
        '<logSources sources="3" active="3" linesRead="100" eventsEmitted="10" dropped="0" parseErrors="0"/>'
        '<policy revApplied="5-abc" revAvailable="5-abc" lastCheck="1792384592" hasError="false" '
        'chunksDownloaded="2" bytesSaved="0" rollbacks="0" '
        'chunkKinds="sensor_rules,telemetry_pack,isolation_exceptions,allowlists,feature_flags,data_collection,antimalware"/>'
        '<datafeed enabled="true" dailyLimitBytes="524288000" telemetryLimitBytes="471859200" usedBytes="69701" '
        'dailyDataLimitExceeded="false" pendingBatches="0" bufferedRows="0" droppedRows="0"/>'
        "</cs:computerStatus>"
    )


def test_capability_gate_survives_optional_extension_budget_pressure():
    from openedr.gateway.status_xml import MAX_EXTENSIONS, parse_status

    optional = "".join(f'<extra{i} value="x"/>' for i in range(MAX_EXTENSIONS))
    xml = agent_status_xml("device", "tenant").replace(
        "</cs:computerStatus>", optional + '<capabilities schema="1" tamperPasswordReset="true"/></cs:computerStatus>'
    )
    report = parse_status(xml.encode())
    assert len(report.extensions) == MAX_EXTENSIONS
    assert report.extensions["capabilities"] == {"schema": "1", "tamperPasswordReset": "true"}


@pytest.fixture
def device(gw):
    return enroll(gw, make_enrollment_token(make_tenant()))


def _post(gw, device, xml: str | bytes):
    return gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )


def test_real_status_document_is_stored_with_extensions(gw, device):
    assert _post(gw, device, agent_status_xml(device["device_id"], device["tenant_id"])).status_code == 200
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        assert d.agent_version == "3.0.0" and d.kernel_version == "6.8.0-45-generic" and d.arch == "x86_64"
        assert d.status_snapshot["products"] == ["sensor-agentd", "sensor-ebpf"]
        assert d.status_snapshot["sensorHealth"]["programsAttached"] == "159"
        assert d.status_snapshot["datafeed"]["dailyDataLimitExceeded"] == "false"
        assert "antimalware" in d.status_snapshot["policy"]["chunkKinds"]
        assert d.last_status_at is not None


def test_queue_loss_counters_are_stored_and_raise_the_health_item(gw, device):
    from openedr import device_health

    xml = agent_status_xml(device["device_id"], device["tenant_id"]).replace(
        'droppedRows="0"/>',
        'droppedRows="0" queueLostBatches="3" queueLostItems="120" queueDropsTtl="1" queueDropsQuota="2" '
        'queueDropsCorrupt="0" queueDropsTooLarge="0"/>',
    )
    assert _post(gw, device, xml).status_code == 200
    with session_scope() as db:
        snap = db.get(Device, uuid.UUID(device["device_id"])).status_snapshot
    assert snap["datafeed"]["queueLostBatches"] == "3" and snap["datafeed"]["queueDropsQuota"] == "2"
    check = device_health._datafeed(snap)
    assert check.state == "warning" and check.codes == ["datafeed_queue_lost"]
    assert check.metrics["queueLostItems"] == 120


def test_runtime_health_extension_survives_authenticated_status(gw, device):
    xml = agent_status_xml(device["device_id"], device["tenant_id"]).replace(
        "</cs:computerStatus>",
        '<health schema="1" coverage="runtime" state="suspicious" at="1792384592"/></cs:computerStatus>',
    )
    assert _post(gw, device, xml).status_code == 200
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        assert d.status_snapshot["health"] == {
            "schema": "1",
            "coverage": "runtime",
            "state": "suspicious",
            "at": "1792384592",
        }


def test_status_for_another_identity_is_rejected(gw, device):
    xml = agent_status_xml(str(uuid.uuid4()), device["tenant_id"])
    assert _post(gw, device, xml).status_code == 400
    xml = agent_status_xml(device["device_id"], str(uuid.uuid4()))
    assert _post(gw, device, xml).status_code == 400


@pytest.mark.parametrize(
    "hostile",
    [
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1"><computerName>&x;</computerName>'
        "</cs:computerStatus>",
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1"><computerName>&lol2;</computerName>'
        "</cs:computerStatus>",
        "<notStatus/>",
        "<<<",
    ],
)
def test_hostile_or_foreign_xml_is_refused(gw, device, hostile):
    assert _post(gw, device, hostile).status_code == 400


def test_utf16_status_is_refused(gw, device):
    xml = agent_status_xml(device["device_id"], device["tenant_id"]).replace('encoding="UTF-8"', 'encoding="UTF-16"')
    assert _post(gw, device, xml.encode("utf-16")).status_code == 400


def test_oversized_status_is_refused(gw, device):
    assert _post(gw, device, "<a>" + "x" * (1024 * 1024 + 10) + "</a>").status_code == 413
