"""Agent contract §14 (Onda 4, W4.1a/W4.1b): the ``<integrity>`` and ``<services>`` elements of the status (the
gateway keeps only the validated tokens), the ``integrity`` and ``services`` checks of device_health and their SQL
twins, and the self-protection alerts ``SENSOR-STOPPING``, ``SENSOR-DOWN`` and ``SENSOR-TAMPER-INTEGRITY`` (one per
device and window)."""

import copy
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import device_health
from openedr.alerts import FeedRow, candidates
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_integrity, parse_services, parse_status
from openedr.models import AuditEvent, Device
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_gateway_status import agent_status_xml

# Every other check healthy and no <update>/<responder>: the integrity and services checks move the state alone.
HEALTHY: dict[str, Any] = {
    "timestamp": "2026-10-24T15:00:00Z",
    "sensorHealth": {"state": "connected", "programsAttached": "80", "lostSamples": "0", "exportDropped": "0"},
    "logSources": {"sources": "0", "active": "0"},
    "policy": {"revApplied": "5-abc", "hasError": "false"},
    "datafeed": {"enabled": "true", "dailyDataLimitExceeded": "false", "droppedRows": "0", "pendingBatches": "0"},
}
NOW = utc_now()
STATUS_AT = NOW - timedelta(seconds=30)
FRESH = str(int(STATUS_AT.timestamp()) - 600)
OLD = str(int(STATUS_AT.timestamp()) - 4 * 3600)

# name: (integrity element, services element, overall state, reason codes, integrity check, services check)
CASES: dict[str, tuple[Any, Any, str, list[str], str, str]] = {
    "older agent (no elements)": (None, None, "good", [], "off", "off"),
    "verified ok": (
        {"state": "ok", "checkedAt": FRESH, "deviations": "0"},
        {"sensorRestarts": "0"},
        "good",
        [],
        "ok",
        "ok",
    ),
    "no result yet": ({"state": "unknown"}, {"sensorRestarts": "0"}, "good", [], "off", "ok"),
    "deviated": (
        {"state": "deviated", "checkedAt": FRESH, "deviations": "1", "manifestVersion": "3.1.0"},
        None,
        "bad",
        ["integrity_deviated"],
        "bad",
        "off",
    ),
    "manifest invalid": (
        {"state": "error", "checkedAt": FRESH, "deviations": "0", "error": "manifest_invalid"},
        None,
        "bad",
        ["integrity_manifest_error"],
        "bad",
        "off",
    ),
    "release key gone": (
        {"state": "error", "error": "key_missing"},
        None,
        "bad",
        ["integrity_manifest_error"],
        "bad",
        "off",
    ),
    "not installed": (
        {"state": "error", "error": "not_installed"},
        None,
        "warning",
        ["integrity_error"],
        "warning",
        "off",
    ),
    "error without a code": ({"state": "error"}, None, "warning", ["integrity_error"], "warning", "off"),
    "timer stopped (stale)": (
        {"state": "ok", "checkedAt": OLD},
        None,
        "warning",
        ["integrity_stale"],
        "warning",
        "off",
    ),
    "ok without checkedAt": ({"state": "ok"}, None, "warning", ["integrity_stale"], "warning", "off"),
    "restart loop": (
        {"state": "ok", "checkedAt": FRESH},
        {"sensorRestarts": "4", "lastSensorDown": FRESH, "lastDownReason": "killed"},
        "warning",
        ["sensor_restart_loop"],
        "ok",
        "warning",
    ),
    "two restarts": ({"state": "ok", "checkedAt": FRESH}, {"sensorRestarts": "2"}, "good", [], "ok", "ok"),
    # Agent pacote 5: announced restarts (content sensors the policy asked for) are information, not a loop.
    "planned restarts only": (
        {"state": "ok", "checkedAt": FRESH},
        {"sensorRestarts": "0", "sensorPlannedRestarts": "5"},
        "good",
        [],
        "ok",
        "ok",
    ),
    "deviated and looping": (
        {"state": "deviated", "checkedAt": FRESH, "deviations": "3"},
        {"sensorRestarts": "9"},
        "bad",
        ["integrity_deviated", "sensor_restart_loop"],
        "bad",
        "warning",
    ),
    "unknown state token": ({"state": "tampered"}, None, "unknown", ["integrity_state_unknown"], "unknown", "off"),
    "nothing recognised": ({}, None, "unknown", ["integrity_state_unknown"], "unknown", "off"),
    "not an element": ("ok", "3", "good", [], "off", "off"),
    # audit B4: "unknown" is only the first minutes after boot; a sensor up for hours means no result is coming
    "unknown after 3 h of uptime": (
        ({"state": "unknown"}, {"sensorHealth": {"uptimeSeconds": str(4 * 3600)}}),
        None,
        "warning",
        ["integrity_unknown_too_long"],
        "warning",
        "off",
    ),
    "unknown, sensor up 1 h": (
        ({"state": "unknown"}, {"sensorHealth": {"uptimeSeconds": "3600"}}),
        None,
        "good",
        [],
        "off",
        "off",
    ),
    # round 2 contract: the retained manifest's hash matches no release this platform published
    "manifest not published here": (
        ({"state": "ok", "checkedAt": FRESH, "manifestSha256": "ab" * 32}, {"integrityManifest": "unknown"}),
        None,
        "bad",
        ["integrity_unknown_manifest"],
        "bad",
        "off",
    ),
    "manifest published here": (
        ({"state": "ok", "checkedAt": FRESH, "manifestSha256": "ab" * 32}, {"integrityManifest": "known"}),
        None,
        "good",
        [],
        "ok",
        "off",
    ),
    # audit B4: the element was reported before and is gone now (self-protection off, a tampered agentd)
    "element gone after being reported": (
        (None, {"integritySeenAt": FRESH}),
        None,
        "warning",
        ["integrity_missing"],
        "warning",
        "off",
    ),
}


def _device(tenant: uuid.UUID, integrity: Any, services: Any, hostname: str) -> uuid.UUID:
    snapshot = copy.deepcopy(HEALTHY)
    if isinstance(integrity, tuple):  # (element, extra snapshot keys merged in)
        integrity, extra = integrity
        for key, value in extra.items():
            snapshot[key] = {**snapshot[key], **value} if isinstance(snapshot.get(key), dict) else value
    if integrity is not None:
        snapshot["integrity"] = integrity
    if services is not None:
        snapshot["services"] = services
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
    return {name: _device(tenant, c[0], c[1], f"sp-{i:02d}") for i, (name, c) in enumerate(CASES.items())}


@pytest.mark.parametrize("name", list(CASES))
def test_integrity_and_services_checks_and_their_sql_twins_agree(case_devices, name):
    _, _, expected, reasons, integrity_state, services_state = CASES[name]
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, case_devices[name])
        health = device_health.evaluate(device, NOW, timeout)
        sql = db.execute(
            select(
                device_health.state_expr(NOW, timeout),
                device_health.integrity_bad_expr(),
                device_health.integrity_warning_expr(),
                device_health.integrity_unknown_expr(),
                device_health.services_warning_expr(),
            ).where(Device.id == device.id)
        ).one()
    assert health.state == expected, health.checks
    assert sql[0] == expected
    assert health.reasons == reasons
    checks = {c.key: c for c in health.checks}
    assert checks["integrity"].state == integrity_state
    assert checks["services"].state == services_state
    assert (bool(sql[1]), bool(sql[2]), bool(sql[3])) == (
        integrity_state == "bad",
        integrity_state == "warning",
        integrity_state == "unknown",
    )
    assert bool(sql[4]) == (services_state == "warning")


def test_checks_metrics_and_without_a_status():
    tenant = make_tenant()
    with session_scope() as db:
        dev = db.get(
            Device,
            _device(
                tenant,
                {"state": "deviated", "checkedAt": FRESH, "deviations": "2", "manifestVersion": "3.1.0-dev.7"},
                {"sensorRestarts": "1", "lastSensorDown": FRESH, "lastDownReason": "stopped"},
                "metrics",
            ),
        )
        assert device_health.integrity_check(dev).metrics == {
            "integrityState": "deviated",
            "checkedAt": int(FRESH),
            "deviations": 2,
            "manifestVersion": "3.1.0-dev.7",
            "integrityError": None,
        }
        assert device_health.services_check(dev).metrics == {
            "sensorRestarts": 1,
            "lastSensorDown": int(FRESH),
            "lastDownReason": "stopped",
        }
        dev.last_status_at = None
        assert device_health.integrity_check(dev).codes == ["no_data"]
        assert device_health.services_check(dev).state == "unknown"


def test_parsers_keep_only_tokens_and_numbers():
    assert parse_integrity(None) is None
    assert parse_integrity(
        {"state": "deviated", "checkedAt": "1761300000", "deviations": "1", "manifestVersion": "3.1.0", "x": "y"}
    ).snapshot() == {"state": "deviated", "checkedAt": "1761300000", "deviations": "1", "manifestVersion": "3.1.0"}
    odd = parse_integrity(
        {"state": "<b>", "checkedAt": "-1", "deviations": "x", "manifestVersion": "1 2", "error": "io"}
    )
    assert odd.snapshot() == {}, "nothing recognised, and error only with state=error"
    assert parse_integrity({"state": "error", "error": "manifest_invalid"}).snapshot() == {
        "state": "error",
        "error": "manifest_invalid",
    }
    assert parse_integrity({"state": "error", "error": "rm -rf"}).snapshot() == {"state": "error"}
    assert parse_services(
        {"sensorRestarts": "3", "lastSensorDown": "1761300000", "lastDownReason": "killed"}
    ).snapshot() == {
        "sensorRestarts": "3",
        "lastSensorDown": "1761300000",
        "lastDownReason": "killed",
    }
    assert parse_services({"sensorRestarts": "²", "lastSensorDown": "0", "lastDownReason": "zapped"}).snapshot() == {}
    assert parse_services({"sensorRestarts": "0", "sensorPlannedRestarts": "2", "x": "1"}).snapshot() == {
        "sensorRestarts": "0",
        "sensorPlannedRestarts": "2",
    }
    assert parse_services({"sensorPlannedRestarts": "-1"}).snapshot() == {}


def test_gateway_stores_the_validated_elements(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    xml = agent_status_xml(device["device_id"], device["tenant_id"]).replace(
        "</cs:computerStatus>",
        '<integrity state="deviated" checkedAt="1761300000" deviations="1" manifestVersion="3.1.0-dev.7" junk="x"/>'
        '<services sensorRestarts="5" lastSensorDown="1761300120" lastDownReason="&lt;b&gt;"/>'
        "</cs:computerStatus>",
    )
    report = parse_status(xml.encode())
    assert report.extensions["integrity"] == {
        "state": "deviated",
        "checkedAt": "1761300000",
        "deviations": "1",
        "manifestVersion": "3.1.0-dev.7",
    }
    assert report.extensions["services"] == {"sensorRestarts": "5", "lastSensorDown": "1761300120"}
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        assert d.status_snapshot["integrity"]["state"] == "deviated"
        health = device_health.evaluate(d, utc_now(), get_settings().presence_timeout_s)
        assert "integrity_deviated" in health.reasons and "sensor_restart_loop" in health.reasons


# ------------------------------------------------------------------------------ alerts (contract §14.4)


def _row(alert_id: str, ts: int, policy: str, details: str, subject: str, parent_exe: str = "") -> dict[str, Any]:
    row = ar.detection(alert_id, 812, "high", name=policy, mitre="T1562.001", exe="/opt/sensor-spl/bin/x", ts=ts)
    row["columns"].update(policy_id=policy, details=details, subject=subject, parent_exe=parent_exe)
    return row


STOPPING = "sinal=15 (SIGTERM) remetente_pid=1 remetente_uid=0 comm=systemd via_systemd=true"
DOWN = (
    "motivo=stopped unit=sensor-ebpf.service calado_s=31 ativo=inactive sub=dead resultado=success codigo=1 "
    "status=0 reinicios=0"
)
TAMPER = (
    "estado=deviated manifesto=3.1.0-dev.7 desvios=1 verificado_em=1761300000 caminhos: "
    "/opt/sensor-spl/bin/sensor_daemon (modified)"
)


def _feed_rows(rows: list[dict[str, Any]], at: int) -> list[FeedRow]:
    return [
        FeedRow(
            feed="detections",
            columns=r["columns"],
            event_id=r["columns"]["alert_id"],
            observed_at=datetime.fromtimestamp(at, UTC),
        )
        for r in rows
    ]


def test_self_protection_alerts_have_their_titles_and_fields():
    at = 1_761_300_000
    out = {
        a["policy_id"]: a
        for a in candidates(
            _feed_rows(
                [
                    _row("a1-1", at, "SENSOR-STOPPING", STOPPING, "systemd"),
                    _row("a1-2", at, "SENSOR-DOWN", DOWN, "stopped"),
                    _row("a1-3", at, "SENSOR-TAMPER-INTEGRITY", TAMPER, "3.1.0-dev.7"),
                ],
                at,
            )
        )
    }
    stop = out["SENSOR-STOPPING"]
    assert (stop["severity"], stop["group_key"], stop["mitre"]) == ("high", "SENSOR-STOPPING", ["T1562.001"])
    assert stop["title"] == "Sensor parando (systemctl stop ou desligamento)"
    assert (stop["summary"]["sender_pid"], stop["summary"]["sender_comm"], stop["summary"]["via_systemd"]) == (
        "1",
        "systemd",
        "true",
    )
    assert stop["external_id"] == f"SENSOR-STOPPING:{at // 600}"
    down = out["SENSOR-DOWN"]
    assert down["title"] == "Sensor fora do ar: parado"
    assert (down["summary"]["down_reason"], down["summary"]["unit"], down["summary"]["silent_s"]) == (
        "stopped",
        "sensor-ebpf.service",
        "31",
    )
    tamper = out["SENSOR-TAMPER-INTEGRITY"]
    assert tamper["title"] == "Integridade do agente violada (1 arquivo(s))"
    assert tamper["summary"]["manifest_version"] == "3.1.0-dev.7"
    assert tamper["summary"]["deviated_paths"] == "/opt/sensor-spl/bin/sensor_daemon (modified)"
    assert tamper["external_id"] == f"SENSOR-TAMPER-INTEGRITY:3.1.0-dev.7:{at // 86400}"
    # a hostile reason never becomes the title
    odd = candidates(_feed_rows([_row("a1-4", at, "SENSOR-DOWN", "motivo=<script> unit=x", "x")], at))[0]
    assert odd["title"] == "Sensor fora do ar: motivo desconhecido" and odd["summary"]["down_reason"] == "unknown"
    kill = candidates(
        _feed_rows(
            [_row("a1-5", at, "SENSOR-STOPPING", STOPPING.replace("via_systemd=true", "via_systemd=false"), "bash")], at
        )
    )[0]
    assert kill["title"] == "Sensor parando (sinal de outro processo)"


def test_self_protection_alerts_are_one_per_device_and_window(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    analyst = login(api, make_user(tenant, "analyst")[1])
    base = (int(time.time()) - 7200) // 600 * 600
    rows = [
        _row("b-1", base + 10, "SENSOR-STOPPING", STOPPING, "systemd"),
        _row("b-2", base + 40, "SENSOR-DOWN", DOWN, "stopped"),
        _row("b-3", base + 200, "SENSOR-STOPPING", STOPPING, "systemd"),  # same window: no second alert
        _row("b-4", base + 700, "SENSOR-STOPPING", STOPPING, "systemd"),  # next window
        _row("b-5", base + 50, "SENSOR-TAMPER-INTEGRITY", TAMPER, "3.1.0-dev.7"),
        _row("b-6", base + 3000, "SENSOR-TAMPER-INTEGRITY", TAMPER, "3.1.0-dev.7"),  # same version and day
    ]
    for i, batch in enumerate([rows[:3], rows]):  # a redelivery of the first batch inside the second
        body, headers = feed_request(device, batch, batch_id=i + 1)
        r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
        assert r.status_code == 202, r.text

    def count(policy: str) -> int:
        items = api.get("/api/alerts", params={"status": "", "policy_id": policy}, headers=auth(analyst)).json()
        return len(items["items"])

    assert count("SENSOR-STOPPING") == 2
    assert count("SENSOR-DOWN") == 1
    tamper_days = {(base + 50) // 86400, (base + 3000) // 86400}
    assert count("SENSOR-TAMPER-INTEGRITY") == len(tamper_days)


def test_a_new_tamper_the_same_day_updates_and_reopens_the_alert(api, gw):
    """Audit M5: one SENSOR-TAMPER-INTEGRITY per device, manifest and day, but a new tamper is never swallowed:
    latest details, last_seen and occurrences move, and a closed alert opens again (audited). A redelivered batch
    changes nothing."""
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    analyst = login(api, make_user(tenant, "analyst")[1])
    day = (int(time.time()) - 3 * 3600) // 86400 * 86400
    first = _row("t-1", day + 60, "SENSOR-TAMPER-INTEGRITY", TAMPER, "3.1.0-dev.7")
    later = TAMPER.replace("desvios=1", "desvios=2").replace(
        "(modified)", "(modified); /opt/sensor-spl/bin/sensor-agentd (modified)"
    )
    second = _row("t-2", day + 120, "SENSOR-TAMPER-INTEGRITY", later, "3.1.0-dev.7")

    def send(rows: list[dict[str, Any]], batch_id: int) -> None:
        body, headers = feed_request(device, rows, batch_id=batch_id)
        r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
        assert r.status_code == 202, r.text

    def alerts() -> list[dict[str, Any]]:
        params = {"status": "", "policy_id": "SENSOR-TAMPER-INTEGRITY"}
        return api.get("/api/alerts", params=params, headers=auth(analyst)).json()["items"]

    send([first], 1)
    [alert] = alerts()
    url = f"/api/alerts/{alert['id']}"
    r = api.patch(url, json={"status": "resolved", "resolution": "reinstalled"}, headers=auth(analyst))
    assert r.status_code == 200 and r.json()["status"] == "resolved"

    send([second], 2)
    [again] = alerts()
    assert again["id"] == alert["id"] and again["status"] == "new"
    detail = api.get(url, headers=auth(analyst)).json()
    assert detail["summary"]["occurrences"] == "2" and detail["summary"]["deviations"] == "2"
    assert "sensor-agentd" in detail["summary"]["deviated_paths"]
    assert detail["closed_at"] is None and detail["last_seen"] > alert["last_seen"]
    with session_scope() as db:
        # this tenant's only: other tests (RansomGuard) reopen alerts too
        reopen = (
            db.execute(select(AuditEvent).where(AuditEvent.action == "alert.reopen", AuditEvent.tenant_id == tenant))
            .scalars()
            .all()
        )
        assert [e.target_id for e in reopen] == [alert["id"]]
        assert reopen[0].detail["previous_status"] == "resolved"

    send([second], 2)  # the same batch delivered again
    assert api.get(url, headers=auth(analyst)).json()["summary"]["occurrences"] == "2"
    # two tampers of the same day in one batch: both counted, the latest details kept
    third = _row("t-3", day + 200, "SENSOR-TAMPER-INTEGRITY", TAMPER, "3.1.0-dev.7")
    fourth = _row("t-4", day + 300, "SENSOR-TAMPER-INTEGRITY", later, "3.1.0-dev.7")
    send([fourth, third], 3)
    detail = api.get(url, headers=auth(analyst)).json()
    assert detail["summary"]["occurrences"] == "4" and detail["summary"]["deviations"] == "2"
    assert len(alerts()) == 1


def test_the_gateway_remembers_an_integrity_element_and_its_disappearance_warns(api, gw):
    """Audit B4: the platform keeps ``integritySeenAt`` across statuses; a status without ``<integrity>`` after one
    with it makes the check a warning (``integrity_missing``)."""
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    base = agent_status_xml(device["device_id"], device["tenant_id"])
    with_element = base.replace(
        "</cs:computerStatus>",
        f'<integrity state="ok" checkedAt="{int(time.time()) - 60}" deviations="0"/></cs:computerStatus>',
    )
    headers = {"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"}
    for xml in (base, with_element, base, base):
        assert gw.post(f"/devices/{device['device_id']}/status", content=xml, headers=headers).status_code == 200
        with session_scope() as db:
            d = db.get(Device, uuid.UUID(device["device_id"]))
            check = device_health.integrity_check(d)
            seen = d.status_snapshot.get(device_health.INTEGRITY_SEEN)
        if xml is base and seen is None:
            assert check.state == "off" and check.codes == ["integrity_unreported"]  # never reported: an old agent
    assert seen is not None and check.state == "warning" and check.codes == ["integrity_missing"]
