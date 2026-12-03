"""Contract §12 (W4.8, agent round 1 of wave 4): the sensor's drops judged per window, log sources that
do not exist on the distribution, the host identity of the status and the ``SENSOR-ALERTS-DROPPED`` alert."""

import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import device_health
from openedr.alerts import dropped_rules
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_sensor_counters, parse_status
from openedr.models import Device
from openedr.sensor_window import sensor_window
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_device_health import ONLINE, _device, snap

# ------------------------------------------------------------------------------ the window (pure)

NEW_AGENT = {
    "state": "connected",
    "uptimeSeconds": "7200",
    "lostSamples": "0",
    "exportDropped": "10478",
    "alertsDropped": "67",
    "alertsDroppedHigh": "0",
    "eventsDroppedRate": "10409",
    "eventsDroppedQueue": "0",
    "eventsDroppedDisconnected": "2",
    "bootId": "18f0c2a9b1e4d3c21a2b",
}


def test_window_is_the_difference_with_the_previous_status():
    later = {**NEW_AGENT, "uptimeSeconds": "8100", "alertsDropped": "70", "eventsDroppedRate": "10500"}
    w = sensor_window(NEW_AGENT, later, utc_now() - timedelta(minutes=15))
    assert w is not None
    assert (w["split"], w["alertsDropped"], w["eventsDropped"], w["restarted"], w["first"]) == (
        "true",
        "3",
        "91",
        "false",
        "false",
    )
    assert w["since"].endswith("Z")
    quiet = sensor_window(later, {**later, "uptimeSeconds": "9000"}, utc_now())
    assert quiet is not None and (quiet["alertsDropped"], quiet["eventsDropped"], quiet["exportDropped"]) == (
        "0",
        "0",
        "0",
    )


LOWER = {"alertsDropped": "5", "exportDropped": "5", "eventsDroppedRate": "0", "eventsDroppedDisconnected": "0"}
T1, T2 = "2026-10-23T15:00:00Z", "2026-10-23T15:15:00Z"


@pytest.mark.parametrize(
    "restart",
    [
        {"bootId": "aaaa", **LOWER},  # another run of the sensor
        {"uptimeSeconds": "60", **LOWER},  # up for less time than before
    ],
)
def test_a_sensor_restart_zeroes_the_base(restart):
    w = sensor_window(NEW_AGENT, {**NEW_AGENT, **restart}, utc_now(), previous_timestamp=T1, current_timestamp=T2)
    assert w is not None and w["restarted"] == "true"
    assert w["alertsDropped"] == "5"


PREVIOUS_WINDOW = {"split": "true", "alertsDropped": "3", "alertsDroppedHigh": "1", "eventsDropped": "0"}


@pytest.mark.parametrize(
    ("current", "timestamps"),
    [
        # Lower counters without a new bootId nor a lower uptime: a status delivered out of order.
        ({**LOWER, "uptimeSeconds": "7300"}, (T1, T2)),
        # A "restart" carried by an OLDER status (a late status of the previous run).
        ({"bootId": "aaaa", **LOWER}, (T2, T1)),
        ({"uptimeSeconds": "60", **LOWER}, (T2, T1)),
    ],
)
def test_a_status_out_of_order_is_never_a_restart(current, timestamps):
    """Review item 8: only a newer status with a new bootId or a lower uptime restarts the base; anything
    else keeps the previous window (no negative difference, no restart)."""
    previous_ts, current_ts = timestamps
    w = sensor_window(
        NEW_AGENT,
        {**NEW_AGENT, **current},
        utc_now() - timedelta(minutes=15),
        previous_window=PREVIOUS_WINDOW,
        previous_timestamp=previous_ts,
        current_timestamp=current_ts,
    )
    assert w == PREVIOUS_WINDOW
    # Without a previous window there is nothing to keep: an empty window, still not a restart.
    w = sensor_window(
        NEW_AGENT, {**NEW_AGENT, **current}, utc_now(), previous_timestamp=previous_ts, current_timestamp=current_ts
    )
    assert w is not None and (w["restarted"], w["alertsDropped"], w["eventsDropped"]) == ("false", "0", "0")


def test_a_retried_status_keeps_the_drops_of_the_first_delivery():
    """Review item 8 (false green): the agent re-sends a status whose answer it lost; the counters are the same,
    and a zero window would erase the drop the first delivery found."""
    later = {**NEW_AGENT, "alertsDropped": "70", "uptimeSeconds": "8100"}
    first = sensor_window(NEW_AGENT, later, utc_now() - timedelta(minutes=15))
    assert first is not None and first["alertsDropped"] == "3"
    retry = sensor_window(later, later, utc_now() - timedelta(seconds=5), previous_window=first)
    assert retry == first
    # The same counters a full status interval later: nothing new was dropped in that window.
    quiet = sensor_window(later, later, utc_now() - timedelta(seconds=61), previous_window=first)
    assert quiet is not None and quiet["alertsDropped"] == "0" and quiet["since"]


def test_first_status_and_older_agents():
    """Review item 8 (false red): no previous <sensorHealth> is a first observation with an empty window,
    not the sensor's whole life."""
    first = sensor_window(None, NEW_AGENT, None)
    assert first is not None and (first["first"], first["alertsDropped"], first["since"]) == ("true", "0", "")
    assert (first["eventsDropped"], first["exportDropped"], first["restarted"]) == ("0", "0", "false")
    old = {k: v for k, v in NEW_AGENT.items() if not k.startswith(("alerts", "events")) and k != "bootId"}
    w = sensor_window(old, {**old, "exportDropped": "10500", "uptimeSeconds": "7300"}, utc_now())
    assert w is not None and (w["split"], w["exportDropped"], w["alertsDropped"]) == ("false", "22", "0")
    assert sensor_window(NEW_AGENT, None, utc_now()) is None, "no <sensorHealth>: no window"


def test_hostile_counters_are_zero_or_unknown():
    c = parse_sensor_counters(
        {"alertsDropped": "-4", "alertsDroppedHigh": "9" * 30, "uptimeSeconds": "x", "bootId": "<b>"}
    )
    assert c is not None and (c.alerts_dropped, c.alerts_dropped_high, c.uptime, c.boot_id) == (0, 0, None, None)
    assert parse_sensor_counters("garbage") is None
    c = parse_sensor_counters({"alertsDropped": "3", "alertsDroppedHigh": "8"})
    assert c is not None and c.alerts_dropped_high == 3, "HIGH never exceeds the total"


# ------------------------------------------------------------------------------ health (Python and SQL agree)

LIFETIME_DROPS = {k: v for k, v in NEW_AGENT.items() if k not in ("bootId",)}


def _win(**attrs: str) -> dict[str, str]:
    base = {"split": "true", "alertsDropped": "0", "alertsDroppedHigh": "0", "eventsDropped": "0"}
    return {**base, "exportDropped": "0", "lostSamples": "0", "restarted": "false", "first": "false", **attrs}


CASES: dict[str, tuple[str, timedelta | None, timedelta | None, dict[str, Any], str, list[str]]] = {
    "lifetime drops, none in the window": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth=LIFETIME_DROPS, sensorWindow=_win()),
        "good",
        [],
    ),
    "alerts dropped in the window": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth=LIFETIME_DROPS, sensorWindow=_win(alertsDropped="3")),
        "bad",
        ["sensor_alerts_dropped"],
    ),
    "events dropped in the window": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth=LIFETIME_DROPS, sensorWindow=_win(eventsDropped="91")),
        "warning",
        ["sensor_events_dropped"],
    ),
    "alerts and events dropped": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorWindow=_win(alertsDropped="1", eventsDropped="1", lostSamples="4")),
        "bad",
        ["sensor_alerts_dropped", "sensor_events_dropped", "sensor_data_lost"],
    ),
    "older agent, drops in the window": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"exportDropped": "40"}, sensorWindow=_win(split="false", exportDropped="40")),
        "warning",
        ["sensor_data_lost"],
    ),
    "older agent, nothing new": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"exportDropped": "40"}, sensorWindow=_win(split="false")),
        "good",
        [],
    ),
    "status stored before the window existed": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"exportDropped": "10478", "lostSamples": "3"}),
        "good",
        [],
    ),
    "dropped alerts of a disconnected sensor stay a disconnection": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorHealth={"state": "disconnected"}, sensorWindow=_win(alertsDropped="9")),
        "bad",
        ["sensor_disconnected"],
    ),
    "garbage window": (
        "active",
        ONLINE,
        ONLINE,
        snap(sensorWindow={"split": "true", "alertsDropped": "lots", "eventsDropped": "-1"}),
        "good",
        [],
    ),
    "log files this distribution does not have": (
        "active",
        ONLINE,
        ONLINE,
        snap(logSources={"sources": "7", "active": "2", "missing": "5", "disabled": "0"}),
        "good",
        [],
    ),
    "one log source really down": (
        "active",
        ONLINE,
        ONLINE,
        snap(logSources={"sources": "7", "active": "1", "missing": "4", "disabled": "1"}),
        "warning",
        ["log_sources_inactive"],
    ),
}


@pytest.fixture(scope="module")
def window_devices() -> dict[str, uuid.UUID]:
    tenant = make_tenant()
    return {name: _device(tenant, case, f"w-{i:02d}") for i, (name, case) in enumerate(CASES.items())}


@pytest.mark.parametrize("name", list(CASES))
def test_window_rules_and_their_sql_twin_agree(window_devices, name):
    *_, expected, reasons = CASES[name]
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, window_devices[name])
        health = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device.id)
        ).scalar_one()
    assert health.state == expected, health.checks
    assert sql_state == expected
    assert health.reasons == reasons


def test_breakdown_shows_lifetime_and_window_separately(window_devices):
    with session_scope() as db:
        device = db.get(Device, window_devices["events dropped in the window"])
        view = device_health.evaluate(device, utc_now(), get_settings().presence_timeout_s).view(utc_now())
    m = {c["key"]: c for c in view["checks"]}["sensor"]["metrics"]
    assert (m["alertsDropped"], m["eventsDroppedRate"], m["exportDropped"]) == (67, 10409, 10478)
    assert (m["windowAlertsDropped"], m["windowEventsDropped"], m["sensorRestarted"]) == (0, 91, False)
    with session_scope() as db:
        device = db.get(Device, window_devices["one log source really down"])
        view = device_health.evaluate(device, utc_now(), get_settings().presence_timeout_s).view(utc_now())
    logs = {c["key"]: c for c in view["checks"]}["log_sources"]["metrics"]
    assert (logs["missing"], logs["disabled"], logs["inactive"]) == (4, 1, 1)


# ------------------------------------------------------------------------------ gateway


def _status_xml(
    device: dict[str, str], sensor: str | None, extra: str = "", ips: str = "", macs: str = "", at: str = T1
) -> str:
    health = (
        ""
        if sensor is None
        else f'<sensorHealth state="connected" programsLoaded="85" programsAttached="80" rulesLoaded="274" {sensor}/>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{at}" softwareVersion="3.1.0-dev.6"/>'
        "<computerName>pve</computerName><isServer>true</isServer>"
        "<operatingSystem>Debian GNU/Linux 13 (trixie)</operatingSystem><kernelVersion>6.14.8-2-pve</kernelVersion>"
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device['device_id']}</deviceId>"
        f"<tenantId>{device['tenant_id']}</tenantId><ipAddresses>{ips}</ipAddresses><macAddresses>{macs}</macAddresses>"
        "<products><product>sensor-agentd</product><product>sensor-ebpf</product></products>"
        f"{health}{extra}</cs:computerStatus>"
    )


def _counters(**kv: str) -> str:
    return " ".join(f'{k}="{v}"' for k, v in {**NEW_AGENT, **kv}.items() if k != "state")


def _post_status(gw, device, xml: str) -> None:
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def _snapshot(device: dict[str, str]) -> dict[str, Any]:
    with session_scope() as db:
        return db.get(Device, uuid.UUID(device["device_id"])).status_snapshot


def test_gateway_keeps_the_window_between_two_statuses(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    _post_status(gw, device, _status_xml(device, _counters()))
    w = _snapshot(device)["sensorWindow"]
    assert (w["first"], w["alertsDropped"]) == ("true", "0")  # lifetime drops alone never count
    _post_status(gw, device, _status_xml(device, _counters(uptimeSeconds="8100", alertsDropped="70"), at=T2))
    w = _snapshot(device)["sensorWindow"]
    assert (w["alertsDropped"], w["eventsDropped"], w["restarted"]) == ("3", "0", "false")
    t3, t4 = "2026-10-23T15:30:00Z", "2026-10-23T15:45:00Z"
    restarted = _counters(uptimeSeconds="30", alertsDropped="0", bootId="ff")
    _post_status(gw, device, _status_xml(device, restarted, at=t3))
    w = _snapshot(device)["sensorWindow"]
    assert (w["alertsDropped"], w["restarted"]) == ("0", "true")
    # an element named like the platform's own view is ignored, never stored as it came
    spoof = '<sensorWindow split="true" alertsDropped="999"/>'
    _post_status(
        gw, device, _status_xml(device, _counters(uptimeSeconds="60", alertsDropped="0", bootId="ff"), spoof, at=t4)
    )
    assert _snapshot(device)["sensorWindow"]["alertsDropped"] == "0"


def test_gateway_window_survives_a_retry_a_late_status_and_a_status_without_sensor_health(gw):
    """Review item 8, end to end: the three cases a lifetime-to-window conversion got wrong."""
    device = enroll(gw, make_enrollment_token(make_tenant()))
    # False red: the previous status had no <sensorHealth> (eBPF integration off then): first observation.
    _post_status(gw, device, _status_xml(device, None))
    assert "sensorWindow" not in _snapshot(device)
    _post_status(gw, device, _status_xml(device, _counters(), at=T2))
    w = _snapshot(device)["sensorWindow"]
    assert (w["first"], w["alertsDropped"], w["eventsDropped"]) == ("true", "0", "0")
    # Drops in the next window.
    t3 = "2026-10-23T15:30:00Z"
    dropped = _counters(uptimeSeconds="8100", alertsDropped="70")
    _post_status(gw, device, _status_xml(device, dropped, at=t3))
    assert _snapshot(device)["sensorWindow"]["alertsDropped"] == "3"
    # False green: the agent re-sends the same status (its answer was lost): the drop stays.
    _post_status(gw, device, _status_xml(device, dropped, at=t3))
    assert _snapshot(device)["sensorWindow"]["alertsDropped"] == "3"
    # Lower counters from an OLDER status (delivered late): not a restart, the window stays.
    _post_status(gw, device, _status_xml(device, _counters(uptimeSeconds="7500", alertsDropped="68"), at=T2))
    w = _snapshot(device)["sensorWindow"]
    assert (w["alertsDropped"], w["restarted"]) == ("3", "false")


def test_host_identity_is_validated_and_shown(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    ips = (
        "<ip>192.0.2.200</ip><ip>2001:DB8::200</ip><ip>not-an-ip</ip><ip>192.0.2.200</ip>"
        "<ip>fe80::1%eth0</ip><ip>2001:db8::9%25</ip><ip>2001:db8::7%</ip>"  # scope ids: refused
    )
    macs = "<mac>BC:24:11:AA:BB:CC</mac><mac>00:00:00:00:00:00</mac><mac>zz:zz</mac>"
    _post_status(gw, device, _status_xml(device, _counters(), ips=ips, macs=macs))
    token = login(api, make_user(tenant, "viewer")[1])
    d = api.get(f"/api/devices/{device['device_id']}", headers=auth(token)).json()
    assert d["agent_version"] == "3.1.0-dev.6", "the release version, not the crate's"
    assert d["ip_addresses"] == ["192.0.2.200", "2001:db8::200"]
    assert d["mac_addresses"] == ["bc:24:11:aa:bb:cc"]
    assert d["is_server"] is True
    report = parse_status(
        _status_xml(device, _counters(), ips="".join(f"<ip>10.0.0.{i}</ip>" for i in range(60))).encode()
    )
    assert len(report.ip_addresses) == 32
    scoped = parse_status(_status_xml(device, _counters(), ips="<ip>fe80::1%eth0</ip><ip>::1%lo</ip>").encode())
    assert scoped.ip_addresses == []


# ------------------------------------------------------------------------------ SENSOR-ALERTS-DROPPED


def _dropped(alert_id: str, ts: int, details: str) -> dict[str, Any]:
    row = ar.detection(
        alert_id, 812, "high", name="Sensor descartou alertas", mitre="", exe="/opt/sensor-spl/bin/sensor_daemon", ts=ts
    )
    row["columns"].update(policy_id="SENSOR-ALERTS-DROPPED", details=details, subject="PROD-Noisy Container Rule")
    return row


def test_sensor_alerts_dropped_is_one_alert_per_device_and_hour(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    analyst = login(api, make_user(tenant, "analyst")[1])
    base = (int(time.time()) - 7200) // 3600 * 3600
    details = (
        "descartados=59350 altos=0 desde=1793030400 periodo_s=300 regras: 59350 PROD-Noisy Container Rule; 7 RULE-X"
    )
    rows = [
        _dropped("s-1", base + 10, details),
        _dropped("s-2", base + 400, details),
        _dropped("s-3", base + 3700, details),
    ]
    for i, batch in enumerate([rows[:2], rows]):
        body, headers = feed_request(device, batch, batch_id=i + 1)
        assert (
            gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code
            == 202
        )
    items = api.get(
        "/api/alerts", params={"status": "", "policy_id": "SENSOR-ALERTS-DROPPED"}, headers=auth(analyst)
    ).json()
    alerts = items["items"]
    assert len(alerts) == 2, "one per device and hour, however many reports"
    a = sorted(alerts, key=lambda x: x["observed_at"])[0]
    assert (a["severity"], a["title"], a["group_key"]) == ("high", "Sensor descartou alertas", "SENSOR-ALERTS-DROPPED")
    s = a["summary"]
    assert (s["dropped"], s["dropped_high"]) == ("59350", "0")
    assert s["dropped_rules"] == "59350 PROD-Noisy Container Rule; 7 RULE-X"


def test_dropped_rules_parsing_is_lenient():
    assert dropped_rules("descartados=1 regras: 1 PROD-A b; x y; 3 RULE-Z") == [("PROD-A b", 1), ("RULE-Z", 3)]
    assert dropped_rules("sem regras") == []
