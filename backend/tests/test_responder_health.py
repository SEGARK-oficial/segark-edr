"""The agent's ``<responder>`` element (contract §13.3, ``sensor-responder``): the gateway keeps only the
validated tokens, the ``responder`` check of device_health and its SQL twin agree, an older agent without the
element is not judged, and the platform still creates the actions the agent will refuse."""

import copy
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import device_health
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_responder, parse_status
from openedr.models import Action, Device
from openedr.relay.store import pending_outcome
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_actions import _feed, _poll, _result_row, _sign
from tests.test_gateway_status import agent_status_xml

# Every other check healthy (every attribute a string, as crate 14 writes it) and no <update>, so the
# responder check is the only one that can move the overall state.
HEALTHY: dict[str, Any] = {
    "timestamp": "2026-10-23T15:00:00Z",
    "sensorHealth": {"state": "connected", "programsAttached": "80", "lostSamples": "0", "exportDropped": "0"},
    "logSources": {"sources": "0", "active": "0"},
    "policy": {"revApplied": "5-abc", "hasError": "false"},
    "datafeed": {"enabled": "true", "dailyDataLimitExceeded": "false", "droppedRows": "0", "pendingBatches": "0"},
}
NOW = utc_now()
STATUS_AT = NOW - timedelta(seconds=30)

# name: (the snapshot's "responder" element, overall state, reason codes, responder check state)
CASES: dict[str, tuple[Any, str, list[str], str]] = {
    "older agent (no element)": (None, "good", [], "off"),
    "root service connected": ({"state": "connected", "mode": "responder"}, "good", [], "ok"),
    "root service unavailable": (
        {"state": "unavailable", "mode": "responder"},
        "bad",
        ["responder_unavailable"],
        "bad",
    ),
    # The binding root pinned differs from the agent's identity (a re-enrollment): every action is refused.
    "binding mismatch": (
        {"state": "binding_mismatch", "mode": "responder"},
        "bad",
        ["responder_binding_mismatch"],
        "bad",
    ),
    "in process (responder not enabled)": (
        {"state": "unavailable", "mode": "in_process"},
        "warning",
        ["responder_in_process"],
        "warning",
    ),
    "in process, whatever the state": (
        {"state": "binding_mismatch", "mode": "in_process"},
        "warning",
        ["responder_in_process"],
        "warning",
    ),
    "in process, no state": ({"mode": "in_process"}, "warning", ["responder_in_process"], "warning"),
    "unknown mode": ({"state": "connected", "mode": "sidecar"}, "unknown", ["responder_state_unknown"], "unknown"),
    "unknown state": ({"state": "degraded", "mode": "responder"}, "unknown", ["responder_state_unknown"], "unknown"),
    "nothing recognised (the gateway kept no token)": ({}, "unknown", ["responder_state_unknown"], "unknown"),
    # A snapshot stored before the gateway validated <responder> holds the agent's raw strings: exact tokens only.
    "raw value with padding": (
        {"state": " unavailable", "mode": "responder"},
        "unknown",
        ["responder_state_unknown"],
        "unknown",
    ),
    "not a string": ({"state": 1, "mode": "responder"}, "unknown", ["responder_state_unknown"], "unknown"),
    "not an element": ("connected", "good", [], "off"),
}


def _device(tenant: uuid.UUID, responder: Any, hostname: str, *, with_status: bool = True) -> uuid.UUID:
    snapshot = copy.deepcopy(HEALTHY)
    if responder is not None:
        snapshot["responder"] = responder
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=hostname,
            state="active",
            enrolled_at=STATUS_AT - timedelta(days=3),
            last_seen_at=STATUS_AT,
            last_status_at=STATUS_AT if with_status else None,
            status_snapshot=snapshot if with_status else {},
        )
        db.add(d)
        db.flush()
        return d.id


@pytest.fixture(scope="module")
def case_devices() -> dict[str, uuid.UUID]:
    tenant = make_tenant()
    return {name: _device(tenant, case[0], f"r-{i:02d}") for i, (name, case) in enumerate(CASES.items())}


@pytest.mark.parametrize("name", list(CASES))
def test_responder_health_and_its_sql_twin_agree(case_devices, name):
    _, expected, reasons, check_state = CASES[name]
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, case_devices[name])
        health = device_health.evaluate(device, NOW, timeout)
        sql_state, sql_bad, sql_warning, sql_unknown = db.execute(
            select(
                device_health.state_expr(NOW, timeout),
                device_health.responder_bad_expr(),
                device_health.responder_warning_expr(),
                device_health.responder_unknown_expr(),
            ).where(Device.id == device.id)
        ).one()
    assert health.state == expected, health.checks
    assert sql_state == expected
    assert health.reasons == reasons
    check = next(c for c in health.checks if c.key == "responder")
    assert check.state == check_state
    assert (bool(sql_bad), bool(sql_warning), bool(sql_unknown)) == (
        check_state == "bad",
        check_state == "warning",
        check_state == "unknown",
    )


def test_responder_check_without_a_status_and_its_metrics():
    tenant = make_tenant()
    with session_scope() as db:
        never = db.get(Device, _device(tenant, None, "no-status", with_status=False))
        assert device_health.responder_check(never).view() == {
            "key": "responder",
            "state": "unknown",
            "codes": ["no_data"],
            "metrics": {},
        }
        down = db.get(Device, _device(tenant, {"state": "unavailable", "mode": "responder"}, "down"))
        check = device_health.responder_check(down)
        assert check.metrics == {"responderMode": "responder", "responderState": "unavailable"}
        odd = db.get(Device, _device(tenant, {"state": "unavailable", "mode": "root"}, "odd"))
        assert device_health.responder_check(odd).metrics == {"responderMode": None, "responderState": "unavailable"}
        checks = [c.key for c in device_health.evaluate(down, NOW, get_settings().presence_timeout_s).checks]
    assert checks == [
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


# ------------------------------------------------------------------------------ parser


def _status_doc(responder_xml: str) -> bytes:
    xml = agent_status_xml(str(uuid.uuid4()), str(uuid.uuid4()))
    return xml.replace("</cs:computerStatus>", responder_xml + "</cs:computerStatus>").encode()


@pytest.mark.parametrize(
    ("element", "stored"),
    [
        ('<responder state="connected" mode="responder"/>', {"state": "connected", "mode": "responder"}),
        ('<responder state="unavailable" mode="responder"/>', {"state": "unavailable", "mode": "responder"}),
        ('<responder state="unavailable" mode="in_process"/>', {"state": "unavailable", "mode": "in_process"}),
        (
            '<responder state="binding_mismatch" mode="responder"/>',
            {"state": "binding_mismatch", "mode": "responder"},
        ),
        # Tokens outside the contract are unknown and are not stored; extra attributes are dropped.
        ('<responder state="CONNECTED" mode="root"/>', {}),
        ('<responder state="binding_mismatch:tenant" mode="responder"/>', {"mode": "responder"}),
        (
            '<responder state="unavailable" mode="responder;id" lastError="/run/x: not found"/>',
            {"state": "unavailable"},
        ),
        (f'<responder state="{"c" * 600}" mode="in_process"/>', {"mode": "in_process"}),
        ('<responder mode="responder"/>', {"mode": "responder"}),
    ],
)
def test_parser_keeps_only_the_recognised_tokens(element, stored):
    report = parse_status(_status_doc(element))
    assert report.extensions["responder"] == stored
    assert report.snapshot()["responder"] == stored


def test_parser_without_the_element_or_with_an_empty_one_is_absent():
    assert "responder" not in parse_status(_status_doc("")).extensions  # an older agent
    assert "responder" not in parse_status(_status_doc("<responder/>")).extensions  # nothing to keep
    assert parse_responder(None) is None and parse_responder("connected") is None
    report = parse_responder({"state": " connected ", "mode": 7})
    assert (report.state, report.mode) == ("connected", None)


# ------------------------------------------------------------------------------ gateway and API


def _post(gw, device: dict[str, Any], responder_xml: str) -> None:
    xml = agent_status_xml(device["device_id"], device["tenant_id"])
    # A connected sensor, so the responder decides the overall state.
    xml = xml.replace('state="running"', 'state="connected"')
    xml = xml.replace("</cs:computerStatus>", responder_xml + "</cs:computerStatus>")
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def test_the_device_api_reports_the_responder_and_an_older_agent_is_not_judged(api, gw):
    tenant = make_tenant()
    viewer = login(api, make_user(tenant, "viewer")[1])
    token = make_enrollment_token(tenant)
    down, dev, older = (enroll(gw, token, hostname=h) for h in ("down", "dev", "older"))
    _post(gw, down, '<responder state="unavailable" mode="responder"/>')
    _post(gw, dev, '<responder state="unavailable" mode="in_process"/>')
    _post(gw, older, "")

    def detail(device: dict[str, Any]) -> dict[str, Any]:
        return api.get(f"/api/devices/{device['device_id']}", headers=auth(viewer)).json()

    view = detail(down)
    assert view["status"]["responder"] == {"state": "unavailable", "mode": "responder"}
    assert view["health"]["state"] == "bad" and view["health"]["reasons"] == ["responder_unavailable"]
    checks = {c["key"]: c for c in view["health"]["checks"]}
    assert checks["responder"] == {
        "key": "responder",
        "state": "bad",
        "codes": ["responder_unavailable"],
        "metrics": {"responderMode": "responder", "responderState": "unavailable"},
    }
    view = detail(dev)
    assert view["health"]["state"] == "warning" and view["health"]["reasons"] == ["responder_in_process"]
    view = detail(older)
    assert "responder" not in view["status"]
    assert view["health"]["state"] == "good" and view["health"]["reasons"] == []
    assert {c["key"]: c["codes"] for c in view["health"]["checks"]}["responder"] == ["responder_unreported"]

    # The list, its filter and the facets count it the same way (SQL twin).
    items = api.get("/api/devices", params={"health": "bad"}, headers=auth(viewer)).json()["items"]
    assert [(d["id"], d["health"]["reasons"]) for d in items] == [(down["device_id"], ["responder_unavailable"])]
    facets = api.get("/api/devices/facets", headers=auth(viewer)).json()["facets"]["health"]
    assert {f["value"]: f["count"] for f in facets} == {"good": 1, "warning": 1, "bad": 1, "unknown": 0}

    # The next status replaces the element: the service came back.
    _post(gw, down, '<responder state="connected" mode="responder"/>')
    view = detail(down)
    assert view["health"]["state"] == "good"
    assert {c["key"]: c["codes"] for c in view["health"]["checks"]}["responder"] == ["responder_connected"]
    # After a re-enrollment the binding root pinned no longer matches: bad until `sensor-responder rebind`.
    _post(gw, down, '<responder state="binding_mismatch" mode="responder"/>')
    view = detail(down)
    assert view["health"]["state"] == "bad" and view["health"]["reasons"] == ["responder_binding_mismatch"]
    items = api.get("/api/devices", params={"health": "bad"}, headers=auth(viewer)).json()["items"]
    assert [d["id"] for d in items] == [down["device_id"]]
    # A newer agent going back to an older one (no element) drops it.
    _post(gw, down, "")
    assert "responder" not in detail(down)["status"]


def test_actions_are_still_created_and_the_agents_refusal_is_shown(api, gw):
    """Contract §13.1: nothing changes in the actions. The platform does not block them on an unavailable
    responder; the agent fails them with a message that starts with "responder indisponível"."""
    tenant = make_tenant()
    responder = login(api, make_user(tenant, "responder")[1])
    device = enroll(gw, make_enrollment_token(tenant))
    _post(gw, device, '<responder state="unavailable" mode="responder"/>')
    r = api.post(
        f"/api/devices/{device['device_id']}/actions",
        json={"app_id": "LiveQuery", "kind": "LiveQuery", "payload": {"sql": "select 1"}, "reason": "hunt"},
        headers=auth(responder),
    )
    assert r.status_code == 201, r.text
    action_id = r.json()["id"]
    _sign(action_id)
    _poll(gw, device)
    message = "responder indisponível: /run/sensor-spl-responder/responder.sock: not found"
    assert _feed(gw, device, [_result_row(action_id, "failed", message=message)], 1).status_code == 202
    action = api.get(f"/api/actions/{action_id}", headers=auth(responder)).json()
    assert action["state"] == "failed" and action["result"]["result_message"] == message


def test_a_session_the_responder_could_not_start_says_why():
    """A LiveTerminal failed with "responder indisponível: …" ends its session with a reason the console names;
    any other refusal keeps the agent's reason."""
    down = Action(
        state="failed",
        result={
            "result_status": "failed",
            "result_reason": "",
            "result_message": "responder indisponível: /run/sensor-spl-responder/responder.sock: not found",
        },
    )
    assert pending_outcome(down, deadline_passed=False) == ("failed", "agent_rejected:responder_unavailable", False)
    refused = Action(
        state="rejected",
        result={
            "result_status": "rejected",
            "result_reason": "not_authorized",
            "result_message": "responder recusou: kind fora da allowlist",
        },
    )
    assert pending_outcome(refused, deadline_passed=False) == ("failed", "agent_rejected:not_authorized", False)
    other = Action(state="failed", result={"result_status": "failed", "result_message": "spawn failed"})
    assert pending_outcome(other, deadline_passed=False) == ("failed", "agent_rejected:failed", False)
