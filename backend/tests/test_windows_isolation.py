"""Windows isolation orchestration on the platform: the optional signed ``expiresAt`` (bounded, capability-gated,
never sent to agents that would refuse it), the agent's ``<isolation>`` element (requested vs enforced, backend,
lease), device health over it, and the console following an agent-side rejoin when the expiry passes."""

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import actions, device_health
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_isolation, parse_status
from openedr.http import ApiError
from openedr.models import Action, AuditEvent, Device
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user

CAPS = '<capabilities schema="1" liveQuery="false" quarantine="false" scan="false" isolationExpiry="true"/>'
OLD_CAPS = '<capabilities schema="1" liveQuery="false" quarantine="false" scan="false"/>'


def _now() -> int:
    return int(utc_now().timestamp())


def _status(gw, device, os_name: str = "Windows 11 Enterprise LTSC 2024", extra: str = "") -> int:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")}" softwareVersion="1.0.0"/>'
        f"<computerName>WIN-ISO</computerName><operatingSystem>{os_name}</operatingSystem>{extra}"
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device['device_id']}</deviceId>"
        f"<tenantId>{device['tenant_id']}</tenantId>"
        "</cs:computerStatus>"
    )
    return gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    ).status_code


def _iso(**attrs: Any) -> str:
    base = {
        "state": "isolated",
        "since": "1800000000",
        "healthy": "true",
        "requested": "true",
        "enforced": "true",
        "backend": "wfp+com",
        "degraded": "false",
        "wfp": "enforced",
        "expiresAt": "",
        "leaseExpiresAt": "1800000600",
        "lastChange": "isolated",
        "changedAt": "1800000000",
        "error": "",
    }
    base.update({k: str(v) for k, v in attrs.items()})
    return "<isolation " + " ".join(f'{k}="{v}"' for k, v in base.items()) + "/>"


def _responder(api):
    tenant = make_tenant()
    _, name = make_user(tenant, "responder")
    return tenant, login(api, name)


def _isolate(api, token, device, payload: dict[str, Any]):
    return api.post(
        f"/api/devices/{device['device_id']}/actions",
        headers=auth(token),
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": payload, "reason": "contain"},
    )


# ------------------------------------------------------------------------------ payload


def test_expires_at_is_optional_bounded_and_only_for_enabling():
    ok = _now() + 3600
    assert actions.validate_payload("ISOLATION", "Isolation", {"enabled": True})[0] == {
        "enabled": True,
        "exclusions": [],
    }, "absent stays absent: older agents refuse unknown fields"
    payload, _, _ = actions.validate_payload("ISOLATION", "Isolation", {"enabled": True, "expiresAt": ok})
    assert payload["expiresAt"] == ok
    for bad in (
        {"enabled": True, "expiresAt": _now() + 60},  # under 5 minutes
        {"enabled": True, "expiresAt": _now() + 31 * 86400},  # over 30 days
        {"enabled": False, "expiresAt": ok},  # a rejoin has no expiry
        {"enabled": True, "expiresAt": str(ok)},  # strict integer
        {"enabled": True, "expiresAt": float(ok)},
        {"enabled": True, "expiresIn": 3600},  # unknown field
    ):
        with pytest.raises(ApiError) as exc:
            actions.validate_payload("ISOLATION", "Isolation", bad)
        assert exc.value.code == "invalid_payload", bad


def test_expires_at_is_capability_gated_per_platform():
    payload = {"enabled": True, "exclusions": [], "expiresAt": _now() + 3600}
    caps = {"schema": "1", "isolationExpiry": "true"}
    assert actions.platform_payload_error("windows", "ISOLATION", "Isolation", payload, caps) is None
    assert "isolationExpiry" in actions.platform_payload_error("windows", "ISOLATION", "Isolation", payload, {})
    assert "isolationExpiry" in actions.platform_payload_error(
        "windows", "ISOLATION", "Isolation", payload, {"schema": "1", "isolationExpiry": "false"}
    )
    assert "Linux" in actions.platform_payload_error("linux", "ISOLATION", "Isolation", payload, caps)
    assert actions.platform_payload_error("linux", "ISOLATION", "Isolation", {"enabled": True}, None) is None
    assert actions.platform_payload_code("linux") == "unsupported_on_linux"


def test_the_api_queues_an_expiring_isolation_only_for_an_agent_that_announces_it(api, gw):
    tenant, token = _responder(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    linux = enroll(gw, make_enrollment_token(tenant))
    payload = {"enabled": True, "expiresAt": _now() + 4 * 3600}
    assert _status(gw, win, extra=OLD_CAPS) == 200
    r = _isolate(api, token, win, payload)
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_windows", r.text
    r = _isolate(api, token, linux, payload)
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_linux", r.text
    assert _status(gw, win, extra=CAPS) == 200
    r = _isolate(api, token, win, payload)
    assert r.status_code == 201, r.text
    assert r.json()["payload"]["expiresAt"] == payload["expiresAt"]
    # Bulk: the same gate, reported per device.
    bulk = api.post(
        "/api/devices/bulk-actions",
        headers=auth(token),
        json={
            "app_id": "ISOLATION",
            "kind": "Isolation",
            "payload": payload,
            "reason": "contain",
            "device_ids": [linux["device_id"]],
        },
    )
    assert bulk.status_code == 201, bulk.text
    assert bulk.json()["skipped"] == [{"device_id": linux["device_id"], "reason": "unsupported_on_linux"}]


# ------------------------------------------------------------------------------ <isolation>


def test_the_isolation_element_keeps_only_recognised_tokens():
    rep = parse_isolation(
        {
            "state": "isolated",
            "requested": "true",
            "enforced": "true",
            "backend": "com",
            "degraded": "true",
            "wfp": "wfp_configure_failed",
            "leaseExpiresAt": "1800000600",
            "expiresAt": "",
            "lastChange": "expired",
            "changedAt": "1800000000",
            "policyRejected": "2",
            "error": "C:\\Windows path with spaces",
        }
    )
    assert rep.snapshot() == {
        "state": "isolated",
        "requested": "true",
        "enforced": "true",
        "backend": "com",
        "degraded": "true",
        "wfp": "wfp_configure_failed",
        "leaseExpiresAt": "1800000600",
        "lastChange": "expired",
        "changedAt": "1800000000",
        "policyRejected": "2",
    }
    junk = parse_isolation({"state": "isolated; drop", "backend": "netsh", "requested": "yes", "since": "-1"})
    assert junk.snapshot() == {}
    # The agent's own user-mode WFP filters (no kernel driver, the production case): backend, layer and status.
    wfpu = parse_isolation(
        {"state": "isolated", "requested": "true", "backend": "wfpu+com", "layer": "wfp-user", "wfpUser": "enforced"}
    )
    assert (wfpu.backend, wfpu.layer, wfpu.wfp_user) == ("wfpu+com", "wfp-user", "enforced")
    assert wfpu.snapshot()["layer"] == "wfp-user" and wfpu.snapshot()["wfpUser"] == "enforced"
    assert parse_isolation({"backend": "wfpu", "layer": "firewall"}).backend == "wfpu"
    assert parse_isolation({"layer": "usermode; drop", "wfpUser": "a b"}).snapshot() == {}
    assert parse_isolation(None) == parse_isolation("x")
    # An older Windows agent: only state/since/healthy.
    old = parse_isolation({"state": "isolated", "since": "1800000000", "healthy": "true"})
    assert old.requested is None and old.state == "isolated"
    report = parse_status(
        (
            '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1"><meta timestamp="t"/>'
            + _iso(backend="wfp+com")
            + "</cs:computerStatus>"
        ).encode()
    )
    assert report.extensions["isolation"]["backend"] == "wfp+com"
    assert "error" not in report.extensions["isolation"]


@pytest.mark.parametrize(
    ("platform", "element", "state", "code"),
    [
        ("isolated", _iso(), "good", "isolation_enforced"),
        (
            "not_isolated",
            _iso(state="not_isolated", requested="false", enforced="false", backend="none"),
            "good",
            "isolation_off",
        ),
        ("isolated", _iso(backend="com", degraded="true", wfp="wfp_configure_failed"), "warning", "isolation_degraded"),
        (
            "isolated",
            _iso(state="not_enforced", enforced="false", backend="none", error="com_unavailable"),
            "bad",
            "isolation_not_enforced",
        ),
        (
            "not_isolated",
            _iso(state="release_pending", requested="false", backend="wfp"),
            "bad",
            "isolation_release_pending",
        ),
        # The console and the agent disagree (lost agent state: seq 0, nothing requested; or the reverse).
        (
            "isolated",
            _iso(state="not_isolated", requested="false", enforced="false", backend="none", seq=0, changedAt=0),
            "bad",
            "isolation_mismatch",
        ),
        ("not_isolated", _iso(), "bad", "isolation_mismatch"),
    ],
)
def test_device_health_judges_enforcement_and_its_sql_twin_agrees(gw, platform, element, state, code):
    tenant = make_tenant()
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(win["device_id"])).values(isolation_state=platform))
    # Runtime health good, so the isolation check is the only possible degradation.
    health = f'<health schema="1" coverage="runtime" state="good" at="{_now()}"/>'
    # Two consecutive reports: a disagreement only counts once it persists (E).
    assert _status(gw, win, extra=CAPS + health + element) == 200
    assert _status(gw, win, extra=CAPS + health + element) == 200
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(win["device_id"]))
        assert device.isolation_state == platform, "no action history: the status alone never moves the console"
        h = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device.id)
        ).scalar_one()
    check = next(c for c in h.checks if c.key == "isolation")
    assert check.codes == [code]
    expected = {"good": "good", "warning": "warning", "bad": "bad"}[state]
    assert check.state == {"good": "ok", "warning": "warning", "bad": "bad"}[state]
    assert h.state == expected and sql_state == expected, h.reasons


def test_linux_devices_have_no_isolation_check(gw):
    tenant = make_tenant()
    linux = enroll(gw, make_enrollment_token(tenant))
    assert _status(gw, linux, os_name="Ubuntu 24.04", extra=_iso(state="not_enforced")) == 200
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(linux["device_id"]))
        keys = [c.key for c in device_health.evaluate(device, utc_now(), get_settings().presence_timeout_s).checks]
    assert "isolation" not in keys


# ------------------------------------------------------------------------------ console follows the agent


def _deliver_and_ack(gw, win, action_id: str, seq: int | None, status: str = "succeeded") -> None:
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(action_id)).values(envelope={"version": 1}))
    bearer = {"Authorization": f"Bearer {win['session_bearer']}"}
    r = gw.get(f"/devices/{win['device_id']}/commands/applications/CORE;ISOLATION", headers=bearer)
    assert action_id in [c["id"] for c in r.json()["commands"]]
    assert gw.post(f"/devices/{win['device_id']}/commands/{action_id}/ack", json={}, headers=bearer).status_code == 200
    r = gw.post(
        f"/devices/{win['device_id']}/commands/{action_id}/ack",
        json={"status": status, "code": 0, "summary": "ok"},
        headers=bearer,
    )
    assert r.status_code == 200
    if seq is not None:  # the action_result row with the agent's intent sequence after the action
        with session_scope() as db:
            n = actions.apply_action_results(
                db,
                uuid.UUID(win["tenant_id"]),
                uuid.UUID(win["device_id"]),
                [{"action_id": action_id, "status": "success", "data": json.dumps({"isolationSeq": seq})}],
            )
        assert n == 1


def _state(api, token, win) -> str:
    return api.get(f"/api/devices/{win['device_id']}", headers=auth(token)).json()["isolation_state"]


def _expire_last_isolation(win) -> None:
    """Time passes: the confirmed isolate's signed expiresAt is now in the past."""
    with session_scope() as db:
        a = (
            db.execute(
                select(Action).where(Action.device_id == uuid.UUID(win["device_id"])).order_by(Action.created_at.desc())
            )
            .scalars()
            .first()
        )
        a.payload = {**a.payload, "expiresAt": _now() - 10}


def test_the_console_follows_an_agent_side_rejoin_only_on_agent_facts(api, gw):
    tenant, token = _responder(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    assert _status(gw, win, extra=CAPS) == 200
    action = _isolate(api, token, win, {"enabled": True, "expiresAt": _now() + 600}).json()["id"]
    assert _state(api, token, win) == "isolation_pending"
    later = _now() + 3600  # an agent clock far ahead must not order anything
    expired = {"state": "not_isolated", "requested": "false", "backend": "none", "lastChange": "expired"}
    # In flight: nothing moves.
    assert _status(gw, win, extra=CAPS + _iso(**expired, seq=9, changedAt=later)) == 200
    assert _state(api, token, win) == "isolation_pending"
    _deliver_and_ack(gw, win, action, seq=5)
    assert _state(api, token, win) == "isolated"
    # Not newer than the confirmed action's sequence (a status built before it ran), whatever changedAt says.
    assert _status(gw, win, extra=CAPS + _iso(**expired, seq=5, changedAt=later)) == 200
    assert _state(api, token, win) == "isolated"
    # Newer, but the signed expiry has not passed: never an agent-driven release.
    assert _status(gw, win, extra=CAPS + _iso(**expired, seq=6, changedAt=later)) == 200
    assert _state(api, token, win) == "isolated"
    # Newer but not an expiry (rejoin the platform never confirmed) or not settled: no flip.
    for other in (
        {**expired, "lastChange": "rejoined"},
        {**expired, "state": "release_pending", "backend": "com"},
        {"state": "not_enforced", "requested": "true", "enforced": "false", "backend": "none"},
    ):
        _expire_last_isolation(win)
        assert _status(gw, win, extra=CAPS + _iso(**other, seq=6, changedAt=later)) == 200
        assert _state(api, token, win) == "isolated", other
    # The expiry passed and the agent rejoined by itself: the console follows, audited.
    assert _status(gw, win, extra=CAPS + _iso(**expired, seq=6, changedAt=0)) == 200
    assert _state(api, token, win) == "not_isolated"
    with session_scope() as db:
        ev = db.execute(
            select(AuditEvent).where(
                AuditEvent.action == "device.isolation_reported", AuditEvent.target_id == win["device_id"]
            )
        ).scalar_one()
        assert ev.detail["to"] == "not_isolated" and ev.detail["last_change"] == "expired"


def test_an_agent_side_isolation_flips_the_console_only_when_enforced(api, gw):
    tenant, token = _responder(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    release = _isolate(api, token, win, {"enabled": False}).json()["id"]
    _deliver_and_ack(gw, win, release, seq=3)
    assert _state(api, token, win) == "not_isolated"
    pending = {"state": "not_enforced", "requested": "true", "enforced": "false", "backend": "none"}
    assert _status(gw, win, extra=CAPS + _iso(**pending, seq=4)) == 200
    assert _state(api, token, win) == "not_isolated", "not enforced never reads as isolated"
    assert _status(gw, win, extra=CAPS + _iso(seq=4)) == 200
    assert _state(api, token, win) == "isolated"


def test_no_agent_sequence_no_sync_and_never_on_linux(api, gw):
    tenant, token = _responder(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    assert _status(gw, win, extra=CAPS) == 200
    action = _isolate(api, token, win, {"enabled": True, "expiresAt": _now() + 600}).json()["id"]
    _deliver_and_ack(gw, win, action, seq=None)  # an older agent: no isolationSeq in its result
    _expire_last_isolation(win)
    expired = {"state": "not_isolated", "requested": "false", "backend": "none", "lastChange": "expired"}
    assert _status(gw, win, extra=CAPS + _iso(**expired, seq=99, changedAt=_now() + 5)) == 200
    assert _state(api, token, win) == "isolated"
    linux = enroll(gw, make_enrollment_token(tenant))
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(linux["device_id"]))
        device.isolation_state = "isolated"
        assert (
            actions.sync_isolation_from_status(db, device, parse_isolation({**expired, "seq": "99"}).snapshot()) is None
        )


def test_the_console_duration_is_stamped_by_the_platform_clock(api, gw):
    payload, _, _ = actions.validate_payload("ISOLATION", "Isolation", {"enabled": True, "durationSeconds": 3600})
    assert abs(payload["expiresAt"] - (_now() + 3600)) <= 2 and "durationSeconds" not in payload
    for bad in (
        {"enabled": True, "durationSeconds": 60},
        {"enabled": True, "durationSeconds": 31 * 86400},
        {"enabled": True, "durationSeconds": "3600"},
        {"enabled": True, "durationSeconds": 3600, "expiresAt": _now() + 3600},
        {"enabled": False, "durationSeconds": 3600},
    ):
        with pytest.raises(ApiError) as exc:
            actions.validate_payload("ISOLATION", "Isolation", bad)
        assert exc.value.code == "invalid_payload", bad
    tenant, token = _responder(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    assert _status(gw, win, extra=CAPS) == 200
    r = _isolate(api, token, win, {"enabled": True, "durationSeconds": 14400})
    assert r.status_code == 201, r.text
    assert abs(r.json()["payload"]["expiresAt"] - (_now() + 14400)) <= 5


def _health(win) -> tuple[str, list[str], str]:
    now, timeout = utc_now(), get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(win["device_id"]))
        h = device_health.evaluate(device, now, timeout)
        sql = db.execute(select(device_health.state_expr(now, timeout)).where(Device.id == device.id)).scalar_one()
    return h.state, next(c for c in h.checks if c.key == "isolation").codes, sql


def test_a_mismatch_must_persist_across_two_reports_before_it_is_bad(api, gw):
    tenant, token = _responder(api)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    health = f'<health schema="1" coverage="runtime" state="good" at="{_now()}"/>'
    action = _isolate(api, token, win, {"enabled": True}).json()["id"]
    _deliver_and_ack(gw, win, action, seq=1)
    assert _state(api, token, win) == "isolated"
    stale = _iso(state="not_isolated", requested="false", backend="none", seq=0)  # built before the action ran
    assert _status(gw, win, extra=CAPS + health + stale) == 200
    state, codes, sql = _health(win)
    assert codes != ["isolation_mismatch"] and state == sql == "good", (state, codes, sql)
    assert _status(gw, win, extra=CAPS + health + _iso(seq=1)) == 200  # the agent's next status agrees
    assert _health(win)[1] == ["isolation_enforced"]
    # The agent lost its state (seq 0, nothing requested) and keeps saying so: bad from the second report.
    lost = _iso(state="not_isolated", requested="false", backend="none", seq=0, changedAt=0)
    assert _status(gw, win, extra=CAPS + health + lost) == 200
    assert _health(win)[1] != ["isolation_mismatch"]
    assert _status(gw, win, extra=CAPS + health + lost) == 200
    assert _health(win) == ("bad", ["isolation_mismatch"], "bad")
    # The agent cannot forge the platform's counter.
    forged = '<isolationMismatch count="0"/>'
    assert _status(gw, win, extra=CAPS + health + forged + lost) == 200
    assert _health(win)[1] == ["isolation_mismatch"]
    # A confirmed release reconciles at once (the counter alone never keeps it bad).
    release = _isolate(api, token, win, {"enabled": False}).json()["id"]
    _deliver_and_ack(gw, win, release, seq=2)
    assert _health(win)[1] == ["isolation_off"]
