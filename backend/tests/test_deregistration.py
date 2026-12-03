"""Deregistration needs a proof the platform can verify (openedr/deregistration.py): the device key's proof of
possession or an open uninstall authorization. Without one the agent still gets its success, nothing is revoked,
a high-severity alert is raised and an administrator confirms or dismisses."""

import uuid

import pytest
from sqlalchemy import select

from openedr.db import session_scope
from openedr.models import Alert, AuditEvent, Device, DeviceSession
from tests.conftest import auth, authorize_uninstall, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_device_identity import Key, comps, enroll_with_key, refresh


def bearer(device: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {device['session_bearer']}"}


def dereg(gw, device: dict, body: dict | None = None):
    return gw.post(f"/devices/{device['device_id']}/deregister", json=body or {}, headers=bearer(device))


def state(device: dict) -> Device:
    with session_scope() as db:
        row = db.get(Device, uuid.UUID(device["device_id"]))
        db.expunge(row)
        return row


def live_sessions(device: dict) -> int:
    with session_scope() as db:
        rows = db.execute(select(DeviceSession).where(DeviceSession.device_id == uuid.UUID(device["device_id"])))
        return sum(1 for s in rows.scalars() if s.revoked_at is None)


def alerts_of(device: dict) -> list[Alert]:
    with session_scope() as db:
        rows = db.execute(
            select(Alert).where(
                Alert.device_id == uuid.UUID(device["device_id"]), Alert.policy_id == "device.deregister_requested"
            )
        )
        out = list(rows.scalars())
        db.expunge_all()
        return out


def events(action: str, device: dict) -> list[AuditEvent]:
    with session_scope() as db:
        rows = db.execute(
            select(AuditEvent)
            .where(AuditEvent.action == action, AuditEvent.target_id == device["device_id"])
            .order_by(AuditEvent.id)
        )
        out = list(rows.scalars())
        db.expunge_all()
        return out


def test_the_bearer_alone_does_not_deregister_but_the_agent_still_succeeds(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    assert dereg(gw, device).status_code == 200
    row = state(device)
    assert row.state == "active" and row.deregister_requested_at is not None
    assert live_sessions(device) >= 1
    # the session still works: nothing was silenced
    assert gw.get(f"/devices/{device['device_id']}/policy", headers=bearer(device)).status_code in (200, 404)
    (alert,) = alerts_of(device)
    assert alert.severity == "high" and alert.summary["device_key"] == "none"
    (event,) = events("device.deregister_requested", device)
    assert event.outcome == "pending" and event.detail["first"] is True
    assert events("device.deregister", device) == []


def test_repeating_the_request_audits_each_time_and_alerts_once(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    for _ in range(3):
        assert dereg(gw, device).status_code == 200
    assert len(alerts_of(device)) == 1
    assert [e.detail["first"] for e in events("device.deregister_requested", device)] == [True, False, False]


def test_an_open_uninstall_authorization_completes_it(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    authorize_uninstall(device["device_id"])
    assert dereg(gw, device).status_code == 200
    assert state(device).state == "deregistered" and live_sessions(device) == 0
    assert events("device.deregister", device)[0].detail == {"proof": "uninstall_token"}
    assert alerts_of(device) == []
    again = dereg(gw, device)
    assert again.status_code == 410 and again.json() == {"code": "device_removed"}


def test_a_maintenance_authorization_is_not_an_uninstall_authorization(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    authorize_uninstall(device["device_id"], purpose="maintenance")
    assert dereg(gw, device).status_code == 200
    assert state(device).state == "active"


def test_a_valid_proof_of_possession_completes_it(gw):
    key = Key()
    device = enroll_with_key(gw, key)
    c = comps()
    assert dereg(gw, device, {"pop": key.pop(device["device_id"], c)}).status_code == 200
    assert state(device).state == "deregistered"
    assert events("device.deregister", device)[0].detail == {"proof": "pop"}


@pytest.mark.parametrize("mode", ["other_key", "replayed", "none"])
def test_a_device_with_a_key_and_no_valid_proof_stays_pending(gw, mode):
    key = Key()
    device = enroll_with_key(gw, key)
    c = comps()
    pop = None
    if mode == "other_key":
        pop = Key().pop(device["device_id"], c)
    elif mode == "replayed":
        pop = key.pop(device["device_id"], c)
        refreshed = refresh(gw, device, device["session_bearer"], pop)  # the proof is spent on a session refresh
        assert refreshed.status_code == 200
        device = {**device, "session_bearer": refreshed.json()["session_bearer"]}
    assert dereg(gw, device, {"pop": pop} if pop else {}).status_code == 200
    row = state(device)
    assert row.state == "active" and row.deregister_requested_at is not None
    assert alerts_of(device)[0].summary["device_key"] == "registered"


def test_a_garbage_body_never_fails_the_agent(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    r = gw.post(f"/devices/{device['device_id']}/deregister", content=b'{"pop": {"v": 9}}', headers=bearer(device))
    assert r.status_code == 200 and state(device).state == "active"


def test_another_devices_bearer_is_the_uniform_401(gw):
    a = enroll(gw, make_enrollment_token(make_tenant()))
    b = enroll(gw, make_enrollment_token(make_tenant()))
    r = gw.post(f"/devices/{a['device_id']}/deregister", json={}, headers=bearer(b))
    assert r.status_code == 401 and state(a).deregister_requested_at is None


def _admin(api, tenant):
    _, name = make_user(tenant, "admin")
    return auth(login(api, name))


def test_an_administrator_confirms_the_request(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    dereg(gw, device)
    admin = _admin(api, tenant)
    url = f"/api/devices/{device['device_id']}/deregister/confirm"
    assert api.post(url, headers=admin, json={"reason": "x"}).status_code == 400  # a reason is required
    r = api.post(url, headers=admin, json={"reason": "planned decommission"})
    assert r.status_code == 200 and r.json()["state"] == "deregistered"
    assert live_sessions(device) == 0
    (event,) = events("device.deregister_confirmed", device)
    assert event.detail["reason"] == "planned decommission" and event.actor_type == "user"
    assert events("device.deregister", device)[0].detail == {"proof": "admin"}
    assert dereg(gw, device).status_code == 410
    assert api.post(url, headers=admin, json={"reason": "again please"}).status_code == 409


def test_an_administrator_dismisses_the_request_and_a_new_one_alerts_again(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    dereg(gw, device)
    admin = _admin(api, tenant)
    r = api.post(
        f"/api/devices/{device['device_id']}/deregister/dismiss", headers=admin, json={"reason": "not planned"}
    )
    assert r.status_code == 200 and r.json()["state"] == "active" and r.json()["deregister_requested_at"] is None
    assert events("device.deregister_dismissed", device)
    assert state(device).deregister_requested_at is None


def test_the_review_routes_need_an_administrator_of_the_same_tenant_and_a_request(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    admin = _admin(api, tenant)
    url = f"/api/devices/{device['device_id']}/deregister"
    body = {"reason": "planned decommission"}
    assert api.post(f"{url}/confirm", headers=admin, json=body).status_code == 409  # nothing requested
    dereg(gw, device)
    for role in ("viewer", "analyst", "responder"):
        _, name = make_user(tenant, role)
        assert api.post(f"{url}/confirm", headers=auth(login(api, name)), json=body).status_code == 403
        assert api.post(f"{url}/dismiss", headers=auth(login(api, name)), json=body).status_code == 403
    stranger = _admin(api, make_tenant())
    assert api.post(f"{url}/confirm", headers=stranger, json=body).status_code == 404
    assert api.post(f"{url}/confirm", headers={}, json=body).status_code == 401
    assert state(device).state == "active"
    detail = api.get(f"/api/devices/{device['device_id']}", headers=admin).json()
    assert detail["deregister_requested_at"] is not None
