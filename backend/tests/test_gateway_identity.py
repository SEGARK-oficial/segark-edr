"""Enrollment, session refresh, deregistration and device states (contract §1–§4)."""

import uuid
from datetime import timedelta

from sqlalchemy import select, update

from openedr.db import session_scope
from openedr.models import Device, DeviceSession, EnrollmentToken
from openedr.timeutil import utc_now
from tests.conftest import authorize_uninstall, enroll, feed_request, make_enrollment_token, make_tenant

STATUS_XML_MIN = (
    '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
    '<meta timestamp="2026-10-21T10:00:00Z" softwareVersion="3.0.0"/><computerName>h</computerName>'
    "</cs:computerStatus>"
)


def _status(gw, device, bearer=None):
    return gw.post(
        f"/devices/{device['device_id']}/status",
        content=STATUS_XML_MIN,
        headers={"Authorization": f"Bearer {bearer or device['session_bearer']}", "Content-Type": "application/xml"},
    )


def test_enroll_returns_the_contract_fields_and_applies_metadata(gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant, group_name="linux-servers", tags={"site": "sp"})
    body = enroll(
        gw,
        token,
        hostname="web-01",
        machine_id="ab" * 32,
        arch="x86_64",
        agent_version="3.0.0",
        tags={"env": "prod", "site": "rj"},
        group="ignored-when-token-has-group",
    )
    assert set(body) == {"device_id", "tenant_id", "session_bearer", "expires_in"}
    assert body["tenant_id"] == str(tenant) and body["expires_in"] > 0
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(body["device_id"]))
        assert device.hostname == "web-01" and device.arch == "x86_64" and device.agent_version == "3.0.0"
        assert device.group_name == "linux-servers"
        assert device.tags == {"env": "prod", "site": "sp"}  # token tags win
        assert device.machine_id_hash == "ab" * 32
        stored = db.execute(select(DeviceSession).where(DeviceSession.device_id == device.id)).scalar_one()
        assert stored.token_hash != body["session_bearer"]  # only the digest is stored
        assert db.execute(select(EnrollmentToken.uses)).scalars().all()


def test_enroll_group_from_body_when_token_has_none_and_allows_it(gw):
    tenant = make_tenant()
    body = enroll(gw, make_enrollment_token(tenant, allow_agent_group=True), group="db-servers")
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(body["device_id"])).group_name == "db-servers"


def test_enroll_refuses_unusable_tokens_with_403(gw):
    tenant = make_tenant()
    revoked = make_enrollment_token(tenant, revoked_at=utc_now())
    expired = make_enrollment_token(tenant, expires_at=utc_now() - timedelta(seconds=1))
    single = make_enrollment_token(tenant, max_uses=1)
    for token in (revoked, expired, "oet_does-not-exist"):
        assert gw.post("/enroll", json={"registration_token": token, "hostname": "h"}).status_code == 403
    assert gw.post("/enroll", json={"registration_token": single, "hostname": "h"}).status_code == 200
    assert gw.post("/enroll", json={"registration_token": single, "hostname": "h2"}).status_code == 403


def test_enroll_rejects_malformed_bodies_with_400(gw):
    token = make_enrollment_token(make_tenant())
    assert gw.post("/enroll", json={"hostname": "h"}).status_code == 400
    assert (
        gw.post("/enroll", json={"registration_token": token, "hostname": "h", "tags": {"bad key!": "v"}}).status_code
        == 400
    )
    assert (
        gw.post(
            "/enroll", json={"registration_token": token, "hostname": "h", "tags": {f"k{i}": "v" for i in range(33)}}
        ).status_code
        == 400
    )
    assert gw.post("/enroll", content=b"not json", headers={"Content-Type": "application/json"}).status_code == 400


def test_reinstall_supersedes_the_offline_record(gw, api):
    from datetime import timedelta

    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    old = enroll(gw, token, machine_id="ef" * 32)
    with session_scope() as db:
        db.get(Device, uuid.UUID(old["device_id"])).last_seen_at = utc_now() - timedelta(days=3)
    new = enroll(gw, token, machine_id="ef" * 32)
    with session_scope() as db:
        old_row = db.get(Device, uuid.UUID(old["device_id"]))
        assert str(old_row.superseded_by) == new["device_id"] and old_row.state == "superseded"
        assert db.get(Device, uuid.UUID(new["device_id"])).possible_clone_of is None


def test_enroll_flags_possible_clones(gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    first = enroll(gw, token, machine_id="cd" * 32)
    # the first identity is running (an unused one is the lost-answer retry of the same host, see enroll_retry.py)
    gw.get(f"/devices/{first['device_id']}/policy", headers={"Authorization": f"Bearer {first['session_bearer']}"})
    second = enroll(gw, token, machine_id="cd" * 32)
    assert first["device_id"] != second["device_id"]  # identity is never reused from a non-secret id
    with session_scope() as db:
        # The first record was heard from within the presence window: a clone (or a reinstall too recent to
        # judge). Both stay active and the new one carries the hint (review item 1; the deferred replacement
        # is in test_device_lifecycle.py).
        assert str(db.get(Device, uuid.UUID(second["device_id"])).possible_clone_of) == first["device_id"]
        assert db.get(Device, uuid.UUID(first["device_id"])).state == "active"


def test_session_refresh_rotates_and_invalidates_the_previous_bearer(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    r = gw.post(
        f"/devices/{device['device_id']}/session",
        json={"device_id": device["device_id"]},
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200 and set(r.json()) == {"session_bearer", "expires_in"}
    new = r.json()["session_bearer"]
    assert new != device["session_bearer"]
    assert _status(gw, device).status_code == 401  # old bearer revoked
    assert _status(gw, device, bearer=new).status_code == 200


def test_expired_bearer_can_refresh_within_the_grace_window(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    with session_scope() as db:
        db.execute(
            update(DeviceSession)
            .where(DeviceSession.device_id == uuid.UUID(device["device_id"]))
            .values(expires_at=utc_now() - timedelta(days=2))
        )
    assert _status(gw, device).status_code == 401  # expired for normal calls
    r = gw.post(
        f"/devices/{device['device_id']}/session",
        json={},
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200


def test_bearer_older_than_the_grace_window_cannot_refresh(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    with session_scope() as db:
        db.execute(
            update(DeviceSession)
            .where(DeviceSession.device_id == uuid.UUID(device["device_id"]))
            .values(expires_at=utc_now() - timedelta(days=31))
        )
    r = gw.post(
        f"/devices/{device['device_id']}/session",
        json={},
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 401


def test_lost_refresh_response_can_be_retried_once(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    url = f"/devices/{device['device_id']}/session"
    old = {"Authorization": f"Bearer {device['session_bearer']}"}
    first = gw.post(url, json={}, headers=old)
    assert first.status_code == 200
    # The response was lost: the agent retries with the old bearer. Accepted once (N-09).
    retry = gw.post(url, json={}, headers=old)
    assert retry.status_code == 200
    assert gw.post(url, json={}, headers=old).status_code == 401  # not a second time
    assert _status(gw, device, bearer=first.json()["session_bearer"]).status_code == 401  # superseded by the retry
    current = retry.json()["session_bearer"]
    assert _status(gw, device, bearer=current).status_code == 200  # the agent uses the newest bearer
    lost = {"Authorization": f"Bearer {first.json()['session_bearer']}"}
    assert gw.post(url, json={}, headers=lost).status_code == 401  # once the newest is used, no more retries


def test_rotated_bearer_cannot_refresh_after_the_new_one_was_used(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    url = f"/devices/{device['device_id']}/session"
    old = {"Authorization": f"Bearer {device['session_bearer']}"}
    new = gw.post(url, json={}, headers=old).json()["session_bearer"]
    assert _status(gw, device, bearer=new).status_code == 200  # the agent used the new bearer
    assert gw.post(url, json={}, headers=old).status_code == 401


def test_registration_token_reauth_is_off_by_default_and_bound_to_the_enrolling_token(gw):
    tenant = make_tenant()
    plain = make_enrollment_token(tenant)
    device = enroll(gw, plain)
    url = f"/devices/{device['device_id']}/session"
    # Default token: re-authentication disabled (N-01).
    assert gw.post(url, json={"device_id": device["device_id"], "registration_token": plain}).status_code == 401
    reauth = make_enrollment_token(tenant, allow_session_reauth=True)
    other = enroll(gw, reauth)
    # A reauth-enabled token of the same tenant that did NOT enroll this device cannot take it over.
    assert gw.post(url, json={"device_id": device["device_id"], "registration_token": reauth}).status_code == 401
    assert _status(gw, device).status_code == 200  # the victim's bearer still works
    # The token that enrolled the device, with reauth enabled, works without Authorization (§1.2).
    r = gw.post(
        f"/devices/{other['device_id']}/session", json={"device_id": other["device_id"], "registration_token": reauth}
    )
    assert r.status_code == 200
    foreign = make_enrollment_token(make_tenant(), allow_session_reauth=True)
    assert gw.post(url, json={"device_id": device["device_id"], "registration_token": foreign}).status_code == 401


def test_bearer_of_one_device_is_rejected_on_another(gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    a, b = enroll(gw, token), enroll(gw, token)
    r = gw.post(
        f"/devices/{b['device_id']}/status",
        content=STATUS_XML_MIN,
        headers={"Authorization": f"Bearer {a['session_bearer']}"},
    )
    assert r.status_code == 401
    body, headers = feed_request(a, [], batch_id=1)
    assert gw.post(f"/devices/{b['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code == 401


def test_blocked_device_gets_403_and_revoked_device_gets_410_device_revoked(gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    blocked, revoked = enroll(gw, token), enroll(gw, token)
    with session_scope() as db:
        db.get(Device, uuid.UUID(blocked["device_id"])).state = "blocked"
        db.get(Device, uuid.UUID(revoked["device_id"])).state = "revoked"
    assert _status(gw, blocked).status_code == 403
    r = _status(gw, revoked)
    assert r.status_code == 410 and r.json()["code"] == "device_revoked"  # contract §10: the agent exits 54
    r = gw.post(
        f"/devices/{revoked['device_id']}/session",
        json={},
        headers={"Authorization": f"Bearer {revoked['session_bearer']}"},
    )
    assert r.status_code == 410 and r.json()["code"] == "device_revoked"


def test_deregister_is_final_and_idempotent(gw):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    authorize_uninstall(device["device_id"])  # the platform's authorization (more in tests/test_deregistration.py)
    hdr = {"Authorization": f"Bearer {device['session_bearer']}"}
    assert gw.post(f"/devices/{device['device_id']}/deregister", json={}, headers=hdr).status_code == 200
    again = gw.post(f"/devices/{device['device_id']}/deregister", json={}, headers=hdr)
    assert again.status_code == 410 and again.json() == {"code": "device_removed"}
    r = _status(gw, device)
    assert r.status_code == 410 and r.json()["code"] == "device_removed"
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(device["device_id"])).state == "deregistered"


def test_malformed_device_id_and_missing_bearer_are_401(gw):
    assert gw.post("/devices/not-a-uuid/status", content=STATUS_XML_MIN).status_code == 401
    assert gw.post(f"/devices/{uuid.uuid4()}/status", content=STATUS_XML_MIN).status_code == 401
