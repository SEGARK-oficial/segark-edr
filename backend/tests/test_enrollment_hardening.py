"""Enrollment token defaults, the agent-chosen group and the per-tenant ``require_pop`` flag (security review
11/2026; routes_admin.py, gateway/app.py)."""

import uuid
from datetime import timedelta

from sqlalchemy import select

from openedr.db import session_scope
from openedr.models import AuditEvent, Device, EnrollmentToken, Tenant
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_device_identity import Key, code, comps, enroll_with_key, fp, refresh


def _admin(api, tenant=None):
    tenant = tenant or make_tenant()
    _, name = make_user(tenant, "admin")
    return tenant, auth(login(api, name))


def _row(token_id: str) -> EnrollmentToken:
    with session_scope() as db:
        row = db.get(EnrollmentToken, uuid.UUID(token_id))
        db.expunge(row)
        return row


# ----------------------------------------------------------------------------------------- token defaults


def test_a_new_token_is_bounded_by_default(api):
    _, admin = _admin(api)
    created = api.post("/api/enrollment-tokens", json={"name": "fleet"}, headers=admin).json()
    assert created["max_uses"] == 100 and created["allow_agent_group"] is False
    expires = _row(created["id"]).expires_at
    assert timedelta(days=6, hours=23) < expires - utc_now() <= timedelta(days=7, minutes=1)


def test_larger_or_unlimited_tokens_are_an_explicit_choice(api):
    _, admin = _admin(api)
    big = api.post(
        "/api/enrollment-tokens",
        json={"name": "big", "max_uses": 5000, "expires_in_days": 30, "allow_agent_group": True},
        headers=admin,
    ).json()
    assert big["max_uses"] == 5000 and big["allow_agent_group"] is True
    assert timedelta(days=29) < _row(big["id"]).expires_at - utc_now() <= timedelta(days=30, minutes=1)
    unlimited = api.post("/api/enrollment-tokens", json={"name": "open", "max_uses": None}, headers=admin).json()
    assert unlimited["max_uses"] is None


def test_the_hundred_and_first_enrollment_is_refused(api, gw):
    _, admin = _admin(api)
    created = api.post("/api/enrollment-tokens", json={"name": "fleet", "max_uses": 2}, headers=admin).json()
    enroll(gw, created["token"])
    enroll(gw, created["token"], hostname="h2")
    assert gw.post("/enroll", json={"registration_token": created["token"], "hostname": "h3"}).status_code == 403


def test_token_creation_is_audited_with_the_group_choice(api):
    _, admin = _admin(api)
    created = api.post("/api/enrollment-tokens", json={"name": "audited"}, headers=admin).json()
    with session_scope() as db:
        event = db.execute(
            select(AuditEvent).where(
                AuditEvent.action == "enrollment_token.create", AuditEvent.target_id == created["id"]
            )
        ).scalar_one()
        assert event.detail["max_uses"] == 100 and event.detail["allow_agent_group"] is False


# ------------------------------------------------------------------------------------------- agent group


def _group_of(device: dict) -> str:
    with session_scope() as db:
        return db.get(Device, uuid.UUID(device["device_id"])).group_name


def test_the_agent_cannot_choose_its_group_unless_the_token_allows_it(gw):
    tenant = make_tenant()
    assert _group_of(enroll(gw, make_enrollment_token(tenant), group="privileged")) == "default"
    allowed = make_enrollment_token(tenant, allow_agent_group=True)
    assert _group_of(enroll(gw, allowed, group="db-servers")) == "db-servers"
    fixed = make_enrollment_token(tenant, group_name="web", allow_agent_group=True)
    assert _group_of(enroll(gw, fixed, group="db-servers")) == "web"  # the token's own group always wins


def test_a_tokens_own_group_beats_the_agents(gw):
    tenant = make_tenant()
    assert _group_of(enroll(gw, make_enrollment_token(tenant, group_name="web"), group="x")) == "web"


# --------------------------------------------------------------------------------------------- require_pop


def _require_pop(api, tenant, value: bool = True):
    _, name = make_user(make_tenant(), "admin", platform_admin=True)
    return api.post(f"/api/tenants/{tenant}/pop-policy", json={"require_pop": value}, headers=auth(login(api, name)))


def test_require_pop_is_off_by_default_and_a_keyless_device_refreshes(gw):
    tenant = make_tenant()
    device = enroll_with_key(gw, None)
    with session_scope() as db:
        assert db.get(Tenant, tenant).require_pop is False
    assert refresh(gw, device, device["session_bearer"], None).status_code == 200


def test_require_pop_refuses_keyless_devices_and_keeps_the_session(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    assert _require_pop(api, tenant).json()["require_pop"] is True
    r = refresh(gw, device, device["session_bearer"], None)
    assert r.status_code == 401 and code(r) == "pop_required" and "date" in r.headers
    # the bearer is not rotated or revoked by the refusal
    assert gw.get(
        f"/devices/{device['device_id']}/policy", headers={"Authorization": f"Bearer {device['session_bearer']}"}
    ).status_code in (200, 404)
    with session_scope() as db:
        refusal = db.execute(
            select(AuditEvent).where(
                AuditEvent.action == "device.session_pop_refused", AuditEvent.target_id == device["device_id"]
            )
        ).scalar_one()
        assert refusal.outcome == "denied" and refusal.detail == {"code": "pop_required"}
        policy = db.execute(
            select(AuditEvent).where(AuditEvent.action == "tenant.pop_policy", AuditEvent.target_id == str(tenant))
        ).scalar_one()
        assert policy.detail == {"require_pop": True, "was": False}


def test_a_keyless_device_that_sends_a_v2_proof_registers_its_key_and_is_accepted(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    _require_pop(api, tenant)
    key = Key()
    r = refresh(gw, device, device["session_bearer"], key.pop(device["device_id"], comps()))
    assert r.status_code == 200
    again = refresh(gw, device, r.json()["session_bearer"], key.pop(device["device_id"], comps()))
    assert again.status_code == 200


def test_require_pop_does_not_touch_devices_with_a_key_or_other_tenants(api, gw):
    tenant = make_tenant()
    other = enroll(gw, make_enrollment_token(make_tenant()))
    _require_pop(api, tenant)
    key = Key()
    keyed = enroll(
        gw,
        make_enrollment_token(tenant),
        device_public_key=key.pk,
        fingerprint_components=comps(),
        fingerprint=fp(comps()),
    )
    assert refresh(gw, keyed, keyed["session_bearer"], key.pop(keyed["device_id"], comps())).status_code == 200
    assert refresh(gw, other, other["session_bearer"], None).status_code == 200


def test_only_a_platform_admin_sets_the_pop_policy(api):
    tenant, admin = _admin(api)
    assert api.post(f"/api/tenants/{tenant}/pop-policy", json={"require_pop": True}, headers=admin).status_code == 403
    assert _require_pop(api, uuid.uuid4()).status_code == 404
    assert _require_pop(api, tenant).status_code == 200
    assert _require_pop(api, tenant, False).json()["require_pop"] is False


# ------------------------------------------------------------------------------------- install link defaults


def test_an_install_link_is_single_use_and_short_lived_by_default(api, gw, site):
    from datetime import datetime

    from tests.test_installer import _people, _release, _secret, _token_id

    tenant, t = _people(api)
    _release(api, site, t["platform"])
    token = make_enrollment_token(tenant)
    r = api.post(
        "/api/install-links",
        headers=auth(t["admin"]),
        json={"enrollment_token_id": _token_id(token), "name": "windows one-liner"},
    )
    assert r.status_code == 201, r.text
    link = r.json()
    assert link["max_uses"] == 1
    assert abs(datetime.fromisoformat(link["expires_at"]) - (utc_now() + timedelta(hours=8))) < timedelta(minutes=2)
    assert link["windows"]["secret_on_command_line"] is True and "single-use" in link["windows"]["warning"]
    assert gw.get(f"/install/{_secret(link)}.sh").status_code == 200
    assert gw.get(f"/install/{_secret(link)}.sh").status_code == 404  # used up


def test_a_rollout_link_is_an_explicit_choice(api, site):
    from tests.test_installer import _people, _release, _token_id

    tenant, t = _people(api)
    _release(api, site, t["platform"])
    token = _token_id(make_enrollment_token(tenant))
    body = {"enrollment_token_id": token, "name": "gpo", "max_uses": 500, "expires_in_hours": 72}
    link = api.post("/api/install-links", headers=auth(t["admin"]), json=body).json()
    assert link["max_uses"] == 500
    unlimited = api.post("/api/install-links", headers=auth(t["admin"]), json={**body, "max_uses": None}).json()
    assert unlimited["max_uses"] is None
