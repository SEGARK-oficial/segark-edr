"""Console MFA (TOTP + recovery codes), tenant policy, and the signer/audit gauges."""

import time
import uuid

import pytest

from openedr import mfa
from openedr.db import session_scope
from openedr.models import User
from tests.conftest import PASSWORD, auth, enroll, login, make_enrollment_token, make_tenant, make_user


def _code(secret_b32: str, offset: int = 0) -> str:
    import base64

    secret = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    return mfa.totp(secret, mfa.current_step() + offset)


def _enroll(api, token):
    setup = api.post("/api/auth/mfa/setup", headers=auth(token)).json()
    activated = api.post("/api/auth/mfa/activate", json={"code": _code(setup["secret"])}, headers=auth(token))
    assert activated.status_code == 200, activated.text
    return setup["secret"], activated.json()["recovery_codes"]


def _password_step(api, username):
    r = api.post("/api/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200 and r.json()["mfa_required"] is True and "access_token" not in r.json()
    return r.json()["mfa_token"]


def test_rfc6238_reference_vector():
    # RFC 6238 appendix B, SHA-1 secret "12345678901234567890", T = 59 s -> 94287082 (8 digits) -> 287082.
    assert mfa.totp(b"12345678901234567890", 59 // 30) == "287082"


def test_enrolment_login_with_totp_replay_and_recovery_codes(api):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    token = login(api, name)
    secret, recovery = _enroll(api, token)
    assert len(recovery) == 10 and api.get("/api/auth/me", headers=auth(token)).json()["mfa_enabled"] is True
    # second step required from now on
    mfa_token = _password_step(api, name)
    assert api.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"}).status_code == 401
    code = _code(secret, 1)  # the next step: the activation already used the current one
    ok = api.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": code})
    assert ok.status_code == 200 and ok.json()["access_token"]
    replay = api.post("/api/auth/mfa/verify", json={"mfa_token": _password_step(api, name), "code": code})
    assert replay.status_code == 401  # the same code never works twice
    rc = recovery[0]
    assert (
        api.post("/api/auth/mfa/verify", json={"mfa_token": _password_step(api, name), "recovery_code": rc}).status_code
        == 200
    )
    assert (
        api.post("/api/auth/mfa/verify", json={"mfa_token": _password_step(api, name), "recovery_code": rc}).status_code
        == 401
    )  # single use
    assert api.post("/api/auth/mfa/verify", json={"mfa_token": token, "code": code}).status_code == 401  # access != mfa


def test_tenant_policy_forces_enrolment_for_admins(api, gw):
    tenant = make_tenant(mfa_min_role="admin")
    _, admin = make_user(tenant, "admin")
    _, viewer = make_user(tenant, "viewer")
    token = login(api, admin)
    blocked = api.get("/api/devices", headers=auth(token))
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "mfa_enrollment_required"
    assert api.get("/api/auth/me", headers=auth(token)).json()["mfa_enrollment_required"] is True
    _enroll(api, token)
    assert api.get("/api/devices", headers=auth(token)).status_code == 200  # same session, now enrolled
    assert api.get("/api/devices", headers=auth(login(api, viewer))).status_code == 200  # not required for viewers
    secret_less = api.post("/api/auth/mfa/disable", json={"password": PASSWORD, "code": "123456"}, headers=auth(token))
    assert secret_less.status_code == 403  # required for admins: cannot be switched off


def test_disable_when_optional_needs_password_and_code(api):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    token = login(api, name)
    secret, _ = _enroll(api, token)
    bad = api.post(
        "/api/auth/mfa/disable", json={"password": "wrong-password-xx", "code": _code(secret, 1)}, headers=auth(token)
    )
    assert bad.status_code == 400  # the session is valid; the confirmation is not
    good = api.post("/api/auth/mfa/disable", json={"password": PASSWORD, "code": _code(secret, 1)}, headers=auth(token))
    assert good.status_code == 200 and good.json()["enabled"] is False
    r = api.post("/api/auth/login", json={"username": name, "password": PASSWORD})
    assert "access_token" in r.json()


def test_admin_reset_requires_reenrolment_and_taints_four_eyes(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    user_id, name = make_user(tenant, "analyst")
    _enroll(api, login(api, name))
    r = api.post(f"/api/users/{user_id}/reset-mfa", headers=auth(login(api, admin)))
    assert r.status_code == 200
    with session_scope() as db:
        u = db.get(User, user_id)
        assert u.mfa_enabled_at is None and u.credential_issued_by is not None
    assert "access_token" in api.post("/api/auth/login", json={"username": name, "password": PASSWORD}).json()


def test_platform_admin_sets_the_policy(api):
    home = make_tenant(mfa_min_role="admin")
    _, root = make_user(home, "admin", platform_admin=True)
    token = login(api, root)
    _enroll(api, token)
    other = make_tenant()
    r = api.post(f"/api/tenants/{other}/mfa-policy", json={"min_role": "analyst"}, headers=auth(token))
    assert r.status_code == 200 and r.json()["mfa_min_role"] == "analyst"
    assert api.post(f"/api/tenants/{home}/mfa-policy", json={"min_role": None}, headers=auth(token)).status_code == 409
    _, tenant_admin = make_user(other, "admin")
    t2 = login(api, tenant_admin)
    assert api.post(f"/api/tenants/{other}/mfa-policy", json={"min_role": None}, headers=auth(t2)).status_code == 403


def test_secret_is_sealed_at_rest():
    user_id = uuid.uuid4()
    secret = mfa.new_secret()
    blob = mfa.seal(secret, user_id)
    assert secret not in blob and mfa.unseal(blob, user_id) == secret
    with pytest.raises(Exception):  # noqa: B017 - any authentication failure of AES-GCM
        mfa.unseal(blob, uuid.uuid4())  # bound to the user id


def test_second_factor_brute_force_is_throttled(api):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    secret, _ = _enroll(api, login(api, name))
    mfa_token = _password_step(api, name)
    for _ in range(5):
        api.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "111111"})
    blocked = api.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": _code(secret, 1)})
    assert blocked.status_code == 401  # even the right code, while blocked


def test_signer_gauges(api, gw):
    from openedr.api.app import _signer_gauges
    from openedr.api.gauges import SIGNER_OLDEST_PENDING, SIGNER_PENDING_ACTIONS

    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    device = enroll(gw, make_enrollment_token(tenant))
    api.post(
        f"/api/devices/{device['device_id']}/actions",
        headers=auth(login(api, admin)),
        json={"app_id": "LiveQuery", "kind": "LiveQuery", "payload": {"sql": "select 1"}, "reason": "gauge test"},
    )
    time.sleep(1.1)
    _signer_gauges()
    assert SIGNER_PENDING_ACTIONS._value.get() >= 1 and SIGNER_OLDEST_PENDING._value.get() >= 1


def test_mfa_token_is_single_use_and_superseded(api):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    secret, _ = _enroll(api, login(api, name))
    first = _password_step(api, name)
    second = _password_step(api, name)  # a newer password step replaces the first token
    assert api.post("/api/auth/mfa/verify", json={"mfa_token": first, "code": _code(secret, 1)}).status_code == 401
    assert api.post("/api/auth/mfa/verify", json={"mfa_token": second, "code": _code(secret, 1)}).status_code == 200
    again = api.post("/api/auth/mfa/verify", json={"mfa_token": second, "code": _code(secret, 0)})
    assert again.status_code == 401  # used once


def test_reset_mfa_of_a_user_without_mfa_is_refused(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    user_id, _ = make_user(tenant, "analyst")
    r = api.post(f"/api/users/{user_id}/reset-mfa", headers=auth(login(api, admin)))
    assert r.status_code == 409


def test_disable_has_the_same_failure_budget(api):
    """R4-05: wrong codes on /mfa/disable are counted; once blocked even the right code is refused."""
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    token = login(api, name)
    secret, _ = _enroll(api, token)
    for _ in range(5):
        bad = api.post("/api/auth/mfa/disable", json={"password": PASSWORD, "code": "000000"}, headers=auth(token))
        assert bad.status_code == 400
    right = api.post(
        "/api/auth/mfa/disable", json={"password": PASSWORD, "code": _code(secret, 1)}, headers=auth(token)
    )
    assert right.status_code == 400  # blocked
    assert api.get("/api/auth/me", headers=auth(token)).json()["mfa_enabled"] is True
