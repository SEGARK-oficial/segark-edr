"""Management API: deny-by-default, RBAC, tenant isolation, session security."""

import re
import time
import uuid

import jwt
import pytest

from openedr.api.app import PUBLIC_PATHS
from openedr.api.app import app as api_app
from openedr.settings import get_settings
from tests.conftest import (
    PASSWORD,
    auth,
    enroll,
    login,
    make_enrollment_token,
    make_tenant,
    make_user,
)


def _concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)


def _schema_operations() -> list[tuple[str, str]]:
    """Every (method, path) the app serves, from its OpenAPI schema (public, version-stable API)."""
    ops = []
    for path, item in api_app.openapi()["paths"].items():
        for method in item:
            if method in {"get", "post", "put", "patch", "delete"}:
                ops.append((method.upper(), path))
    return ops


def test_every_non_public_route_requires_authentication(api):
    checked = 0
    for method, path in _schema_operations():
        if path in PUBLIC_PATHS:
            continue
        r = api.request(method, _concrete(path), json={})
        assert r.status_code == 401, f"{method} {path} answered {r.status_code} without credentials"
        checked += 1
    assert checked >= 20


def test_public_routes_are_only_the_expected_ones(api):
    open_ops = []
    for method, path in _schema_operations():
        r = api.request(method, _concrete(path), json={})
        if r.status_code != 401:
            open_ops.append(path)
    assert set(open_ops) <= PUBLIC_PATHS, set(open_ops) - PUBLIC_PATHS


def test_token_signed_with_the_old_placeholder_secret_is_rejected(api):
    s = get_settings()
    forged = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "tid": str(uuid.uuid4()),
            "sid": str(uuid.uuid4()),
            "typ": "access",
            "role": "admin",
            "iss": s.console_jwt_issuer,
            "aud": s.console_jwt_audience,
            "iat": int(time.time()),
            "exp": int(time.time()) + 600,
        },
        "supersecretkey_change_me_in_prod",
        algorithm="HS256",
    )
    assert api.get("/api/devices", headers=auth(forged)).status_code == 401
    unsigned = jwt.encode({"sub": "x", "typ": "access"}, key=None, algorithm="none")
    assert api.get("/api/devices", headers=auth(unsigned)).status_code == 401


def test_role_hierarchy_is_enforced(api):
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    _, analyst = make_user(tenant, "analyst")
    vt, at = login(api, viewer), login(api, analyst)
    assert api.get("/api/devices", headers=auth(vt)).status_code == 200
    assert api.get("/api/users", headers=auth(vt)).status_code == 403
    assert api.post("/api/enrollment-tokens", json={"name": "x"}, headers=auth(at)).status_code == 403
    assert api.get("/api/audit", headers=auth(at)).status_code == 403
    assert api.get("/api/tenants", headers=auth(at)).status_code == 403


def test_saved_searches_and_catalog_follow_the_roles(api):
    """Data lake searches: anyone reads the catalog and the shared searches; saving and running need analyst;
    another tenant's search does not exist."""
    tenant, other = make_tenant(), make_tenant()
    _, viewer = make_user(tenant, "viewer")
    _, analyst = make_user(tenant, "analyst")
    _, outsider = make_user(other, "admin")
    vt, at, ot = login(api, viewer), login(api, analyst), login(api, outsider)
    body = {"name": "Compartilhada", "visibility": "tenant", "definition": {"kind": "events"}}
    assert api.post("/api/saved-searches", json=body, headers=auth(vt)).status_code == 403
    created = api.post("/api/saved-searches", json=body, headers=auth(at))
    assert created.status_code == 201, created.text
    sid = created.json()["id"]
    assert api.get("/api/datalake/library", headers=auth(vt)).status_code == 200
    assert api.get("/api/saved-searches", headers=auth(vt)).json()["total"] == 1
    assert api.get(f"/api/saved-searches/{sid}", headers=auth(vt)).status_code == 200
    assert api.post(f"/api/saved-searches/{sid}/run", headers=auth(vt)).status_code == 403
    assert api.patch(f"/api/saved-searches/{sid}", json={"name": "Outra"}, headers=auth(vt)).status_code == 403
    assert api.delete(f"/api/saved-searches/{sid}", headers=auth(vt)).status_code == 403
    assert api.get(f"/api/saved-searches/{sid}", headers=auth(ot)).status_code == 404
    assert api.delete(f"/api/saved-searches/{sid}", headers=auth(ot)).status_code == 404
    assert api.get("/api/saved-searches", headers=auth(ot)).json()["total"] == 0


def test_admin_cannot_escalate_beyond_tenant_or_own_role(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    assert api.get("/api/tenants", headers=auth(token)).status_code == 403  # not a platform admin
    r = api.post(
        "/api/users",
        json={"username": f"n{uuid.uuid4().hex[:6]}", "role": "admin", "is_platform_admin": True},
        headers=auth(token),
    )
    assert r.status_code == 201 and r.json()["user"]["is_platform_admin"] is False


def test_tenants_cannot_see_or_touch_each_other(api, gw):
    a, b = make_tenant(), make_tenant()
    _, admin_a = make_user(a, "admin")
    b_user_id, _ = make_user(b, "viewer")
    device_b = enroll(gw, make_enrollment_token(b))
    ta = login(api, admin_a)
    did = device_b["device_id"]
    assert api.get(f"/api/devices/{did}", headers=auth(ta)).status_code == 404
    assert api.patch(f"/api/devices/{did}", json={"group": "x"}, headers=auth(ta)).status_code == 404
    assert api.post(f"/api/devices/{did}/revoke", headers=auth(ta)).status_code == 404
    assert (
        api.post(
            f"/api/devices/{did}/actions",
            json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "test"},
            headers=auth(ta),
        ).status_code
        == 404
    )
    assert api.patch(f"/api/users/{b_user_id}", json={"role": "admin"}, headers=auth(ta)).status_code == 404
    listed = api.get("/api/devices", headers=auth(ta)).json()
    assert all(item["id"] != did for item in listed["items"])
    assert api.get("/api/audit", headers=auth(ta)).json()["items"] == [] or all(
        e["target_id"] != did for e in api.get("/api/audit", headers=auth(ta)).json()["items"]
    )


def test_responses_never_carry_credentials(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    created = api.post("/api/enrollment-tokens", json={"name": "fleet"}, headers=auth(token)).json()
    secret = created["token"]
    enroll(gw, secret)
    listing = api.get("/api/enrollment-tokens", headers=auth(token)).text
    devices = api.get("/api/devices", headers=auth(token)).text
    assert secret not in listing and secret not in devices
    for forbidden in ("token_hash", "password_hash", "session_bearer", "key_hash"):
        assert forbidden not in listing and forbidden not in devices


def test_login_lockout_after_repeated_failures(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "viewer")
    for _ in range(5):
        assert api.post("/api/auth/login", json={"username": user, "password": "wrong"}).status_code == 401
    assert api.post("/api/auth/login", json={"username": user, "password": PASSWORD}).status_code == 401


def test_unknown_user_and_wrong_password_look_the_same(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "viewer")
    a = api.post("/api/auth/login", json={"username": user, "password": "wrong"})
    b = api.post("/api/auth/login", json={"username": "nobody-here", "password": "wrong"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_must_change_password_is_enforced_server_side(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "admin", must_change=True)
    token = login(api, user)
    assert api.get("/api/devices", headers=auth(token)).status_code == 403
    assert api.get("/api/auth/me", headers=auth(token)).status_code == 200
    r = api.post(
        "/api/auth/change-password",
        headers=auth(token),
        json={"current_password": PASSWORD, "new_password": "Brand-New-Passphrase-42"},
    )
    assert r.status_code == 200
    assert api.get("/api/devices", headers=auth(token)).status_code == 200


def test_weak_new_password_is_refused(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "viewer")
    token = login(api, user)
    for weak in ("short", "alllowercaseletters", user + "Aa1!xx"):
        r = api.post(
            "/api/auth/change-password", headers=auth(token), json={"current_password": PASSWORD, "new_password": weak}
        )
        assert r.status_code == 400


def test_refresh_rotation_and_reuse_detection(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "viewer")
    login(api, user)
    first_cookie = api.cookies.get("openedr_refresh")
    csrf = {"x-openedr-csrf": "1"}
    assert api.post("/api/auth/refresh").status_code == 403  # CSRF header required
    r = api.post("/api/auth/refresh", headers=csrf)
    assert r.status_code == 200
    second_access = r.json()["access_token"]
    api.cookies.clear()
    api.cookies.set("openedr_refresh", first_cookie)
    # Seconds after the rotation (another tab refreshed first): 409, retry; the session survives.
    superseded = api.post("/api/auth/refresh", headers=csrf)
    assert superseded.status_code == 409 and superseded.json()["error"]["code"] == "refresh_superseded"
    assert api.get("/api/devices", headers=auth(second_access)).status_code == 200
    # Later, a replayed rotated token means someone else holds the newer one: the session dies.
    from datetime import timedelta

    from sqlalchemy import update

    from openedr.db import session_scope
    from openedr.models import ConsoleSession
    from openedr.timeutil import utc_now

    with session_scope() as db:
        db.execute(
            update(ConsoleSession)
            .where(ConsoleSession.rotated_at.is_not(None))
            .values(rotated_at=utc_now() - timedelta(minutes=1))
        )
    assert api.post("/api/auth/refresh", headers=csrf).status_code == 401
    assert api.get("/api/devices", headers=auth(second_access)).status_code == 401


def test_logout_revokes_the_access_token_immediately(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "viewer")
    token = login(api, user)
    assert api.get("/api/devices", headers=auth(token)).status_code == 200
    assert api.post("/api/auth/logout", headers={"x-openedr-csrf": "1"}).status_code == 200
    assert api.get("/api/devices", headers=auth(token)).status_code == 401


def test_disabling_a_user_kills_their_sessions(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    victim_id, victim = make_user(tenant, "viewer")
    victim_token = login(api, victim)
    admin_token = login(api, admin)
    assert api.patch(f"/api/users/{victim_id}", json={"disabled": True}, headers=auth(admin_token)).status_code == 200
    assert api.get("/api/devices", headers=auth(victim_token)).status_code == 401


@pytest.mark.parametrize("path", ["/api/health/live"])
def test_health_is_public(api, path):
    assert api.get(path).status_code == 200


def test_readiness_reports_dependencies(api):
    r = api.get("/api/health/ready")
    assert r.status_code == 200 and r.json()["checks"] == {"postgres": "ok", "clickhouse": "ok"}
