"""API v1 for SOAR (docs/features/api-v1.md): service principals, scopes, guardrails, idempotency, rotation."""

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from openedr import service_principal
from openedr.api.routes_v1 import openapi_schema
from openedr.db import session_scope
from openedr.models import ApiIdempotency, AuditEvent, Device, ServiceAccount, User
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

ISOLATE = {"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "soar playbook"}


@pytest.fixture(autouse=True)
def _fresh_buckets():
    service_principal.reset_rate_limits()


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    _, admin2 = make_user(tenant, "admin")
    device = enroll(gw, make_enrollment_token(tenant, group_name="web"), hostname="Web-01")
    other = enroll(gw, make_enrollment_token(tenant, group_name="db"), hostname="db-01")
    return {
        "tenant": tenant,
        "admin": login(api, admin),
        "admin2": login(api, admin2),
        "device": device,
        "other": other,
    }


def _account(api, org, **body):
    body = {"name": "SOAR", "scopes": ["alerts:read"], **body}
    r = api.post("/api/service-accounts", json=body, headers=auth(org["admin"]))
    assert r.status_code == 201, r.text
    return r.json()


def _soar(api, org, **body):
    scopes = ["alerts:read", "alerts:write", "cases:read", "cases:write", "devices:read", "actions:read"]
    return _account(api, org, scopes=[*scopes, "response:contain", "response:remediate"], **body)


def _alert(gw, org, external_id="soar-1"):
    body, headers = feed_request(org["device"], [ar.detection(external_id, 4242, "high")], batch_id=1)
    r = gw.post(f"/devices/{org['device']['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _act(api, token, device_id, body=ISOLATE, key=None):
    headers = {**auth(token), "Idempotency-Key": key or uuid.uuid4().hex}
    return api.post(f"/api/v1/devices/{device_id}/actions", json=body, headers=headers)


def test_management_validates_scopes_and_role_and_hides_the_shadow_user(api, org):
    path = "/api/service-accounts"
    r = api.post(
        path, json={"name": "x", "scopes": ["response:contain"], "max_role": "analyst"}, headers=auth(org["admin"])
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_service_role"
    r = api.post(path, json={"name": "x", "scopes": ["alerts:read"], "max_role": "admin"}, headers=auth(org["admin"]))
    assert r.status_code == 400
    made = _soar(api, org)
    account = made["account"]
    assert account["max_role"] == "responder" and account["action_cap_per_hour"] == 20
    with session_scope() as db:
        user = db.get(User, uuid.UUID(account["id"]))
        assert user.is_service and user.role == "responder" and user.username.startswith("svc-")
        username = user.username
    # never a person: not listed, not editable, not an assignee, cannot log in
    users = api.get("/api/users", params={"limit": 200}, headers=auth(org["admin"])).json()["items"]
    assert account["id"] not in {u["id"] for u in users}
    assert (
        api.patch(f"/api/users/{account['id']}", json={"role": "admin"}, headers=auth(org["admin"])).status_code == 404
    )
    assignees = api.get("/api/triage/assignees", headers=auth(org["admin"])).json()["items"]
    assert account["id"] not in {a["id"] for a in assignees}
    r = api.post("/api/auth/login", json={"username": username, "password": "!service-account"})
    assert r.status_code == 401


def test_service_token_only_on_v1_and_scopes_are_enforced(api, gw, org):
    token = _account(api, org)["token"]
    _alert(gw, org)
    assert api.get("/api/alerts", headers=auth(token)).status_code == 401  # console route: never
    assert api.get("/api/users", headers=auth(token)).status_code == 401
    r = api.get("/api/v1/alerts", headers=auth(token))
    assert r.status_code == 200 and len(r.json()["items"]) == 1
    assert r.headers["X-RateLimit-Limit"] == str(service_principal.RATE_PER_MINUTE)
    alert_id = r.json()["items"][0]["id"]
    assert api.get(f"/api/v1/alerts/{alert_id}", headers=auth(token)).status_code == 200
    for method, path in (
        ("PATCH", f"/api/v1/alerts/{alert_id}"),
        ("GET", "/api/v1/cases"),
        ("GET", "/api/v1/devices"),
        ("GET", "/api/v1/actions"),
    ):
        r = api.request(method, path, json={"status": "in_progress"}, headers=auth(token))
        assert r.status_code == 403 and r.json()["error"]["code"] == "scope_denied", (method, path, r.text)
    r = _act(api, token, org["device"]["device_id"])
    assert r.status_code == 403 and r.json()["error"]["code"] == "scope_denied"
    me = api.get("/api/v1/me", headers=auth(token)).json()
    assert me["type"] == "service_account" and me["scopes"] == ["alerts:read"]
    assert api.get("/api/v1/me", headers=auth("oedrsvc_" + "x" * 43)).status_code == 401


def test_a_soar_playbook_end_to_end_with_audit(api, gw, org):
    token = _soar(api, org)["token"]
    _alert(gw, org)
    # lookup by hostname (case-insensitive) and by the address the platform saw
    found = api.get("/api/v1/devices", params={"hostname": "web-01"}, headers=auth(token)).json()["items"]
    assert [d["id"] for d in found] == [org["device"]["device_id"]]
    assert api.get("/api/v1/devices", params={"ip": "not-an-ip"}, headers=auth(token)).status_code == 400
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(org["device"]["device_id"])).values(last_ip="10.1.2.3"))
    by_ip = api.get("/api/v1/devices", params={"ip": "10.1.2.3"}, headers=auth(token)).json()["items"]
    assert [d["id"] for d in by_ip] == [org["device"]["device_id"]]
    # contain, then follow the action
    r = _act(api, token, org["device"]["device_id"], key="incident-42")
    assert r.status_code == 201, r.text
    action = r.json()
    assert action["state"] == "queued"
    assert api.get(f"/api/v1/actions/{action['id']}", headers=auth(token)).json()["id"] == action["id"]
    # note and resolve the alert, open a case
    alert_id = api.get("/api/v1/alerts", headers=auth(token)).json()["items"][0]["id"]
    assert (
        api.post(f"/api/v1/alerts/{alert_id}/notes", json={"body": "isolated by SOAR"}, headers=auth(token)).status_code
        == 201
    )
    case = api.post("/api/v1/cases", json={"title": "INC-42", "alert_id": alert_id}, headers=auth(token))
    assert case.status_code == 201, case.text
    patched = api.patch(
        f"/api/v1/alerts/{alert_id}",
        json={"status": "resolved", "resolution": "true positive, host isolated"},
        headers=auth(token),
    )
    assert patched.status_code == 200, patched.text
    with session_scope() as db:
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.tenant_id == org["tenant"], AuditEvent.action == "action.create")
        ).all()
        assert [(e.actor_type, e.actor_id) for e in events] == [("service_account", action["requested_by"])]
        assert events[0].detail["via"] == "api_v1"
        account = db.scalar(select(ServiceAccount).where(ServiceAccount.tenant_id == org["tenant"]))
        assert account.last_used_at is not None and account.last_used_ip


def test_idempotency_replay_conflict_and_expiry(api, org):
    token = _soar(api, org)["token"]
    device = org["device"]["device_id"]
    first = _act(api, token, device, key="k-1")
    assert first.status_code == 201
    again = _act(api, token, device, key="k-1")
    assert again.status_code == 200 and again.headers["Idempotent-Replayed"] == "true"
    assert again.json()["id"] == first.json()["id"]
    other = _act(api, token, device, body={**ISOLATE, "reason": "another reason"}, key="k-1")
    assert other.status_code == 409 and other.json()["error"]["code"] == "idempotency_conflict"
    missing = api.post(f"/api/v1/devices/{device}/actions", json=ISOLATE, headers=auth(token))
    assert missing.status_code == 400
    with session_scope() as db:  # 24 h later the key may be used again
        db.execute(update(ApiIdempotency).values(created_at=utc_now() - timedelta(hours=25)))
    fresh = _act(api, token, device, key="k-1")
    assert fresh.status_code == 201 and fresh.json()["id"] != first.json()["id"]


def test_guardrails_groups_protected_cap_and_pause(api, org):
    groups = {g["name"]: g["id"] for g in api.get("/api/device-groups", headers=auth(org["admin"])).json()["items"]}
    token = _soar(api, org, device_group_ids=[groups["web"]], action_cap_per_hour=2)["token"]
    web, db_host = org["device"]["device_id"], org["other"]["device_id"]
    r = _act(api, token, db_host)
    assert r.status_code == 403 and r.json()["error"]["code"] == "device_out_of_scope"
    # a protected device is never contained by automation; releasing it is allowed
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(web)).values(tags={"segark.protected": "true"}))
    r = _act(api, token, web)
    assert r.status_code == 403 and r.json()["error"]["code"] == "protected_device"
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(web)).values(tags={}))
    assert _act(api, token, web).status_code == 201
    assert _act(api, token, web).status_code == 201
    capped = _act(api, token, web)
    assert capped.status_code == 429 and capped.json()["error"]["code"] == "action_cap_reached"
    assert int(capped.headers["Retry-After"]) > 0
    # the tenant pauses automation: every write stops, reads go on
    r = api.put("/api/policy-settings", json={"automation_paused": True}, headers=auth(org["admin"]))
    assert r.status_code == 200 and r.json()["automation_paused"] is True
    alert_patch = api.patch(f"/api/v1/alerts/{uuid.uuid4()}", json={"status": "resolved"}, headers=auth(token))
    assert alert_patch.status_code == 423 and alert_patch.json()["error"]["code"] == "automation_paused"
    assert _act(api, token, web).status_code == 423
    assert api.get("/api/v1/actions", headers=auth(token)).status_code == 200
    # a console session is judged by its role only
    assert _act(api, org["admin"], web).status_code == 201


def test_second_approval_makes_a_202_and_a_service_never_approves(api, org):
    token = _soar(api, org)["token"]
    api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["admin"]))
    body = {"app_id": "AV", "kind": "QuarantineDelete", "payload": {"quarantineId": "q-1"}, "reason": "soar cleanup"}
    r = _act(api, token, org["device"]["device_id"], body=body)
    assert r.status_code == 202 and r.json()["state"] == "requested", r.text
    action_id = r.json()["id"]
    assert api.post(f"/api/v1/actions/{action_id}/approve", headers=auth(token)).status_code in (404, 405)
    assert api.post(f"/api/actions/{action_id}/approve", headers=auth(token)).status_code == 401
    assert api.post(f"/api/v1/actions/{action_id}/cancel", headers=auth(token)).json()["state"] == "cancelled"


def test_unsupported_kinds_and_tenant_isolation(api, gw, org):
    token = _soar(api, org)["token"]
    body = {"app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["x"]}, "reason": "nope nope"}
    r = _act(api, token, org["device"]["device_id"], body=body)
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_action"
    stranger = enroll(gw, make_enrollment_token(make_tenant()))
    assert _act(api, token, stranger["device_id"]).status_code == 404
    assert api.get(f"/api/v1/devices/{stranger['device_id']}", headers=auth(token)).status_code == 404


def test_rotation_keeps_the_old_secret_for_the_overlap_then_refuses_it(api, org):
    made = _account(api, org)
    old, account_id = made["token"], made["account"]["id"]
    r = api.post(f"/api/service-accounts/{account_id}/rotate", json={"overlap_hours": 1}, headers=auth(org["admin"]))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    new = r.json()["token"]
    assert r.json()["account"]["previous_expires_at"]
    for token in (old, new):
        assert api.get("/api/v1/me", headers=auth(token)).status_code == 200
    with session_scope() as db:
        db.execute(
            update(ServiceAccount)
            .where(ServiceAccount.id == uuid.UUID(account_id))
            .values(previous_expires_at=utc_now() - timedelta(seconds=1))
        )
    assert api.get("/api/v1/me", headers=auth(old)).status_code == 401
    assert api.get("/api/v1/me", headers=auth(new)).status_code == 200
    # no overlap: the old secret dies at once
    third = api.post(
        f"/api/service-accounts/{account_id}/rotate", json={"overlap_hours": 0}, headers=auth(org["admin"])
    )
    assert api.get("/api/v1/me", headers=auth(new)).status_code == 401
    assert api.get("/api/v1/me", headers=auth(third.json()["token"])).status_code == 200


def test_patch_edits_groups_cap_name_and_validity(api, org):
    account = _soar(api, org)["account"]
    groups = {g["name"]: g["id"] for g in api.get("/api/device-groups", headers=auth(org["admin"])).json()["items"]}
    path = f"/api/service-accounts/{account['id']}"
    r = api.patch(
        path,
        json={"name": "XSOAR", "device_group_ids": [groups["db"]], "action_cap_per_hour": 5, "expires_in_days": 365},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 200, r.text
    view = r.json()
    assert view["name"] == "XSOAR" and view["device_group_ids"] == [groups["db"]] and view["action_cap_per_hour"] == 5
    assert (
        api.patch(path, json={"device_group_ids": [str(uuid.uuid4())]}, headers=auth(org["admin"])).status_code == 400
    )
    assert (
        api.patch(path, json={"device_group_ids": None}, headers=auth(org["admin"])).json()["device_group_ids"] is None
    )
    with session_scope() as db:
        assert db.scalars(
            select(AuditEvent.action)
            .where(AuditEvent.tenant_id == org["tenant"], AuditEvent.target_id == account["id"])
            .order_by(AuditEvent.id)
        ).all() == ["service_account.create", "service_account.update", "service_account.update"]


def test_legacy_collector_still_works_and_rate_limit_answers_429(api, gw, org, monkeypatch):
    token = _account(api, org)["token"]
    window = {
        "from": (utc_now() - timedelta(hours=1)).isoformat(),
        "to": (utc_now() + timedelta(minutes=1)).isoformat(),
    }
    assert api.get("/api/integrations/v1/alerts", params=window, headers=auth(token)).status_code == 200
    monkeypatch.setattr(service_principal, "RATE_BURST", 2)
    service_principal.reset_rate_limits()
    codes = [api.get("/api/v1/me", headers=auth(token)).status_code for _ in range(3)]
    assert codes[:2] == [200, 200] and codes[2] == 429


def test_v1_openapi_is_public_and_lists_only_v1_routes(api):
    r = api.get("/api/v1/openapi.json")
    assert r.status_code == 200
    paths = r.json()["paths"]
    assert paths and all(p.startswith("/api/v1/") for p in paths), [p for p in paths if not p.startswith("/api/v1/")]
    assert "/api/v1/devices/{device_id}/actions" in paths and "/api/v1/alerts" in paths
    assert r.json()["components"]["securitySchemes"]["serviceToken"]["scheme"] == "bearer"
    assert openapi_schema()["info"]["version"] == "1.0.0"
    assert not any("approve" in p for p in paths)


def test_revoked_or_expired_or_disabled_account_is_refused(api, org):
    made = _account(api, org)
    token, account_id = made["token"], made["account"]["id"]
    with session_scope() as db:
        db.execute(
            update(ServiceAccount).where(ServiceAccount.id == uuid.UUID(account_id)).values(expires_at=utc_now())
        )
    assert api.get("/api/v1/me", headers=auth(token)).status_code == 401
    with session_scope() as db:
        db.execute(
            update(ServiceAccount)
            .where(ServiceAccount.id == uuid.UUID(account_id))
            .values(expires_at=utc_now() + timedelta(days=1))
        )
    assert api.get("/api/v1/me", headers=auth(token)).status_code == 200
    api.post(f"/api/service-accounts/{account_id}/revoke", headers=auth(org["admin"]))
    assert api.get("/api/v1/me", headers=auth(token)).status_code == 401
