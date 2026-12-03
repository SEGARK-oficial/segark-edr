"""Regression tests for the findings of the round 2 blind audit (R2-xx) and N-08."""

import argparse
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text

from openedr import audit
from openedr.db import session_scope
from openedr.models import User
from tests.conftest import _OWNER_URL, auth, enroll, login, make_enrollment_token, make_tenant, make_user

STRONG = "Indep-Approver-Pass-77"


def _admin_via_api(api, token, name):
    """Create an admin through the API and let it set its own password; returns (id, username, token)."""
    created = api.post("/api/users", json={"username": name, "role": "admin"}, headers=auth(token)).json()
    t = login(api, created["user"]["username"], created["temporary_password"])
    api.post(
        "/api/auth/change-password",
        headers=auth(t),
        json={"current_password": created["temporary_password"], "new_password": STRONG},
    )
    return created["user"]["id"], created["user"]["username"], login(api, created["user"]["username"], STRONG)


def _old(user_id):
    with session_scope() as db:
        db.get(User, uuid.UUID(user_id)).created_at = datetime(2020, 1, 1, tzinfo=UTC)


def _owned_since(user_id, when):
    """As if the account had set its own password (and second factor) at ``when``."""
    with session_scope() as db:
        u = db.get(User, uuid.UUID(user_id))
        u.must_change_password, u.password_changed_at = False, when
        if u.mfa_enabled_at is not None:
            u.mfa_enabled_at = when


def _run_commands(api, gw, tenant, token):
    device = enroll(gw, make_enrollment_token(tenant))
    r = api.post(
        f"/api/devices/{device['device_id']}/actions",
        headers=auth(token),
        json={
            "app_id": "CORE",
            "kind": "RunCommands",
            "payload": {"commands": ["collect_triage"]},
            "reason": "incident response",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()


@pytest.mark.usefixtures("second_approval_on")
def test_grandchild_account_cannot_approve(api, gw):
    """R2-01: requester -> child -> grandchild; the grandchild is controlled by the requester."""
    tenant = make_tenant()
    _, requester = make_user(tenant, "admin")
    rtoken = login(api, requester)
    child_id, _, child_token = _admin_via_api(api, rtoken, f"child-{uuid.uuid4().hex[:6]}")
    grand_id, _, grand_token = _admin_via_api(api, child_token, f"grand-{uuid.uuid4().hex[:6]}")
    _old(child_id)
    _old(grand_id)
    action = _run_commands(api, gw, tenant, rtoken)
    r = api.post(f"/api/actions/{action['id']}/approve", headers=auth(grand_token))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"


@pytest.mark.usefixtures("second_approval_on")
def test_resetting_an_independent_admin_does_not_buy_an_approval(api, gw):
    """R2-01: the requester resets an independent admin's password and logs in as them."""
    tenant = make_tenant()
    _, requester = make_user(tenant, "admin")
    indep_id, indep_name = make_user(tenant, "admin")
    _old(str(indep_id))
    rtoken = login(api, requester)
    action = _run_commands(api, gw, tenant, rtoken)
    reset = api.post(f"/api/users/{indep_id}/reset-password", headers=auth(rtoken)).json()
    hijacked = login(api, indep_name, reset["temporary_password"])
    api.post(
        "/api/auth/change-password",
        headers=auth(hijacked),
        json={"current_password": reset["temporary_password"], "new_password": STRONG},
    )
    hijacked = login(api, indep_name, STRONG)
    r = api.post(f"/api/actions/{action['id']}/approve", headers=auth(hijacked))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"


@pytest.mark.usefixtures("second_approval_on")
def test_independent_admin_still_approves(api, gw):
    tenant = make_tenant()
    _, requester = make_user(tenant, "admin")
    indep_id, indep_name = make_user(tenant, "admin")
    _old(str(indep_id))
    action = _run_commands(api, gw, tenant, login(api, requester))
    assert api.post(f"/api/actions/{action['id']}/approve", headers=auth(login(api, indep_name))).status_code == 200


def test_tenant_admin_cannot_take_over_a_platform_admin(api):
    """R2-03: an admin of the platform tenant cannot reset, demote or disable a platform administrator."""
    home = make_tenant()
    root_id, _ = make_user(home, "admin", platform_admin=True)
    _, plain_admin = make_user(home, "admin")
    token = login(api, plain_admin)
    for call in (
        lambda: api.post(f"/api/users/{root_id}/reset-password", headers=auth(token)),
        lambda: api.patch(f"/api/users/{root_id}", json={"disabled": True}, headers=auth(token)),
        lambda: api.patch(f"/api/users/{root_id}", json={"role": "viewer"}, headers=auth(token)),
    ):
        assert call().status_code == 403
    _, responder = make_user(home, "responder")
    admin2_id, _ = make_user(home, "admin")
    r = api.post(f"/api/users/{admin2_id}/reset-password", headers=auth(login(api, responder)))
    assert r.status_code == 403  # responders are not admins at all


def test_update_packages_are_not_visible_to_tenant_users(api):
    """R2-05"""
    _, viewer = make_user(make_tenant(), "viewer")
    _, admin = make_user(make_tenant(), "admin")
    for token in (login(api, viewer), login(api, admin)):
        assert api.get("/api/updates/packages", headers=auth(token)).status_code == 403
        assert api.get("/api/updates/catalog", headers=auth(token)).status_code == 403


def test_device_assignment_target_is_canonical(api, gw):
    """R2-06: an upper-case device id is stored in canonical form, so the compiler applies it."""
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    device = enroll(gw, make_enrollment_token(tenant))
    pol = api.post("/api/policies", headers=auth(token), json={"name": "dc", "type": "data_collection"}).json()
    api.post(f"/api/policies/{pol['id']}/versions/1/publish", headers=auth(token))
    r = api.put(
        f"/api/policies/{pol['id']}/targets",
        headers=auth(token),
        json={"targets": [{"type": "device", "value": device["device_id"].upper()}]},
    )
    assert r.status_code == 200 and r.json()["targets"][0]["value"] == device["device_id"]
    effective = api.get(f"/api/devices/{device['device_id']}/effective-policies", headers=auth(token)).json()
    dc = next(t for t in effective["types"] if t["type"] == "data_collection")
    assert dc["policy"]["id"] == pol["id"] and dc["matched_target"] == {"type": "device", "value": device["device_id"]}


def test_usernames_are_scoped_to_the_tenant(api):
    """N-08: the same name in two tenants does not collide, so it cannot be probed across tenants."""
    a, b = make_tenant(), make_tenant()
    ta, tb = login(api, make_user(a, "admin")[1]), login(api, make_user(b, "admin")[1])
    ra = api.post("/api/users", json={"username": "maria", "role": "viewer"}, headers=auth(ta))
    rb = api.post("/api/users", json={"username": "maria", "role": "viewer"}, headers=auth(tb))
    assert ra.status_code == rb.status_code == 201
    assert ra.json()["user"]["username"] != rb.json()["user"]["username"]
    assert api.post("/api/users", json={"username": "x@other", "role": "viewer"}, headers=auth(ta)).status_code == 400


def test_audit_anchor_detects_tail_truncation_by_the_owner():
    """R2-04: the owner can disable the trigger and truncate the tail (the chain still verifies),
    but an anchor published before the truncation no longer matches."""
    from openedr.cli import cmd_verify_audit

    with session_scope() as db:
        audit.record(db, action="test.anchor", actor_type="system", actor_id="t", tenant_id=None)
    with session_scope() as db:
        anchor_id, anchor_hash = audit.head(db)
        assert audit.check_anchors(db, [(anchor_id, anchor_hash)]) == []
    assert cmd_verify_audit(argparse.Namespace(anchor=[f"{anchor_id}:{anchor_hash}"], anchors_file=None)) == 0
    owner = create_engine(_OWNER_URL)
    with owner.begin() as conn:
        conn.execute(text("ALTER TABLE audit_event DISABLE TRIGGER USER"))
        conn.execute(text("DELETE FROM audit_event WHERE id = :i"), {"i": anchor_id})
        conn.execute(text("ALTER TABLE audit_event ENABLE TRIGGER USER"))
    owner.dispose()
    with session_scope() as db:
        assert audit.verify_chain(db)[0] is True  # the hash chain alone cannot see a removed tail
        assert audit.check_anchors(db, [(anchor_id, anchor_hash)]) == [anchor_id]
    assert cmd_verify_audit(argparse.Namespace(anchor=[f"{anchor_id}:{anchor_hash}"], anchors_file=None)) == 1


def test_cross_routed_requests_are_refused_not_served(api, gw):
    """R2-02: nginx marks the intended service; a request that reached the other one gets 503 (retry)."""
    wrong_api = api.get("/api/health/live", headers={"x-openedr-service": "gateway"})
    wrong_gw = gw.post("/enroll", json={}, headers={"x-openedr-service": "api"})
    assert wrong_api.status_code == 503 and wrong_api.headers["retry-after"] == "2"
    assert wrong_gw.status_code == 503 and wrong_gw.json()["error"]["code"] == "wrong_service"
    assert api.get("/api/health/live", headers={"x-openedr-service": "api"}).status_code == 200
    assert gw.get("/health/live", headers={"x-openedr-service": "gateway"}).status_code == 200


def test_single_tenant_is_the_default_deployment(api, monkeypatch):
    """One stack per company: creating tenants is refused unless the experimental mode is enabled."""
    from openedr.settings import get_settings

    _, root = make_user(make_tenant(), "admin", platform_admin=True)
    token = login(api, root)
    monkeypatch.setattr(get_settings(), "multi_tenant", False)
    r = api.post(
        "/api/tenants", json={"slug": "other-co", "name": "Other", "admin_username": "adm"}, headers=auth(token)
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "single_tenant"


@pytest.mark.usefixtures("second_approval_on")
def test_one_person_cannot_request_with_a_controlled_account_and_approve(api, gw):
    """R3-01: FE-1 (admin creates B, requests as B, approves as itself) and FE-2 (admin resets a
    peer, requests as the peer, approves as itself) are refused. R4-01: FE-9 (an admin creates two
    accounts, requests with one and approves with the other) and FE-10 (an admin resets two peers and
    pairs them) are refused too, until those accounts have taken ownership of their credentials and the
    independence window has passed."""
    tenant = make_tenant()
    _, boss = make_user(tenant, "admin")
    boss_token = login(api, boss)

    _, _, puppet_token = _admin_via_api(api, boss_token, f"pup-{uuid.uuid4().hex[:6]}")
    action = _run_commands(api, gw, tenant, puppet_token)
    r = api.post(f"/api/actions/{action['id']}/approve", headers=auth(boss_token))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"  # FE-1
    peer_id, peer_name = make_user(tenant, "admin")
    reset = api.post(f"/api/users/{peer_id}/reset-password", headers=auth(boss_token)).json()
    peer = login(api, peer_name, reset["temporary_password"])
    api.post(
        "/api/auth/change-password",
        headers=auth(peer),
        json={"current_password": reset["temporary_password"], "new_password": STRONG},
    )
    action2 = _run_commands(api, gw, tenant, login(api, peer_name, STRONG))
    r2 = api.post(f"/api/actions/{action2['id']}/approve", headers=auth(boss_token))
    assert r2.status_code == 403 and r2.json()["error"]["code"] == "four_eyes"  # FE-2
    # FE-9: two accounts created by the same administrator, used at once by that administrator
    a_id, _, a_token = _admin_via_api(api, boss_token, f"pa-{uuid.uuid4().hex[:6]}")
    b_id, _, b_token = _admin_via_api(api, boss_token, f"pb-{uuid.uuid4().hex[:6]}")
    _old(a_id)
    _old(b_id)
    action3 = _run_commands(api, gw, tenant, a_token)
    fe9 = api.post(f"/api/actions/{action3['id']}/approve", headers=auth(b_token))
    assert fe9.status_code == 403 and fe9.json()["error"]["code"] == "four_eyes"
    # inside the window, owning the credentials is not enough
    _owned_since(a_id, datetime.now(UTC) - timedelta(hours=1))
    _owned_since(b_id, datetime.now(UTC) - timedelta(hours=1))
    assert api.post(f"/api/actions/{action3['id']}/approve", headers=auth(b_token)).status_code == 403
    # once both colleagues have owned their own password and second factor for the window (24 h)
    _owned_since(a_id, datetime.now(UTC) - timedelta(hours=25))
    _owned_since(b_id, datetime.now(UTC) - timedelta(hours=25))
    assert api.post(f"/api/actions/{action3['id']}/approve", headers=auth(b_token)).status_code == 200
    # FE-10: one administrator resets two peers' passwords and pairs them
    peers = []
    for _ in range(2):
        pid, pname = make_user(tenant, "admin")
        _old(str(pid))
        temp = api.post(f"/api/users/{pid}/reset-password", headers=auth(boss_token)).json()["temporary_password"]
        t = login(api, pname, temp)
        api.post("/api/auth/change-password", headers=auth(t), json={"current_password": temp, "new_password": STRONG})
        peers.append(login(api, pname, STRONG))
    action4 = _run_commands(api, gw, tenant, peers[0])
    fe10 = api.post(f"/api/actions/{action4['id']}/approve", headers=auth(peers[1]))
    assert fe10.status_code == 403 and fe10.json()["error"]["code"] == "four_eyes"


def test_device_path_must_be_the_canonical_id(gw):
    """R4-04: an uppercase spelling of the device id is refused (it would be a second nginx bucket)."""
    device = enroll(gw, make_enrollment_token(make_tenant()))
    upper = device["device_id"].upper()
    r = gw.post(
        f"/devices/{upper}/status", content=b"<x/>", headers={"Authorization": f"Bearer {device['session_bearer']}"}
    )
    assert r.status_code == 401
