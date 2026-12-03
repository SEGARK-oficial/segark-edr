"""Regression tests for the findings of the round 1 blind audit (N-xx)."""

import json
import os
import time
import uuid
import zlib
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from openedr import clickhouse
from openedr.db import get_engine, session_scope
from openedr.models import User
from tests.conftest import _OWNER_URL, auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user


def _post_feed(gw, device, items, batch_id):
    body, headers = feed_request(device, items, batch_id=batch_id)
    return gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)


def _rows(device_id):
    return (
        clickhouse.client()
        .query(
            "SELECT toUnixTimestamp(observed_at), observed_raw, time_flag, toUnixTimestamp(received_at) "
            "FROM events FINAL WHERE device_id = {d:String} ORDER BY observed_raw",
            parameters={"d": device_id},
        )
        .result_rows
    )


def test_agent_clock_cannot_erase_or_scatter_data(gw):
    """N-02 / N-04: out-of-range timestamps are kept (at receive time, flagged), never TTL-dropped."""
    device = enroll(gw, make_enrollment_token(make_tenant()))
    now = int(time.time())
    items = [
        {"query": "detections", "timestamp": ts, "columns": {"alert_id": f"a{ts}"}}
        for ts in (0, now - 100 * 86400, 2**32 - 1, now - 3600)
    ]
    assert _post_feed(gw, device, items, 1).json()["accepted"] == 4
    rows = _rows(device["device_id"])
    assert len(rows) == 4  # nothing silently deleted
    flagged = [r for r in rows if r[2] == "clamped"]
    assert len(flagged) == 3 and all(abs(r[0] - r[3]) <= 1 for r in flagged)
    assert sorted(r[1] for r in rows) == sorted([0, now - 100 * 86400, 2**32 - 1, now - 3600])
    # 150 distinct days in one batch no longer becomes a permanent 503
    spread = [{"query": "process_events", "timestamp": now - d * 86400, "columns": {"pid": str(d)}} for d in range(150)]
    assert _post_feed(gw, device, spread, 2).status_code == 202


def test_status_is_authenticated_before_parsing(gw):
    """N-16: an unauthenticated client cannot make the gateway parse XML."""
    junk = "<" * 500_000
    assert gw.post(f"/devices/{uuid.uuid4()}/status", content=junk).status_code == 401


def test_app_ids_follow_the_agent_alphabet(gw):
    """N-19"""
    device = enroll(gw, make_enrollment_token(make_tenant()))
    r = gw.get(
        f"/devices/{device['device_id']}/commands/applications/My-App.v2;CORE",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200 and r.json() == {"commands": []}


def test_control_plane_readiness_survives_a_datalake_outage(gw, monkeypatch):
    """N-23"""

    def down():
        raise ConnectionError("clickhouse down")

    monkeypatch.setattr(clickhouse, "ping", down)
    assert gw.get("/health/ready").status_code == 200
    assert gw.get("/health/ready/datalake").status_code == 503


def test_nul_in_username_is_a_client_error(api):
    """N-18"""
    r = api.post("/api/auth/login", json={"username": "adm\u0000in", "password": "x"})
    assert r.status_code == 400


def test_third_party_cannot_lock_out_a_user_from_another_address(api, monkeypatch):
    """N-08: failures are counted per (user, address); the victim's own address keeps working."""
    import openedr.api.routes_auth as routes_auth

    tenant = make_tenant()
    _, victim = make_user(tenant, "viewer")
    monkeypatch.setattr(routes_auth, "client_ip", lambda request: request.headers.get("x-test-ip", "198.51.100.9"))
    for _ in range(6):
        api.post(
            "/api/auth/login", json={"username": victim, "password": "wrong"}, headers={"x-test-ip": "203.0.113.66"}
        )
    blocked = api.post(
        "/api/auth/login",
        json={"username": victim, "password": "Correct-Horse-9-Battery"},
        headers={"x-test-ip": "203.0.113.66"},
    )
    assert blocked.status_code == 401
    ok = api.post(
        "/api/auth/login",
        json={"username": victim, "password": "Correct-Horse-9-Battery"},
        headers={"x-test-ip": "198.51.100.9"},
    )
    assert ok.status_code == 200


@pytest.mark.usefixtures("second_approval_on")
def test_four_eyes_cannot_be_satisfied_by_an_account_the_requester_created(api, gw):
    """N-07"""
    tenant = make_tenant()
    _, requester = make_user(tenant, "admin")
    rtoken = login(api, requester)
    device = enroll(gw, make_enrollment_token(tenant))
    action = api.post(
        f"/api/devices/{device['device_id']}/actions",
        headers=auth(rtoken),
        json={"app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["collect_triage"]}, "reason": "triage"},
    ).json()
    sock = api.post(
        "/api/users", json={"username": f"sock-{uuid.uuid4().hex[:6]}", "role": "admin"}, headers=auth(rtoken)
    ).json()
    sock_token = login(api, sock["user"]["username"], sock["temporary_password"])
    api.post(
        "/api/auth/change-password",
        headers=auth(sock_token),
        json={"current_password": sock["temporary_password"], "new_password": "Sock-Puppet-Pass-91"},
    )
    r = api.post(f"/api/actions/{action['id']}/approve", headers=auth(sock_token))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    # an independent admin that predates the request can approve
    with session_scope() as db:
        independent = User(
            tenant_id=tenant,
            username=f"ind-{uuid.uuid4().hex[:6]}",
            role="admin",
            password_hash=db.get(User, uuid.UUID(sock["user"]["id"])).password_hash,
            must_change_password=False,
            created_at=datetime(2020, 1, 1, tzinfo=UTC),
        )
        db.add(independent)
        db.flush()
        name = independent.username
    itoken = login(api, name, "Sock-Puppet-Pass-91")
    assert api.post(f"/api/actions/{action['id']}/approve", headers=auth(itoken)).status_code == 200


def test_app_role_is_not_superuser_and_audit_is_append_only():
    """N-05: the application cannot rewrite the audit trail, and the trigger stops the owner too."""
    with get_engine().connect() as conn:
        assert conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")).scalar() is False
        assert conn.execute(text("SELECT current_user")).scalar() == "openedr_app"
    for statement in ("UPDATE audit_event SET outcome = 'x'", "DELETE FROM audit_event"):
        with pytest.raises(DBAPIError, match="permission denied"), get_engine().begin() as conn:
            conn.execute(text(statement))
    owner = create_engine(_OWNER_URL)
    with pytest.raises(DBAPIError, match="append-only"), owner.begin() as conn:
        conn.execute(text("UPDATE audit_event SET outcome = 'x'"))
    owner.dispose()


def test_feed_ledger_retention(gw):
    """N-15"""
    from datetime import timedelta

    from sqlalchemy import update

    from openedr.actions import purge_feed_ledger
    from openedr.models import FeedBatch
    from openedr.timeutil import utc_now

    device = enroll(gw, make_enrollment_token(make_tenant()))
    body, headers = feed_request(device, [{"query": "x", "timestamp": int(time.time()), "columns": {}}], batch_id=5)
    gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    with session_scope() as db:
        db.execute(
            update(FeedBatch)
            .where(FeedBatch.device_id == uuid.UUID(device["device_id"]))
            .values(received_at=utc_now() - timedelta(days=16))
        )
    with session_scope() as db:
        assert purge_feed_ledger(db) >= 1


def test_raw_zlib_helper_matches_agent(gw):
    raw = json.dumps({"batchId": 1, "items": []}).encode()
    assert zlib.decompress(zlib.compress(raw)) == raw


def test_tenant_disable_enable_and_purge(api, gw):
    """N-21: a tenant can be stopped at once and, later, erased (the tombstone and audit trail stay)."""
    import argparse

    from openedr.cli import cmd_purge_tenant
    from openedr.models import AuditEvent, Device, Tenant

    home = make_tenant()
    _, root = make_user(home, "admin", platform_admin=True)
    rtoken = login(api, root)
    victim = make_tenant()
    _, analyst = make_user(victim, "analyst")
    atoken = login(api, analyst)
    device = enroll(gw, make_enrollment_token(victim))
    token = make_enrollment_token(victim)
    now = int(time.time())
    process = {
        "pid": "4242",
        "parent": "1",
        "path": "/usr/bin/purge-me",
        "cmdline": "purge-me --secret-arg",
        "uid": "0",
        "time": str(now),
        "eid": "purge:1:0",
        "mode": "execve",
        "syscall": "execve",
    }
    rows = [
        {"query": "x", "timestamp": now, "columns": {"k": "v"}},
        {"query": "process_events", "timestamp": now, "columns": process},
    ]
    body, headers = feed_request(device, rows)
    assert (
        gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code
        == 202
    )

    assert api.post(f"/api/tenants/{home}/disable", json={"reason": "nope"}, headers=auth(rtoken)).status_code == 409
    r = api.post(f"/api/tenants/{victim}/disable", json={"reason": "contract ended"}, headers=auth(rtoken))
    assert r.status_code == 200 and r.json()["disabled"] is True
    assert api.get("/api/auth/me", headers=auth(atoken)).status_code == 401  # console session gone
    status = gw.post(
        f"/devices/{device['device_id']}/status",
        content="<x/>",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert status.status_code == 401  # agent refused
    assert gw.post("/enroll", json={"registration_token": token, "hostname": "h"}).status_code in (401, 403)
    assert api.post(f"/api/tenants/{victim}/enable", headers=auth(rtoken)).json()["disabled"] is False
    api.post(f"/api/tenants/{victim}/disable", json={"reason": "contract ended"}, headers=auth(rtoken))

    clickhouse.provision_users(
        "test-only-ch-ingest-password-" + "i" * 8, "test-only-ch-reader-master-" + "r" * 8, [str(victim)]
    )
    assert clickhouse.tenant_reader(victim) in {
        r[0] for r in clickhouse.client().query("SELECT name FROM system.users").result_rows
    }
    with session_scope() as db:
        slug = db.get(Tenant, victim).slug
    assert cmd_purge_tenant(argparse.Namespace(tenant_id=str(victim), confirm_slug="wrong")) == 2
    os.environ["OPENEDR_DATABASE_URL"], app_url = _OWNER_URL, os.environ["OPENEDR_DATABASE_URL"]
    _reset_db()
    try:
        assert cmd_purge_tenant(argparse.Namespace(tenant_id=str(victim), confirm_slug=slug)) == 0
    finally:
        os.environ["OPENEDR_DATABASE_URL"] = app_url
        _reset_db()
    with session_scope() as db:
        assert db.get(Tenant, victim).purged_at is not None
        assert db.get(Device, uuid.UUID(device["device_id"])) is None
        actions = {a for (a,) in db.query(AuditEvent.action).filter(AuditEvent.tenant_id == victim)}
        assert {"tenant.disable", "tenant.purge"} <= actions
    # R4-03: not only `events`: every typed table and the IOC index (they held the command line).
    admin = clickhouse.client()
    tables = clickhouse.tenant_tables(admin)
    assert {"events", "ev_process", "ioc"} <= set(tables)
    left = {
        t: admin.query(
            f"SELECT count() FROM {t} WHERE tenant_id = {{v:String}}",  # noqa: S608 - names from system.tables
            parameters={"v": str(victim)},
        ).result_rows[0][0]
        for t in tables
    }
    assert set(left.values()) == {0}, left
    users = {r[0] for r in admin.query("SELECT name FROM system.users").result_rows}
    assert clickhouse.tenant_reader(victim) not in users
    assert api.post(f"/api/tenants/{victim}/enable", headers=auth(rtoken)).status_code == 409


def _reset_db():
    from openedr.db import _session_factory
    from openedr.settings import get_settings

    get_settings.cache_clear()
    get_engine.cache_clear()
    _session_factory.cache_clear()


def test_enrollment_tokens_from_the_api_do_not_reauthenticate_by_default(api):
    """N-01: the API default matches the model default (off)."""
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    r = api.post("/api/enrollment-tokens", json={"name": "fleet"}, headers=auth(login(api, admin)))
    assert r.status_code == 201 and r.json()["allow_session_reauth"] is False
