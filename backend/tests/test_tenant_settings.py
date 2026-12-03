"""Tenant security settings (openedr/tenant_settings.py, GET/PATCH /api/settings, migration 0044): secure
defaults, explicit choices kept, weakening needs a reason, and the session/token limits enforced."""

import os
import uuid
from collections.abc import Iterator
from datetime import timedelta

import pytest
from alembic import command
from sqlalchemy import create_engine, select, text, update

from openedr.cli import _alembic
from openedr.db import session_scope
from openedr.models import AuditEvent, ConsoleSession, EnrollmentToken, Tenant, TenantSetting
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now
from tests.conftest import _OWNER_URL, auth, login, make_tenant, make_user

CSRF = {"x-openedr-csrf": "1"}


def _setting(body: dict, key: str) -> dict:
    return next(s for s in body["settings"] if s["key"] == key)


def test_new_tenant_requires_mfa_for_every_user():
    with session_scope() as db:
        tenant = Tenant(slug=f"t-{uuid.uuid4().hex[:10]}", name="Default")
        db.add(tenant)
        db.flush()
        db.refresh(tenant)
        assert tenant.mfa_min_role == "viewer"


def test_defaults_are_the_recommended_values(api):
    tenant = make_tenant()  # MFA optional here (test harness), set by a platform administrator
    _, admin = make_user(tenant, "admin")
    r = api.get("/api/settings", headers=auth(login(api, admin)))
    assert r.status_code == 200, r.text
    body = r.json()
    for key, default in (("session_idle_minutes", 30), ("session_max_hours", 8), ("enrollment_token_max_days", 90)):
        s = _setting(body, key)
        assert s["value"] == default == s["recommended"] and s["explicit"] is False
        assert s["weaker_than_recommended"] is False
    mfa = _setting(body, "mfa_min_role")
    assert mfa["recommended"] == "viewer" and mfa["value"] is None and mfa["weaker_than_recommended"] is True
    server = body["server"]
    assert server["password_min_length"] == 12 and server["retention_days"]["telemetry"] == 90
    assert server["access_token_minutes"] == 15 and isinstance(server["reputation_enabled"], bool)


def test_roles(api):
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    _, viewer = make_user(tenant, "viewer")
    token = login(api, analyst)
    assert api.get("/api/settings", headers=auth(token)).status_code == 200
    patched = api.patch("/api/settings", json={"changes": {"session_max_hours": 4}}, headers=auth(token))
    assert patched.status_code == 403
    assert api.get("/api/settings", headers=auth(login(api, viewer))).status_code == 403


def test_weakening_needs_a_reason_and_is_audited(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    h = auth(login(api, admin))
    weak = api.patch("/api/settings", json={"changes": {"session_idle_minutes": 0}}, headers=h)
    assert weak.status_code == 400 and weak.json()["error"]["code"] == "reason_required"
    short = api.patch("/api/settings", json={"changes": {"session_idle_minutes": 0}, "reason": "curto"}, headers=h)
    assert short.status_code == 400
    ok = api.patch(
        "/api/settings",
        json={"changes": {"session_idle_minutes": 0}, "reason": "Sala de monitoramento 24x7 (NOC)"},
        headers=h,
    )
    assert ok.status_code == 200, ok.text
    s = _setting(ok.json(), "session_idle_minutes")
    assert s["value"] == 0 and s["explicit"] is True and s["weaker_than_recommended"] is True and s["updated_at"]
    # Strengthening needs no reason; MFA for every user is a strengthening.
    stronger = api.patch(
        "/api/settings", json={"changes": {"session_max_hours": 4, "mfa_min_role": "viewer"}}, headers=h
    )
    assert stronger.status_code == 200, stronger.text
    with session_scope() as db:
        assert db.get(Tenant, tenant).mfa_min_role == "viewer"
        events = (
            db.execute(
                select(AuditEvent)
                .where(AuditEvent.tenant_id == tenant, AuditEvent.action == "tenant.settings")
                .order_by(AuditEvent.id)  # no ORDER BY: PostgreSQL may return the rows in any order
            )
            .scalars()
            .all()
        )
        assert len(events) == 2
        first = events[0].detail
        assert first["reason"] == "Sala de monitoramento 24x7 (NOC)"
        assert first["changes"] == [{"key": "session_idle_minutes", "old": 30, "new": 0, "explicit": True}]


def test_reset_follows_the_default_again(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    h = auth(login(api, admin))
    assert api.patch("/api/settings", json={"changes": {"enrollment_token_max_days": 30}}, headers=h).status_code == 200
    r = api.patch("/api/settings", json={"reset": ["enrollment_token_max_days"]}, headers=h)
    assert r.status_code == 200
    s = _setting(r.json(), "enrollment_token_max_days")
    assert s["value"] == 90 and s["explicit"] is False
    with session_scope() as db:
        assert db.get(TenantSetting, (tenant, "enrollment_token_max_days")) is None


@pytest.mark.parametrize(
    "body",
    [
        {"changes": {"session_max_hours": 5}},
        {"changes": {"session_max_hours": True}},
        {"changes": {"mfa_min_role": None}},  # optional MFA: platform administrators only
        {"changes": {"mfa_min_role": "root"}},
        {"changes": {"nope": 1}},
        {"reset": ["nope"]},
        {"changes": {"session_max_hours": 4}, "reset": ["session_max_hours"]},
        {"changes": {}, "extra": 1},
    ],
)
def test_invalid_values_change_nothing(api, body):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    r = api.patch("/api/settings", json=body, headers=auth(login(api, admin)))
    assert r.status_code in (400, 422), r.text
    with session_scope() as db:
        assert db.execute(select(TenantSetting).where(TenantSetting.tenant_id == tenant)).first() is None


def test_session_maximum_and_inactivity_are_enforced(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    with session_scope() as db:
        s = db.execute(select(ConsoleSession).where(ConsoleSession.tenant_id == tenant)).scalar_one()
        life = (to_utc(s.expires_at) - to_utc(s.created_at)).total_seconds()
        assert abs(life - 8 * 3600) < 60  # the default maximum (was 12 h)
    one_hour = api.patch("/api/settings", json={"changes": {"session_max_hours": 1}}, headers=auth(token))
    assert one_hour.status_code == 200
    login(api, admin)
    with session_scope() as db:
        newest = (
            db.execute(
                select(ConsoleSession)
                .where(ConsoleSession.tenant_id == tenant)
                .order_by(ConsoleSession.created_at.desc())
            )
            .scalars()
            .first()
        )
        assert abs((to_utc(newest.expires_at) - to_utc(newest.created_at)).total_seconds() - 3600) < 60
        # Unused for longer than the inactivity limit (30 min by default).
        db.execute(
            update(ConsoleSession)
            .where(ConsoleSession.id == newest.id)
            .values(created_at=utc_now() - timedelta(minutes=31), rotated_at=None)
        )
        sid = newest.id
    r = api.post("/api/auth/refresh", headers=CSRF)
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_idle_timeout"
    with session_scope() as db:
        assert db.get(ConsoleSession, sid).revoke_reason == "idle_timeout"


def test_no_inactivity_limit_when_disabled(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    r = api.patch(
        "/api/settings",
        json={"changes": {"session_idle_minutes": 0}, "reason": "Telão do SOC sempre aberto"},
        headers=auth(token),
    )
    assert r.status_code == 200
    with session_scope() as db:
        db.execute(
            update(ConsoleSession)
            .where(ConsoleSession.tenant_id == tenant)
            .values(created_at=utc_now() - timedelta(hours=3), rotated_at=None)
        )
    assert api.post("/api/auth/refresh", headers=CSRF).status_code == 200


def test_enrollment_tokens_never_outlive_the_maximum(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    h = auth(login(api, admin))
    r = api.post("/api/enrollment-tokens", json={"name": "lote", "expires_in_days": 365}, headers=h)
    assert r.status_code == 201, r.text
    with session_scope() as db:
        tok = db.get(EnrollmentToken, uuid.UUID(r.json()["id"]))
        days = (to_utc(tok.expires_at) - utc_now()).total_seconds() / 86400
        assert 89.9 < days <= 90
    short = api.post("/api/enrollment-tokens", json={"name": "curto", "expires_in_days": 5}, headers=h)
    with session_scope() as db:
        tok = db.get(EnrollmentToken, uuid.UUID(short.json()["id"]))
        assert (to_utc(tok.expires_at) - utc_now()).total_seconds() / 86400 < 5.1


def test_platform_mfa_policy_is_an_explicit_choice(api):
    home = make_tenant(mfa_min_role="admin")
    _, root = make_user(home, "admin", platform_admin=True)
    other = make_tenant()
    from tests.test_mfa import _enroll

    token = login(api, root)
    _enroll(api, token)
    r = api.post(f"/api/tenants/{other}/mfa-policy", json={"min_role": "admin"}, headers=auth(token))
    assert r.status_code == 200, r.text
    with session_scope() as db:
        row = db.get(TenantSetting, (other, "mfa_min_role"))
        assert row is not None and row.value == "admin"


# ------------------------------------------------------------------------------ migration 0044


@pytest.fixture
def scratch() -> Iterator[str]:
    base, name = _OWNER_URL.rsplit("/", 1)
    db_name = f"{name}_mig0044"
    url = f"{base}/{db_name}"
    admin = create_engine(_OWNER_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    previous = os.environ["OPENEDR_DATABASE_URL"]
    os.environ["OPENEDR_DATABASE_URL"] = url
    get_settings.cache_clear()
    try:
        yield url
    finally:
        os.environ["OPENEDR_DATABASE_URL"] = previous
        get_settings.cache_clear()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin.dispose()


def test_migration_moves_only_tenants_that_never_chose(scratch):
    cfg = _alembic()
    command.upgrade(cfg, "0041")
    engine = create_engine(scratch)
    ids = {k: uuid.uuid4() for k in ("untouched", "audited_admin", "analyst", "optional")}
    with engine.begin() as conn:
        for k, tid in ids.items():
            conn.execute(
                text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:i, :s, :s, now())"), {"i": tid, "s": k}
            )
        conn.execute(text("UPDATE tenant SET mfa_min_role = 'analyst' WHERE id = :i"), {"i": ids["analyst"]})
        conn.execute(text("UPDATE tenant SET mfa_min_role = NULL WHERE id = :i"), {"i": ids["optional"]})
        # An administrator set "admin" explicitly (the old default): the audit chain says so.
        conn.execute(
            text(
                "INSERT INTO audit_event (tenant_id, at, actor_type, action, outcome, detail, prev_hash, hash)"
                " VALUES (:t, now(), 'user', 'tenant.mfa_policy', 'success', '{}', :p, :h)"
            ),
            {"t": ids["audited_admin"], "p": "0" * 64, "h": uuid.uuid4().hex * 2},
        )
    command.upgrade(cfg, "0044")
    with engine.connect() as conn:
        roles = dict(conn.execute(text("SELECT slug, mfa_min_role FROM tenant")).all())
        joined = "SELECT t.slug FROM tenant_setting s JOIN tenant t ON t.id = s.tenant_id"
        explicit = {r[0] for r in conn.execute(text(joined))}
        default = conn.execute(
            text(
                "SELECT column_default FROM information_schema.columns"
                " WHERE table_name = 'tenant' AND column_name = 'mfa_min_role'"
            )
        ).scalar()
    assert roles == {"untouched": "viewer", "audited_admin": "admin", "analyst": "analyst", "optional": None}
    assert explicit == {"audited_admin", "analyst", "optional"}
    assert "viewer" in default
    command.downgrade(cfg, "0041")
    with engine.connect() as conn:
        roles = dict(conn.execute(text("SELECT slug, mfa_min_role FROM tenant")).all())
    assert roles == {"untouched": "admin", "audited_admin": "admin", "analyst": "analyst", "optional": None}
    engine.dispose()
