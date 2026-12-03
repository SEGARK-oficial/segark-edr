"""Audit trail integrity and secret hygiene."""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from openedr.audit import record, verify_chain
from openedr.db import get_engine, session_scope
from openedr.secret_policy import WeakSecretError, check_secret, generate_secret
from openedr.settings import Settings
from tests.conftest import auth, login, make_tenant, make_user

OLD_PLACEHOLDERS = [
    "supersecretkey_change_me_in_prod",
    "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7",
    "xdrpassword",
    "change_me_please_this_is_long_enough_for_length_checks",
    "",
    "admin",
    "short-but-random-Q1",
]


@pytest.mark.parametrize("value", OLD_PLACEHOLDERS)
def test_known_weak_or_placeholder_secrets_are_refused(value):
    with pytest.raises(WeakSecretError):
        check_secret("X", value, min_length=32)


def test_generated_secrets_pass():
    for _ in range(50):
        assert check_secret("X", generate_secret(64), min_length=48)


def test_production_settings_refuse_weak_store_passwords():
    # pydantic wraps the WeakSecretError raised in the validator; both are ValueError.
    with pytest.raises(ValueError, match="placeholder"):
        Settings(
            environment="production",
            database_url="postgresql+psycopg://openedr:xdrpassword@db/openedr",
            clickhouse_url="http://ch:8123",
            clickhouse_password=generate_secret(40),
        )
    with pytest.raises(ValueError, match="required"):
        Settings(
            environment="production",
            database_url=f"postgresql+psycopg://o:{generate_secret(40)}@db/o",
            clickhouse_url="http://ch:8123",
            clickhouse_password="",
        )
    ok = Settings(
        environment="production",
        database_url=f"postgresql+psycopg://o:{generate_secret(40)}@db/o",
        clickhouse_url="http://ch:8123",
        clickhouse_password=generate_secret(40),
        console_jwt_secret="supersecretkey_change_me_in_prod",
    )
    with pytest.raises(WeakSecretError):
        ok.require_console_secret()


def test_audit_chain_verifies_and_rows_are_immutable():
    with session_scope() as db:
        record(db, action="test.event", actor_type="system", actor_id="pytest", tenant_id=None)
    with session_scope() as db:
        ok, checked, first_bad = verify_chain(db)
        assert ok and checked >= 1 and first_bad is None
    for statement in ("UPDATE audit_event SET outcome = 'tampered'", "DELETE FROM audit_event", "TRUNCATE audit_event"):
        with pytest.raises(DBAPIError), get_engine().begin() as conn:
            conn.execute(text(statement))


def test_security_relevant_actions_are_audited(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    api.post("/api/auth/login", json={"username": admin, "password": "wrong-password"})
    api.post("/api/enrollment-tokens", json={"name": "audit-me"}, headers=auth(token))
    actions = {e["action"] for e in api.get("/api/audit", headers=auth(token)).json()["items"]}
    assert {"auth.login", "enrollment_token.create"} <= actions


def test_generated_secrets_never_look_like_a_command_line_option():
    from openedr.secret_policy import generate_secret

    assert all(generate_secret(32)[0].isalnum() for _ in range(2000))
