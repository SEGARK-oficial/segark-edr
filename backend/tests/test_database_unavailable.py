"""PostgreSQL down or failing over (deploy/ha): agents and the console get a retryable 503, not a 500."""

import pytest
from sqlalchemy.exc import IntegrityError, OperationalError

from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user


def _down(*_a, **_k):
    raise OperationalError("SELECT 1", {}, ConnectionRefusedError("connection refused"))


def test_agent_status_during_a_database_outage_is_503(gw, monkeypatch):
    device = enroll(gw, make_enrollment_token(make_tenant()))
    monkeypatch.setattr("openedr.gateway.app.authenticate", _down)
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=b"<x/>",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 503 and r.headers["retry-after"] == "5"
    assert r.json()["error"]["code"] == "database_unavailable"


def test_console_during_a_database_outage_is_503(api, monkeypatch):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    monkeypatch.setattr("openedr.api.routes_devices.select", _down)
    r = api.get("/api/devices", headers=auth(token))
    assert r.status_code == 503 and r.json()["error"]["code"] == "database_unavailable"


def test_a_programming_error_is_still_a_500(gw, monkeypatch):
    device = enroll(gw, make_enrollment_token(make_tenant()))

    def bug(*_a, **_k):
        raise IntegrityError("INSERT", {}, ValueError("duplicate key"))

    monkeypatch.setattr("openedr.gateway.app.authenticate", bug)
    with pytest.raises(IntegrityError):  # unhandled: the app answers 500 (the test client re-raises it)
        gw.post(
            f"/devices/{device['device_id']}/status",
            content=b"<x/>",
            headers={"Authorization": f"Bearer {device['session_bearer']}"},
        )
