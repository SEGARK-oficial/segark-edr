"""License sync against PostgreSQL. Only the outbound billing-plane transport is replaced."""

import json
from datetime import timedelta

import httpx
import pytest

from openedr import install_identity, license_sync, licensing, seats
from openedr.db import session_scope
from openedr.models import PlatformLicense
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import licensing_v2_fixtures as fx
from tests.conftest import auth, login, make_tenant, make_user
from tests.test_licensing_v2 import bundle_text
from tests.test_licensing_v2 import v2 as v2
from tests.test_seats import platform_admin, token


@pytest.fixture
def activation(api, v2, monkeypatch):
    # test.env starts the API with the scheduler off. Drive ticks explicitly.
    with session_scope() as db:
        licensing.remove(db)
        row = seats.lock_installation(db)
        license_sync.configure(row, False)
        row.sync_enabled = None
    monkeypatch.setattr(get_settings(), "license_sync_enabled", True)
    monkeypatch.setattr(license_sync, "_post", lambda *_: pytest.fail("unexpected network call"))
    h = platform_admin(api)
    yield h, token(sub=fx.SUBJECT, jti="test-lic-v1"), json.loads(bundle_text(v2))
    with session_scope() as db:
        license_sync.configure(seats.lock_installation(db), False)


def due():
    with session_scope() as db:
        row = seats.lock_installation(db)
        row.sync_next_at = utc_now() - timedelta(seconds=1)


def test_automatic_registration_validates_bundle_posts_signed_report_and_waits_six_hours(activation, api, monkeypatch):
    h, v1, bundle = activation
    calls = []

    def post(path, bearer, doc):
        # Neither the admission lock nor a second worker may interfere with a pending request.
        with session_scope() as db:
            row = seats.lock_installation(db)
            pub = row.install_pubkey
        assert license_sync._claim() is None
        payload = install_identity.verify_document(doc, pub)
        assert payload["install_id"] == fx.INSTALL_ID
        calls.append(path)
        if path == "register":
            assert bearer == v1
            assert payload["current_license_jti"] == "test-lic-v1"
            return bundle
        assert bearer == bundle["license"]
        assert payload["license_jti"] == fx.LICENSE_JTI
        assert payload["seq"] == 1
        return {"outcome": "stored", "seq": 1}

    monkeypatch.setattr(license_sync, "_post", post)
    assert api.get("/api/license", headers=h).json()["sync"]["default_enabled"]
    assert api.put("/api/license?dry_run=true", headers=h, json={"token": v1}).status_code == 200
    license_sync.run_once()
    assert not calls
    assert api.put("/api/license", headers=h, json={"token": v1}).json()["sync"]["enabled"]
    license_sync.run_once()
    license_sync.run_once()
    assert calls == ["register", "usage"]
    status = api.get("/api/license", headers=h).json()
    assert status["license_version"] == 2 and status["rev"] == 3
    sync = status["sync"]
    assert sync["validated_at"] and sync["sent_at"] and sync["error"] is None
    assert v1 not in json.dumps(status) and bundle["license"] not in json.dumps(status)
    with session_scope() as db:
        row = db.get(PlatformLicense, 1)
        assert row.sync_lease is None and row.sync_pending_seq is None
        assert row.sync_next_at == row.sync_sent_at + timedelta(hours=6)


def test_retry_reuses_stored_document_even_when_a_new_license_arrives(activation, api, monkeypatch, v2):
    h, v1, bundle = activation
    new = json.loads(bundle_text(v2, license_overrides={"jti": "lic-replaced", "rev": 4}))
    reports = []

    def post(path, bearer, doc):
        if path == "register":
            return new if reports else bundle
        reports.append(doc)
        if len(reports) == 1:
            raise httpx.ReadTimeout("lost response")
        assert bearer == new["license"]
        if len(reports) == 2:
            return {"outcome": "stored", "seq": 2}  # ACK for another report
        return {"outcome": "duplicate", "seq": 1}

    monkeypatch.setattr(license_sync, "_post", post)
    api.put("/api/license", headers=h, json={"token": v1})
    license_sync.run_once()
    sync = api.get("/api/license", headers=h).json()["sync"]
    assert sync["error"] == "network" and sync["pending_seq"] == 1 and not sync["sent_at"]
    assert sync["validated_at"]
    due()
    license_sync.run_once()
    assert api.get("/api/license", headers=h).json()["sync"]["error"] == "invalid_response"
    due()
    license_sync.run_once()
    assert len(reports) == 3 and reports[0] == reports[1] == reports[2]
    assert api.get("/api/license", headers=h).json()["sync"]["pending_seq"] is None


def test_no_io_when_offline_disabled_unlicensed_or_importing_a_file(activation, api, monkeypatch):
    h, v1, bundle = activation
    license_sync.run_once()
    r = api.put("/api/license", headers=h, json={"token": v1, "sync_enabled": False})
    assert not r.json()["sync"]["enabled"]
    license_sync.run_once()
    assert api.put("/api/license/sync", headers=h, json={"enabled": True}).json()["sync"]["enabled"]
    monkeypatch.setattr(get_settings(), "license_sync_enabled", False)
    license_sync.run_once()
    assert not api.get("/api/license", headers=h).json()["sync"]["allowed"]
    assert api.put("/api/license/sync", headers=h, json={"enabled": True}).status_code == 409
    monkeypatch.setattr(get_settings(), "license_sync_enabled", True)
    done = api.post("/api/license/bundle", headers=h, json={"bundle": json.dumps(bundle)})
    assert done.status_code == 200 and not done.json()["license"]["sync"]["enabled"]
    license_sync.run_once()
    assert api.put("/api/license/sync", headers=h, json={"enabled": True}).status_code == 200
    assert api.delete("/api/license", headers=h).status_code == 200
    license_sync.run_once()


def test_disabling_in_flight_discards_reply_and_no_usage_leaves(activation, api, monkeypatch):
    h, v1, bundle = activation

    def post(path, *_):
        assert path == "register"
        assert api.put("/api/license/sync", headers=h, json={"enabled": False}).status_code == 200
        return bundle

    monkeypatch.setattr(license_sync, "_post", post)
    api.put("/api/license", headers=h, json={"token": v1})
    license_sync.run_once()
    assert api.get("/api/license", headers=h).json()["license_version"] == 1


@pytest.mark.parametrize("code", [401, 403, 409, 429, 503, 302, 200])
def test_transport_refusals_and_invalid_bundles_do_not_change_the_local_license(activation, api, monkeypatch, code):
    h, v1, _ = activation
    api.put("/api/license", headers=h, json={"token": v1})
    calls = []

    def send(client, request, **_):
        assert str(request.url) == license_sync.PORTAL + "/register"
        assert request.headers["authorization"] == "Bearer " + v1
        assert not client.follow_redirects and not client.trust_env
        calls.append(str(request.url))
        return httpx.Response(code, json={"bad": True}, headers={"Retry-After": "900"})

    monkeypatch.setattr(license_sync, "_post", REAL_POST)
    monkeypatch.setattr(httpx.Client, "send", send)
    license_sync.run_once()
    assert len(calls) == 1
    with session_scope() as db:
        row = db.get(PlatformLicense, 1)
        assert row.token == v1 and row.sync_error and not row.sync_validated_at
        if code == 429:
            assert row.sync_next_at > utc_now() + timedelta(minutes=14)


REAL_POST = license_sync._post


def test_mode_requires_license_admin(activation, api):
    _, name = make_user(make_tenant(), "analyst")
    assert api.put("/api/license/sync", headers=auth(login(api, name)), json={"enabled": True}).status_code == 403
