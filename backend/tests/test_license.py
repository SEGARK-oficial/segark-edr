"""The installation's SEGARK license (openedr/licensing.py, routes_license.py): offline EdDSA verification with the
signed grace window, the console API (platform administrators; the company's administrators in a one-company
stack), the seat count with one audit event per crossing, and the fallback of the release importer and the intel
exporter to the stored license."""

import json
import math
import secrets
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr
from sqlalchemy import delete, func, select

from openedr import licensing, release_sync
from openedr.db import session_scope
from openedr.models import AuditEvent, PlatformLicense
from openedr.settings import Settings, get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_release_sync import ci_release, rows
from tests.test_release_sync import no_packs as no_packs  # a fixture
from tests.test_release_sync_dist import HOST, FakeDist

KID = "test-license-1"
DAY = 86400


def _pem(sk: Ed25519PrivateKey) -> str:
    return (
        sk.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


SK = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()


def issue(sk: Ed25519PrivateKey = SK, kid: str = KID, alg: str = "EdDSA", **claims: Any) -> str:
    """A license exactly as billing_plane/issuer.py assembles it (EdDSA, kid header)."""
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": "cus_acme",
        "plan": "business",
        "product": "edr",  # the EDR license (licensing.entitlement); product=None drops the claim
        "features": ["linux_agent", "av_content", "intel"],
        "seats": 120,
        "iat": now,
        "exp": now + 30 * DAY,
        "jti": secrets.token_hex(16),
        "grace_days": 15,
    }
    payload.update(claims)
    for key in [k for k, v in payload.items() if v is None]:
        del payload[key]
    return jwt.encode(payload, sk, algorithm=alg, headers={"kid": kid})


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(get_settings(), "license_public_keys", {KID: _pem(SK)})
    return licensing.keyring()


@pytest.fixture
def clean(monkeypatch: pytest.MonkeyPatch, keys):
    """No stored license before or after; the API's periodic check stays out of the way (no race on the events)."""
    from openedr.api import app as api_module

    monkeypatch.setattr(api_module, "LICENSE_CHECK_INTERVAL_S", math.inf)
    with session_scope() as db:
        db.execute(delete(PlatformLicense))
        # These tests are about alerts and the console: the cap only observes (a new row enforces, migration 0047;
        # tests/test_seats.py covers enforcement).
        db.add(PlatformLicense(id=1, seat_mode="observe", updated_at=utc_now()))
    yield
    with session_scope() as db:
        db.execute(delete(PlatformLicense))


def platform_admin(api) -> dict[str, str]:
    tid = make_tenant()
    _, name = make_user(tid, "admin", platform_admin=True)
    return auth(login(api, name))


def events(action: str, after: int) -> list[AuditEvent]:
    with session_scope() as db:
        found = db.execute(
            select(AuditEvent).where(AuditEvent.action == action, AuditEvent.id > after).order_by(AuditEvent.id)
        ).scalars()
        out = list(found)
        db.expunge_all()
        return out


def last_audit_id() -> int:
    with session_scope() as db:
        return int(db.scalar(select(func.max(AuditEvent.id))) or 0)


# ------------------------------------------------------------------------------------------- verification


def test_the_builtin_segark_keys_are_trusted_by_default():
    ring = licensing.keyring(Settings(database_url=get_settings().database_url, environment="test"))
    # the current issuer key (2026-12) and the previous one, for the licenses it already signed
    assert "segark-lic-2026-12" in ring and "segark-2026-11" in ring


def test_the_builtin_keys_are_distinct_ed25519_keys():
    ring = licensing.keyring(Settings(database_url=get_settings().database_url, environment="test"))
    raw = {kid: licensing.public_bytes(ring[kid]) for kid in licensing.DEFAULT_PUBLIC_KEYS}
    assert len(set(raw.values())) == len(raw) and all(len(b) == 32 for b in raw.values())


def test_a_valid_license_verifies_with_its_claims(keys):
    token = issue(seats=200, max_organizations=1)
    lic = licensing.verify(token, keys=keys)
    assert (lic.kid, lic.subject, lic.plan, lic.seats, lic.max_organizations) == (KID, "cus_acme", "business", 200, 1)
    assert lic.features == ["linux_agent", "av_content", "intel"]
    assert lic.state() == "valid" and lic.grace_days == 15
    assert lic.fingerprint == licensing.fingerprint(token) and len(lic.fingerprint) == 16


@pytest.mark.parametrize(
    ("token", "kind"),
    [
        (lambda: issue(sk=OTHER), "invalid"),  # right kid, wrong key: bad signature
        (lambda: issue(kid="nobody"), "unknown_kid"),
        (lambda: issue(kid="../etc/passwd"), "unknown_kid"),
        (
            lambda: jwt.encode(
                {"sub": "x", "exp": int(time.time()) + DAY}, "s" * 32, algorithm="HS256", headers={"kid": KID}
            ),
            "algorithm",
        ),
        (lambda: issue(sub=None), "invalid"),
        (lambda: issue(exp=None), "invalid"),
        (lambda: issue(typ="revocation"), "invalid"),  # the signed revocation list is not a license
        (lambda: issue(features="intel"), "invalid"),
        (lambda: issue(nbf=int(time.time()) + 3600), "not_yet_valid"),
        (lambda: "not-a-jwt", "malformed"),
        (lambda: "", "absent"),
        (lambda: "x" * 9000, "absent"),
    ],
)
def test_refused_tokens_say_why_and_never_echo_the_token(keys, token, kind):
    value = token()
    with pytest.raises(licensing.LicenseError) as err:
        licensing.verify(value, keys=keys)
    assert err.value.kind == kind
    assert value[:40] not in str(err.value) or not value


def test_after_exp_the_signed_grace_window_then_expired(keys):
    now = int(time.time())
    graced = issue(iat=now - 40 * DAY, exp=now - 5 * DAY, grace_days=10)
    lic = licensing.verify(graced, keys=keys)
    assert lic.state() == "grace"
    assert lic.grace_until == lic.expires_at + timedelta(days=10)

    over = issue(iat=now - 40 * DAY, exp=now - 11 * DAY, grace_days=10)
    with pytest.raises(licensing.LicenseError) as err:
        licensing.verify(over, keys=keys)
    assert err.value.kind == "expired"
    assert licensing.verify(over, keys=keys, accept_expired=True).state() == "expired"

    no_grace = issue(iat=now - 40 * DAY, exp=now - DAY, grace_days=None)
    with pytest.raises(licensing.LicenseError):
        licensing.verify(no_grace, keys=keys)


def test_grace_days_are_capped_at_45(keys):
    now = int(time.time())
    lic = licensing.verify(issue(iat=now - 100 * DAY, exp=now - 44 * DAY, grace_days=400), keys=keys)
    assert lic.grace_days == 45 and lic.state() == "grace"


def test_settings_keys_json_and_keyring_dir(tmp_path: Path):
    base = {"database_url": get_settings().database_url, "environment": "test"}
    s = Settings(**base, license_public_keys=json.dumps({KID: _pem(SK)}))
    assert KID in licensing.keyring(s)
    with pytest.raises(ValueError, match="not an Ed25519 public key"):
        bad = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
        Settings(**base, license_public_keys=json.dumps({KID: bad}))
    with pytest.raises(ValueError, match="JSON object"):
        Settings(**base, license_public_keys="[1, 2]")
    (tmp_path / "rotated-2027.pem").write_text(_pem(OTHER))
    (tmp_path / "broken.pem").write_text("nope")
    ring = licensing.keyring(Settings(**base, license_keyring_dir=str(tmp_path)))
    assert "rotated-2027" in ring and "broken" not in ring and "segark-lic-2026-12" in ring
    assert licensing.verify(issue(sk=OTHER, kid="rotated-2027"), keys=ring).kid == "rotated-2027"


# ---------------------------------------------------------------------------------------------------- API


def test_without_a_license_there_is_no_allowance_and_the_console_points_to_the_signup(clean, api, gw):
    h = platform_admin(api)
    enroll(gw, make_enrollment_token(make_tenant()), hostname="seat-0", machine_id=secrets.token_hex(32))
    r = api.get("/api/license", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    with session_scope() as db:
        used = licensing.used_seats(db)
    assert body["state"] == "none" and body["plan"] == "free" and body["free_seats"] == 50
    assert body["seats"] == 0 and body["licensed"] is False and body["used"] == used >= 1
    assert body["banner"] == "absent" and body["attention"] is True
    assert body["signup_url"] == "https://www.segark.com/pt-br/signup"
    assert body["over_limit"] is True and body["usage"] == "critical"  # alert only: the enrollment above worked
    assert body["fingerprint"] is None and body["jti"] is None


def test_the_signup_url_is_a_setting_and_must_be_https(clean, api, monkeypatch):
    h = platform_admin(api)
    monkeypatch.setattr(get_settings(), "license_signup_url", "https://portal.example/signup")
    assert api.get("/api/license", headers=h).json()["signup_url"] == "https://portal.example/signup"
    with pytest.raises(ValueError, match="https"):
        Settings(database_url=get_settings().database_url, environment="test", license_signup_url="http://x.example")


@pytest.mark.parametrize(
    ("kwargs", "banner", "licensed"),
    [
        ({}, None, True),
        ({"exp": int(time.time()) - 5 * DAY, "grace_days": 15}, "grace", True),
        ({"exp": int(time.time()) - 30 * DAY, "grace_days": 15}, "expired", False),
    ],
)
def test_the_banner_kind_follows_the_license_state(clean, api, kwargs, banner, licensed):
    h = platform_admin(api)
    _store(issue(seats=1_000_000, **kwargs))
    body = api.get("/api/license", headers=h).json()
    assert body["banner"] == banner and body["licensed"] is licensed
    assert body["seats"] == (1_000_000 if licensed else 0)


def test_an_invalid_stored_license_is_banner_invalid(clean, api):
    h = platform_admin(api)
    _store(issue(sk=OTHER, kid="not-trusted"))
    body = api.get("/api/license", headers=h).json()
    assert body["banner"] == "invalid" and body["seats"] == 0 and body["licensed"] is False


def test_install_preview_status_and_remove_never_return_the_token(clean, api):
    h = platform_admin(api)
    token = issue(seats=200)
    mark = last_audit_id()

    dry = api.put("/api/license?dry_run=true", headers=h, json={"token": token})
    assert dry.status_code == 200, dry.text
    preview = dry.json()["preview"]
    assert (preview["plan"], preview["license_seats"], preview["subject"], preview["state"]) == (
        "business",
        200,
        "cus_acme",
        "valid",
    )
    assert token not in dry.text
    assert api.get("/api/license", headers=h).json()["state"] == "none"  # the dry run saved nothing
    assert events("license.install", mark) == []

    r = api.put("/api/license", headers=h, json={"token": f"  {token}\n"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert token not in r.text and "token" not in body
    assert body["state"] == "valid" and body["seats"] == 200 and body["license_seats"] == 200
    assert body["kid"] == KID and body["fingerprint"] == licensing.fingerprint(token) and body["jti"]
    assert body["features"] == ["linux_agent", "av_content", "intel"] and 29 <= body["days_left"] <= 30
    assert body["installed_by"]
    got = api.get("/api/license", headers=h)
    assert got.json()["state"] == "valid" and token not in got.text
    (ev,) = events("license.install", mark)
    assert ev.outcome == "success" and ev.detail["fingerprint"] == licensing.fingerprint(token)
    assert token not in json.dumps(ev.detail)
    with session_scope() as db:
        assert licensing.stored_token(db) == token

    gone = api.delete("/api/license", headers=h)
    assert gone.status_code == 200 and gone.json()["state"] == "none"
    assert len(events("license.remove", mark)) == 1
    assert api.delete("/api/license", headers=h).status_code == 404


def test_a_refused_license_is_400_with_the_reason_and_audited(clean, api):
    h = platform_admin(api)
    mark = last_audit_id()
    bad = issue(sk=OTHER)
    r = api.put("/api/license", headers=h, json={"token": bad})
    assert r.status_code == 400 and r.json()["error"]["code"] == "license_invalid"
    assert bad not in r.text
    (ev,) = events("license.install", mark)
    assert ev.outcome == "failure" and ev.detail == {"reason": "invalid"}
    unknown = api.put("/api/license?dry_run=true", headers=h, json={"token": issue(kid="nobody")})
    assert unknown.status_code == 400 and unknown.json()["error"]["code"] == "license_unknown_kid"
    now = int(time.time())
    old = issue(iat=now - 90 * DAY, exp=now - 60 * DAY, grace_days=10)
    assert api.put("/api/license", headers=h, json={"token": old}).json()["error"]["code"] == "license_expired"
    assert api.get("/api/license", headers=h).json()["state"] == "none"


def test_a_license_in_grace_installs_and_says_so(clean, api):
    h = platform_admin(api)
    now = int(time.time())
    r = api.put("/api/license", headers=h, json={"token": issue(iat=now - 40 * DAY, exp=now - 2 * DAY, grace_days=7)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "grace" and body["attention"] is True and body["grace_until"] and body["days_left"] == 5


def test_a_stored_license_that_no_longer_verifies_is_invalid_and_has_no_seats(clean, api):
    h = platform_admin(api)
    with session_scope() as db:
        db.merge(PlatformLicense(id=1, token=issue(kid="retired"), kid="retired", updated_at=utc_now()))
    body = api.get("/api/license", headers=h).json()
    assert body["state"] == "invalid" and body["error"] == "unknown_kid" and body["seats"] == 0
    assert body["attention"] is True and body["fingerprint"]


def test_a_new_edr_license_covers_exactly_its_signed_seats(clean, api):
    """No floor of 50 for a license that says it is an EDR license (product claim): exactly the signed capacity. The
    old floor lives only in the explicit legacy rule (tests/test_seats.py)."""
    h = platform_admin(api)
    body = api.put("/api/license", headers=h, json={"token": issue(seats=10)}).json()
    assert body["license_seats"] == 10 and body["seats"] == 10
    body = api.put("/api/license", headers=h, json={"token": issue(seats=None)}).json()
    assert body["license_seats"] is None and body["seats"] == 0 and body["seat"]["cause"] == "seats_missing"


def test_rbac(clean, api, monkeypatch):
    tid = make_tenant()
    _, admin = make_user(tid, "admin")
    _, analyst = make_user(tid, "analyst")
    ha, hn = auth(login(api, admin)), auth(login(api, analyst))
    token = issue()
    # Multi-tenant stack (the suite's mode): only platform administrators.
    for method, path, kw in (
        ("GET", "/api/license", {}),
        ("PUT", "/api/license", {"json": {"token": token}}),
        ("DELETE", "/api/license", {}),
    ):
        assert api.request(method, path, headers=ha, **kw).status_code == 403
        assert api.request(method, path, headers=hn, **kw).status_code == 403
    assert api.get("/api/license").status_code == 401
    # One-company stack (the default deployment): the company's administrators too, never an analyst.
    monkeypatch.setattr(get_settings(), "multi_tenant", False)
    assert api.get("/api/license", headers=ha).status_code == 200
    assert api.put("/api/license", headers=ha, json={"token": token}).status_code == 200
    assert api.get("/api/license", headers=hn).status_code == 403
    assert api.delete("/api/license", headers=hn).status_code == 403


def test_over_the_limit_alerts_once_per_crossing_and_observe_mode_never_blocks_enrollment(clean, api, gw):
    h = platform_admin(api)
    tid = make_tenant()
    enroll(gw, make_enrollment_token(tid), hostname="seat-1", machine_id=secrets.token_hex(32))
    with session_scope() as db:
        used = licensing.used_seats(db)
    api.put("/api/license", headers=h, json={"token": issue(seats=used)})  # covers exactly the agents there are
    mark = last_audit_id()
    body = api.get("/api/license", headers=h).json()
    assert body["over_limit"] is False and body["usage"] == "warning" and body["used"] == used

    # One more agent: over the limit. Enrollment still works (the default mode is observe: alert only).
    enroll(gw, make_enrollment_token(tid), hostname="seat-2", machine_id=secrets.token_hex(32))
    for _ in range(3):
        body = api.get("/api/license", headers=h).json()
    assert body["over_limit"] is True and body["usage"] == "critical" and body["attention"] is True
    assert body["over_limit_since"]
    (ev,) = events("license.over_limit", mark)
    assert ev.actor_type == "system" and ev.detail["used"] == used + 1 and ev.detail["seats"] == used

    # Back under the limit (a bigger license): one "within" event, and the flag clears.
    api.put("/api/license", headers=h, json={"token": issue(seats=used + 100)})
    body = api.get("/api/license", headers=h).json()
    assert body["over_limit"] is False and body["over_limit_since"] is None
    assert len(events("license.within_limit", mark)) == 1
    assert len(events("license.over_limit", mark)) == 1


# ------------------------------------------------------------------------------- release importer fallback


@pytest.fixture
def dist_env(site, monkeypatch):
    s = get_settings()
    license_jwt = issue()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", f"https://{HOST}/v1/agent-beta/index.json")
    monkeypatch.setattr(s, "agent_release_content_index_url", None)
    monkeypatch.setattr(s, "agent_release_index_token", None)
    monkeypatch.setattr(s, "agent_release_require_timestamp", False)
    monkeypatch.setattr(s, "agent_release_auto_promote", True)
    return FakeDist(license_jwt)


def _store(token: str) -> None:
    with session_scope() as db:
        db.execute(delete(PlatformLicense))
        db.add(PlatformLicense(id=1, token=token, updated_at=utc_now()))


def test_release_sync_uses_the_stored_license_when_the_env_has_no_token(clean, dist_env, site, no_packs):
    dist = dist_env
    dist.publish("agent-beta", "v4.1.0", ci_release(site, "4.1.0", channel="beta", arches=("x86_64",)))
    # No license anywhere: nothing is pulled, and nothing is asked of the dist.
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "no_license" and "https://www.segark.com/pt-br/signup" in out["error"], out
    assert dist.requests == [] and ("4.1.0", "x86_64") not in rows()
    # Pasted in the console: the next run uses it, on the index origin only.
    _store(dist.license)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out is not None and out["outcome"] == "ok", out
    assert ("4.1.0", "x86_64") in rows()
    on_dist = [r for r in dist.requests if r.url.host == HOST]
    assert on_dist[-1].headers.get("authorization") == f"Bearer {dist.license}"
    assert all("authorization" not in r.headers for r in dist.requests if r.url.host != HOST)
    assert dist.license not in json.dumps(out)


def test_the_dist_gets_the_stored_license_and_the_env_token_only_a_third_party_index(clean, monkeypatch):
    s = get_settings()
    dist_url = f"https://{HOST}/v1/agent-stable/index.json"
    generic = "https://mirror.example/releases/index.json"
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", generic)
    monkeypatch.setattr(s, "agent_release_content_index_url", f"https://{HOST}/v1/content-stable/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", None)

    def grant() -> licensing.ImportAuth:
        return licensing.import_authorization_now(s)

    # no license, no env token: nothing at all
    assert not grant().allowed and grant().bearer_for(dist_url) is None and not grant().covers(dist_url)
    stored = issue()
    _store(stored)
    a = grant()
    assert a.kind == "license" and a.bearer_for(dist_url) == stored and a.covers(dist_url)
    assert a.bearer_for(generic) is None  # a third-party index never gets the license
    env = "eyJ" + secrets.token_urlsafe(60)
    monkeypatch.setattr(s, "agent_release_index_token", env)
    a = grant()
    assert a.bearer_for(dist_url) == stored  # the stored license wins on the dist, even with the variable set
    assert a.bearer_for(f"https://{HOST}/v1/content-beta/index.json") == stored
    assert a.bearer_for(generic) == env  # the variable keeps serving a third-party index
    # without a license the variable still opens the third-party index, never a dist track
    with session_scope() as db:
        db.execute(delete(PlatformLicense))
    a = grant()
    assert a.kind == "none" and a.allowed and a.covers(generic) and a.bearer_for(generic) == env
    assert not a.covers(dist_url) and a.bearer_for(dist_url) is None


# ---------------------------------------------------------------------------------- intel exporter fallback


def test_intel_exporter_reads_the_stored_license_each_cycle_and_env_wins(clean, monkeypatch):
    from openedr.intel.exporter import Exporter

    s = get_settings()
    monkeypatch.setattr(s, "intel_license_token", None)
    assert licensing.intel_settings(s).intel_license_token is None
    exporter = Exporter(s)
    assert "OPENEDR_INTEL_LICENSE_TOKEN" in exporter.s.intel_missing()

    token = issue()
    _store(token)
    exporter.refresh_license()
    assert exporter.s.intel_license_token.get_secret_value() == token
    assert "OPENEDR_INTEL_LICENSE_TOKEN" not in exporter.s.intel_missing()
    assert s.intel_license_token is None  # the process settings are not changed

    monkeypatch.setattr(s, "intel_license_token", SecretStr("env-license-" + "x" * 40))
    assert licensing.intel_settings(s).intel_license_token.get_secret_value().startswith("env-license-")


def test_the_importer_needs_a_license_token_and_what_was_imported_stays(clean, dist_env, site, no_packs, monkeypatch):
    dist = dist_env
    s = get_settings()
    dist.publish("agent-beta", "v4.2.0", ci_release(site, "4.2.0", channel="beta", arches=("x86_64",)))
    assert licensing.release_import_allowed(s) is False
    # An expired license past its grace is no license.
    _store(issue(exp=int(time.time()) - 60 * DAY, grace_days=15))
    assert licensing.release_import_allowed(s) is False
    assert release_sync.run_once(transport=httpx.MockTransport(dist.handler))["outcome"] == "no_license"
    # The license (valid, or in its grace window) opens the import.
    _store(dist.license)
    out = release_sync.run_once(transport=httpx.MockTransport(dist.handler))
    assert out["outcome"] == "ok" and ("4.2.0", "x86_64") in rows()
    _store(issue(exp=int(time.time()) - 5 * DAY, grace_days=15))
    assert licensing.release_import_allowed(s) is True
    with session_scope() as db:
        db.execute(delete(PlatformLicense))
    assert licensing.release_import_allowed(s) is False
    assert ("4.2.0", "x86_64") in rows()  # nothing already imported is withdrawn
    # The operator's own token never opens a track of the distribution server (only the stored license does)...
    monkeypatch.setattr(s, "agent_release_index_token", "eyJ" + secrets.token_urlsafe(60))
    assert licensing.release_import_allowed(s) is False
    assert release_sync.run_once(transport=httpx.MockTransport(dist.handler))["outcome"] == "no_license"
    # ...it authorizes a third-party index (validated by that source), as before.
    monkeypatch.setattr(s, "agent_release_index_url", "https://mirror.example/releases/index.json")
    assert licensing.release_import_allowed(s) is True


def test_a_github_source_needs_the_license_too(clean, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_index_token", None)
    monkeypatch.setattr(s, "agent_release_github_repo", "acme/agent")
    out = release_sync.run_once(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    assert out["outcome"] == "no_license"
