"""Onboarding file of the agent's deb/rpm packages (agent contract K4): POST /api/install/onboarding.json."""

import json
import uuid

from sqlalchemy import select

from openedr.credentials import hash_credential
from openedr.db import session_scope
from openedr.models import AuditEvent, Device, EnrollmentToken
from openedr.settings import get_settings
from tests.conftest import auth, enroll, login, make_tenant, make_user
from tests.release_helpers import CA, GATEWAY, PINS, RING, av_files, make_payload

URL = "/api/install/onboarding.json"


def _people(api):
    tenant = make_tenant()
    tokens = {}
    for role in ("viewer", "analyst", "responder", "admin"):
        _, name = make_user(tenant, role)
        tokens[role] = login(api, name)
    _, root = make_user(tenant, "admin", platform_admin=True)
    tokens["platform"] = login(api, root)
    return tenant, tokens


def _release(api, site, platform_token, **kw):
    path = make_payload(site["tmp"] / f"p-{uuid.uuid4().hex}.tar.gz", site["sk"], **kw)
    r = api.post("/api/agent-releases", headers=auth(platform_token), files={"file": ("p.tar.gz", path.read_bytes())})
    assert r.status_code == 201, r.text
    return r.json()


def _audits(action):
    with session_scope() as db:
        rows = db.execute(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)).scalars().all()
        db.expunge_all()
        return list(rows)


def test_the_onboarding_file_carries_the_thin_installer_site_and_a_fresh_token(api, gw, site):
    tenant, t = _people(api)
    _release(api, site, t["platform"], extra={"etc/rules.yaml": (b"r: 1\n", 0o644), **av_files(7000)})
    r = api.post(URL, headers=auth(t["admin"]), json={"group": "web", "update_mode": "package", "max_uses": 3})
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store" and "onboarding.json" in r.headers["content-disposition"]
    doc = r.json()
    assert doc["v"] == 1 and doc["gateway_url"] == GATEWAY and doc["tls_pin_sha256"] == PINS
    assert doc["ca_pem"].strip() == CA.decode().strip()
    ring = json.loads(RING)
    assert doc["sus_keys"] == ring and doc["policy_keys"] == ring and doc["action_keys"] == ring
    assert doc["update_mode"] == "package" and doc["group"] == "web"
    assert doc["components"] == ["sensor", "onaccess", "antimalware", "isolation"]
    # the same agentd.json/updater.json the thin installer writes, for the planned architecture
    assert doc["agentd"]["backend"]["base_url"] == GATEWAY and doc["agentd"]["tls"]["spki_pins"] == PINS
    assert set(doc["updater"]) == {"aarch64"}
    assert doc["updater"]["aarch64"]["sus_url"] == f"{GATEWAY}/sus/agent/aarch64/catalog.json"
    assert doc["updater"]["aarch64"]["sus_keys_file"] == "/etc/sensor-spl/trust/sus-keys.json"
    assert "isolation_management_cidrs" not in doc  # resolved on the host
    assert "supervisor" not in doc and "terminal_jwt_pub" not in doc
    # a new multi-use token, stored as a digest, with the group and the limits asked for
    secret = doc["enroll_token"]
    assert secret.startswith("oet_")
    with session_scope() as db:
        tok = db.execute(
            select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_credential(secret))
        ).scalar_one()
        assert (tok.tenant_id, tok.group_name, tok.max_uses, tok.uses) == (tenant, "web", 3, 0)
        assert tok.name.startswith("onboarding ")
    # it enrolls several hosts (a fleet), with the group
    for host in ("web-01", "web-02"):
        device_id = enroll(gw, secret, hostname=host)["device_id"]
        with session_scope() as db:
            assert db.get(Device, uuid.UUID(device_id)).group_name == "web"
    # audited, without the secret
    ev = _audits("install.onboarding_download")[-1]
    assert ev.target_id == str(tok.id) and ev.detail["update_mode"] == "package" and ev.detail["max_uses"] == 3
    assert secret not in json.dumps(ev.detail) and secret[:10] == ev.detail["prefix"]
    # every download is a new token
    again = api.post(URL, headers=auth(t["admin"]), json={"max_uses": 1}).json()
    assert again["enroll_token"] != secret and again["update_mode"] == "cloud" and "group" not in again
    assert again["components"] == ["sensor", "onaccess", "antimalware", "isolation"]


def test_components_follow_what_the_payloads_ship(api, site):
    _, t = _people(api)
    _release(api, site, t["platform"])  # no rules.yaml, no antimalware
    doc = api.post(URL, headers=auth(t["admin"]), json={"max_uses": 1}).json()
    assert doc["components"] == ["onaccess", "isolation"]


def test_configured_management_cidrs_and_expiry(api, site, monkeypatch):
    _, t = _people(api)
    _release(api, site, t["platform"])
    monkeypatch.setattr(get_settings(), "isolation_management_cidrs", ["10.0.0.0/24"])
    doc = api.post(URL, headers=auth(t["admin"]), json={"expires_in_hours": 1, "max_uses": 5}).json()
    assert doc["isolation_management_cidrs"] == ["10.0.0.0/24"]
    with session_scope() as db:
        tok = db.execute(
            select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_credential(doc["enroll_token"]))
        ).scalar_one()
        assert 3500 <= (tok.expires_at - tok.created_at).total_seconds() <= 3700


def test_onboarding_is_admin_only_and_validated(api, site, monkeypatch):
    _, t = _people(api)
    _release(api, site, t["platform"])
    ok = {"max_uses": 2}
    for role in ("viewer", "analyst", "responder"):
        assert api.post(URL, headers=auth(t[role]), json=ok).status_code == 403, role
    assert api.post(URL, json=ok).status_code in (401, 403)
    # M4 (security review 05/11/2026): a credential is minted, so never by GET
    assert api.get(URL, headers=auth(t["admin"])).status_code == 405
    for bad in (
        {**ok, "update_mode": "auto"},
        {**ok, "expires_in_hours": 0},
        {**ok, "expires_in_hours": 7 * 24 + 1},  # at most a week
        {**ok, "group": "a\nb"},
        {},  # max_uses is required: never an unlimited token
        {"max_uses": 0},
        {"max_uses": 100_001},
        {**ok, "extra": 1},
    ):
        assert api.post(URL, headers=auth(t["admin"]), json=bad).status_code == 400, bad
    with session_scope() as db:
        before = db.execute(select(EnrollmentToken.id)).all()
    monkeypatch.setattr(get_settings(), "public_gateway_url", None)
    r = api.post(URL, headers=auth(t["admin"]), json=ok)
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_ready"
    with session_scope() as db:
        assert db.execute(select(EnrollmentToken.id)).all() == before, "nothing minted when not ready"


def test_onboarding_needs_a_linux_release(api, site):
    _, t = _people(api)
    r = api.post(URL, headers=auth(t["admin"]), json={"max_uses": 1})
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_ready"


def test_the_onboarding_token_is_listed_bounded_and_revocable(api, gw, site):
    """M4: the file's token shows up under Enrollment tokens (the response names its id), with its limits, and
    revoking it stops new enrollments with the file."""
    _, t = _people(api)
    _release(api, site, t["platform"])
    r = api.post(URL, headers=auth(t["admin"]), json={"max_uses": 2, "expires_in_hours": 7 * 24})
    assert r.status_code == 200, r.text
    token_id, secret = r.headers["x-enrollment-token-id"], r.json()["enroll_token"]
    assert secret not in r.headers["x-enrollment-token-id"]
    listed = {i["id"]: i for i in api.get("/api/enrollment-tokens", headers=auth(t["admin"])).json()["items"]}
    assert token_id in listed and listed[token_id]["name"].startswith("onboarding ")
    assert listed[token_id]["max_uses"] == 2
    enroll(gw, secret, hostname="pkg-01")
    r = api.post(f"/api/enrollment-tokens/{token_id}/revoke", headers=auth(t["admin"]))
    assert r.status_code == 200 and r.json()["revoked"] is True
    refused = gw.post("/enroll", json={"registration_token": secret, "hostname": "pkg-02"})
    assert refused.status_code in (401, 403), refused.text
