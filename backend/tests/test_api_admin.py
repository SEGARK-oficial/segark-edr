"""Administration flows: tenants, users, enrollment tokens, device lifecycle, CLI."""

import base64
import uuid

from openedr import cli
from tests.conftest import PASSWORD, auth, enroll, login, make_enrollment_token, make_tenant, make_user

STATUS = (
    '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
    '<meta timestamp="t" softwareVersion="3.0.0"/></cs:computerStatus>'
)


def test_platform_admin_creates_a_tenant_with_a_one_time_admin(api):
    home = make_tenant()
    _, root = make_user(home, "admin", platform_admin=True)
    token = login(api, root)
    slug = f"cust-{uuid.uuid4().hex[:6]}"
    r = api.post(
        "/api/tenants", json={"slug": slug, "name": "Customer", "admin_username": f"{slug}-admin"}, headers=auth(token)
    )
    assert r.status_code == 201
    created = r.json()
    assert created["admin"]["must_change_password"] is True and created["admin"]["role"] == "admin"
    assert any(t["slug"] == slug for t in api.get("/api/tenants", headers=auth(token)).json()["items"])
    assert (
        api.post(
            "/api/tenants", json={"slug": slug, "name": "dup", "admin_username": "x-dup"}, headers=auth(token)
        ).status_code
        == 409
    )
    assert (
        api.post(
            "/api/tenants", json={"slug": "Bad Slug", "name": "x", "admin_username": "y"}, headers=auth(token)
        ).status_code
        == 400
    )
    assert created["admin"]["username"] == f"{slug}-admin@{slug}"  # qualified with the tenant (N-08)
    new_admin = login(api, created["admin"]["username"], created["temporary_password"])
    assert api.get("/api/devices", headers=auth(new_admin)).status_code == 403  # must change first


def test_user_lifecycle_within_a_tenant(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    username = f"ana-{uuid.uuid4().hex[:6]}"
    created = api.post("/api/users", json={"username": username, "role": "analyst"}, headers=auth(token))
    assert created.status_code == 201
    user_id = created.json()["user"]["id"]
    username = created.json()["user"]["username"]
    assert username.endswith("@" + username.split("@", 1)[1]) and "@" in username
    assert api.post("/api/users", json={"username": username.split("@")[0]}, headers=auth(token)).status_code == 409
    assert (
        api.patch(f"/api/users/{user_id}", json={"role": "responder", "full_name": "Ana"}, headers=auth(token)).json()[
            "role"
        ]
        == "responder"
    )
    listing = api.get("/api/users", headers=auth(token)).json()
    assert listing["total"] >= 2 and any(u["username"] == username for u in listing["items"])
    reset = api.post(f"/api/users/{user_id}/reset-password", headers=auth(token)).json()
    assert login(api, username, reset["temporary_password"])
    me = next(u for u in listing["items"] if u["username"] == admin)
    assert api.patch(f"/api/users/{me['id']}", json={"disabled": True}, headers=auth(token)).status_code == 400
    assert api.get("/api/users?limit=0", headers=auth(token)).status_code == 400


def test_revoked_enrollment_token_stops_enrollment(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    created = api.post(
        "/api/enrollment-tokens",
        json={"name": "fleet", "group": "web", "tags": {"env": "prod"}, "max_uses": 5},
        headers=auth(token),
    ).json()
    assert enroll(gw, created["token"])["tenant_id"] == str(tenant)
    revoked = api.post(f"/api/enrollment-tokens/{created['id']}/revoke", headers=auth(token)).json()
    assert revoked["revoked"] is True and revoked["uses"] == 1
    assert gw.post("/enroll", json={"registration_token": created["token"], "hostname": "h"}).status_code == 403
    assert api.post(f"/api/enrollment-tokens/{uuid.uuid4()}/revoke", headers=auth(token)).status_code == 404


def test_device_block_unblock_revoke_and_patch(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    device = enroll(gw, make_enrollment_token(tenant), hostname="db-01")
    did = device["device_id"]
    hdr = {"Authorization": f"Bearer {device['session_bearer']}"}
    patched = api.patch(f"/api/devices/{did}", json={"group": "databases", "tags": {"tier": "1"}}, headers=auth(token))
    assert patched.json()["group"] == "databases" and patched.json()["tags"] == {"tier": "1"}
    assert api.post(f"/api/devices/{did}/block", headers=auth(token)).json()["state"] == "blocked"
    assert gw.post(f"/devices/{did}/status", content=STATUS, headers=hdr).status_code == 403
    assert api.post(f"/api/devices/{did}/block", headers=auth(token)).status_code == 409
    assert api.post(f"/api/devices/{did}/unblock", headers=auth(token)).json()["state"] == "active"
    assert gw.post(f"/devices/{did}/status", content=STATUS, headers=hdr).status_code == 200
    assert api.post(f"/api/devices/{did}/revoke", headers=auth(token)).json()["state"] == "revoked"
    gone = gw.post(f"/devices/{did}/status", content=STATUS, headers=hdr)
    assert gone.status_code == 410 and gone.json()["code"] == "device_revoked"  # contract §10
    found = api.get("/api/devices?q=db-0&state=revoked&group=databases", headers=auth(token)).json()
    assert [d["id"] for d in found["items"]] == [did]
    assert api.get("/api/devices?q=%25", headers=auth(token)).json()["total"] == 0  # wildcard is literal


def test_audit_listing_and_verification(api):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    _, root = make_user(tenant, "admin", platform_admin=True)
    token = login(api, admin)
    api.post("/api/enrollment-tokens", json={"name": "a"}, headers=auth(token))
    items = api.get("/api/audit?action=enrollment_token.create&limit=5", headers=auth(token)).json()["items"]
    assert items and items[0]["action"] == "enrollment_token.create"
    assert api.get("/api/audit/verify", headers=auth(token)).status_code == 403
    assert api.get("/api/audit/verify", headers=auth(login(api, root))).json()["ok"] is True
    assert api.get("/api/audit?limit=999", headers=auth(token)).status_code == 400


def revocation_authz_public(seed: str) -> str:
    from openedr import revocation_authz

    return revocation_authz.public_key_hex(seed)


def test_cli_secrets_config_and_audit(capsys):
    assert cli.main(["gen-secrets"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    values = dict(line.split("=", 1) for line in lines)
    assert set(values) == set(cli.SECRET_VARS) | {
        "OPENEDR_TERMINAL_JWT_KEY",
        "OPENEDR_TERMINAL_JWT_PUBLIC_KEY",
        "OPENEDR_REVOCATION_AUTHZ_KEY",
        "OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS",
        "OPENEDR_INTEL_SIGNING_KEY",
        "OPENEDR_INTEL_SIGNING_PUBLIC_KEY",
        "OPENEDR_INTEL_TENANT_HMAC_KEY",
        "OPENEDR_RECOVERY_KEK",
    }
    assert len(base64.b64decode(values["OPENEDR_RECOVERY_KEK"], validate=True)) == 32
    assert revocation_authz_public(values["OPENEDR_INTEL_SIGNING_KEY"]) == values["OPENEDR_INTEL_SIGNING_PUBLIC_KEY"]
    # Supplier-key revocations: the signer's public key is the API seed's
    from openedr import revocation_authz

    assert (
        revocation_authz.public_key_hex(values["OPENEDR_REVOCATION_AUTHZ_KEY"])
        == (values["OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS"])
    )
    # Live Response: a valid ES256 pair, the public key matching the private one
    from cryptography.hazmat.primitives import serialization

    from openedr import terminal

    der = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    private = terminal.load_private_key(values["OPENEDR_TERMINAL_JWT_KEY"])
    public = terminal.load_public_key(values["OPENEDR_TERMINAL_JWT_PUBLIC_KEY"])
    assert private.public_key().public_bytes(*der) == public.public_bytes(*der)
    assert cli.main(["check-config"]) == 0
    assert cli.main(["verify-audit"]) == 0
    # bootstrap refuses to run on a platform that already has users
    make_user(make_tenant(), "viewer")
    assert cli.main(["bootstrap", "--tenant-slug", "x", "--tenant-name", "x", "--admin-username", "x"]) == 2


def test_password_login_works_after_change(api):
    tenant = make_tenant()
    _, user = make_user(tenant, "viewer")
    token = login(api, user)
    new = "Another-Strong-Passphrase-9"
    api.post("/api/auth/change-password", headers=auth(token), json={"current_password": PASSWORD, "new_password": new})
    assert api.post("/api/auth/login", json={"username": user, "password": PASSWORD}).status_code == 401
    assert login(api, user, new)
