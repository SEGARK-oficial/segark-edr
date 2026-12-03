"""Licensing phase 2 (docs/licensing-contract-v2.md): v2 license and maintenance verification, the installation
identity, the offline request, bundle import, import authorization (Phase 1 gap 2), the air-gap/usage paths' level-0
egress, and the rollout defaults. Against the real PostgreSQL; the documents come from ``tests/licensing_v2_fixtures``
(deterministic TEST keys, the same files the billing-plane mirrors)."""

import base64
import hashlib
import json
import secrets
import socket
import threading
import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from openedr import install_identity as ident
from openedr import license_bundle, licensing, release_sync, seats
from openedr.db import session_scope
from openedr.models import AuditEvent, DeviceSession, PlatformLicense
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import licensing_v2_fixtures as fx
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_seats import bearer, code, fill, platform_admin, post_enroll, used
from tests.test_seats import fleet as fleet

NOW = fx.REFERENCE_NOW


# ------------------------------------------------------------------------------------------------ helpers


@pytest.fixture
def v2(monkeypatch):
    """The TEST license and maintenance keys trusted; this installation holds the fixture identity."""
    k = fx.keys()
    s = get_settings()
    monkeypatch.setattr(s, "license_public_keys", {**s.license_public_keys, fx.LICENSE_KID: fx.pem(k["license"])})
    monkeypatch.setattr(s, "maintenance_public_keys", {fx.MAINTENANCE_KID: fx.pem(k["maintenance"])})
    adopt_identity()
    yield k
    clear_identity()


def adopt_identity(label: str = "installation", install_id: str = fx.INSTALL_ID) -> None:
    """Make the fixture installation key THE identity of this installation (sealed like the real one)."""
    key = fx.keys()[label]
    raw = key.private_bytes(*_raw_private_args())
    with session_scope() as db:
        row = seats.lock_installation(db)
        row.install_id = uuid.UUID(install_id)
        row.install_pubkey = ident.b64u(ident.public_raw(key))
        row.install_key_sealed = ident.seal(raw, uuid.UUID(install_id))
        row.install_created_at = utc_now()


def _raw_private_args():
    from cryptography.hazmat.primitives import serialization

    return (serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def clear_identity() -> None:
    with session_scope() as db:
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(
                install_id=None,
                install_pubkey=None,
                install_key_sealed=None,
                install_created_at=None,
                trusted_keys={},
                maintenance_token=None,
                maintenance_kid=None,
                maintenance_jti=None,
                maintenance_expires_at=None,
                maintenance_published_until=None,
                maintenance_installed_at=None,
                usage_seq=0,
                usage_last_end=None,
                usage_refusals_mark=0,
            )
        )
        from openedr.models import LicenseRevision, UsageReport

        db.query(LicenseRevision).delete()
        db.query(UsageReport).delete()


def inst_key() -> str:
    return ident.key_fingerprint(ident.public_raw(fx.keys()["installation"]))


def lic_jws(k, **overrides: Any) -> str:
    # The fixture times are fixed in 2026-11; the tests run "now" (the real clock): shift them to be valid today.
    now = utc_now()
    base = {
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(days=365)).timestamp()),
    }
    return fx.sign_license(k["license"], fx.license_claims(inst_key(), **{**base, **overrides}))


def mnt_jws(k, **overrides: Any) -> str:
    now = utc_now()
    base = {
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(days=540)).timestamp()),
        "published_until": (now + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return fx.sign_maintenance(k["maintenance"], fx.maintenance_claims(inst_key(), **{**base, **overrides}))


def install(token: str) -> None:
    """Install a v2 license the way an import does (token + the revision it carries)."""
    lic = licensing.verify(token, keys=licensing.keyring())
    with session_scope() as db:
        licensing.install(db, lic, token, None)


def store(token: str | None) -> None:
    with session_scope() as db:
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(token=token, installed_at=utc_now() if token else None, updated_at=utc_now())
        )


def audit_actions(after: int) -> list[str]:
    with session_scope() as db:
        return list(
            db.execute(select(AuditEvent.action).where(AuditEvent.id > after).order_by(AuditEvent.id)).scalars()
        )


def last_id() -> int:
    from tests.release_helpers import last_audit_id

    return last_audit_id()


# ------------------------------------------------------------------------------------------ vectors/fixtures


def test_committed_fixtures_are_what_the_generator_produces():
    """The files the billing-plane mirrors are not stale: regenerate in memory and compare byte for byte."""
    built = fx.build()
    for name, text in built.items():
        assert (fx.FIXTURE_DIR / name).read_text() == text, (
            f"{name} is stale: run python -m tests.licensing_v2_fixtures"
        )


def test_canonical_json_and_fingerprint_follow_the_contract_with_an_independent_implementation():
    """The documented algorithms, re-implemented with the standard library only, give the platform's bytes."""
    payload = json.loads((fx.FIXTURE_DIR / "request.json").read_text())["payload"]
    independent = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert ident.canonical_json(payload) == independent
    pub_raw = base64.urlsafe_b64decode(payload["install_pubkey"] + "=")
    assert len(pub_raw) == 32
    digest = base64.urlsafe_b64encode(hashlib.sha256(pub_raw).digest()).rstrip(b"=").decode()
    assert digest == ident.key_fingerprint(pub_raw) == inst_key()
    # non-ASCII is UTF-8, not \u-escaped; floats and non-string keys are not part of the subset
    assert ident.canonical_json({"b": "é", "a": [1, None, True]}) == '{"a":[1,null,true],"b":"é"}'.encode()
    with pytest.raises(ValueError):
        ident.canonical_json({"x": 1.5})
    with pytest.raises(ValueError):
        ident.canonical_json({1: "x"})


def test_every_signed_document_uses_ascii_keys_so_utf16_and_codepoint_order_agree():
    """The billing-plane canonicalises with JCS (UTF-16 key order); this side sorts by code point. They are byte
    identical as long as every key is ASCII, which the documents guarantee (contract §3 and §6)."""

    def keys(value):
        if isinstance(value, dict):
            for k, v in value.items():
                yield k
                yield from keys(v)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)

    for payload in (
        fx.request_payload("A" * 43),
        fx.usage_payload(),
    ):
        assert all(k.isascii() for k in keys(payload))
    for name in ("request.json", "usage.json"):
        doc = json.loads((fx.FIXTURE_DIR / name).read_text())
        assert all(k.isascii() for k in keys(doc["payload"]))


def test_fixture_documents_verify_with_the_platform_code(v2):
    k = v2
    lic = licensing.verify((fx.FIXTURE_DIR / "license-v2.jwt").read_text(), keys=licensing.keyring(), now=NOW)
    assert (lic.version, lic.rev, lic.seats, lic.inst, lic.inst_key) == (2, 3, 120, fx.INSTALL_ID, inst_key())
    assert licensing.entitlement(lic) == licensing.Entitlement("edr", 120, "ok")
    cred = licensing.verify_maintenance(
        (fx.FIXTURE_DIR / "maintenance.jwt").read_text(),
        keys=licensing.maintenance_keyring(),
        local=(fx.INSTALL_ID, inst_key()),
        now=NOW,
    )
    assert cred.scope == ("agent-stable", "content-stable") and cred.state(NOW) == "valid"
    pub = ident.b64u(ident.public_raw(k["installation"]))
    for name in ("request.json", "usage.json"):
        doc = json.loads((fx.FIXTURE_DIR / name).read_text())
        assert ident.verify_document(doc, pub) == doc["payload"]
        doc["payload"]["seats_in_use" if name == "request.json" else "seats_end"] += 1  # tampered
        assert ident.verify_document(doc, pub) is None
    # the bundle parses and plans against an installation that has the fixture identity
    with session_scope() as db:
        prepared = license_bundle.plan(db, (fx.FIXTURE_DIR / "bundle.json").read_text(), now=NOW)
    assert prepared.license.rev == 3 and prepared.maintenance is not None


# ------------------------------------------------------------------------------------- license v2 claims


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        ({"ver": 3}, "ver must be 2"),
        ({"iss": "someone"}, "iss"),
        ({"aud": "segark-dist"}, "aud"),
        ({"product": "pipeline"}, "product"),
        ({"rev": None}, "rev"),
        ({"rev": 0}, "rev"),
        ({"seats": -1}, "seats"),
        ({"seats": None}, "seats"),
        ({"grace_days": 46}, "grace_days"),
        ({"grace_days": None}, "grace_days"),
        ({"jti": None}, "jti"),
        ({"nbf": None}, "nbf"),
        ({"inst_key": None}, "come together"),
        ({"inst": None}, "come together"),
        ({"inst": "not-a-uuid"}, "UUID v4"),
        ({"inst": "6f9619ff-8b86-11d3-b4e6-00a0c91e6bf6"}, "UUID v4"),  # a v1 UUID
        ({"inst_key": "short"}, "inst_key"),
    ],
)
def test_license_v2_requires_every_claim_of_the_contract(v2, claims, why):
    with pytest.raises(licensing.LicenseError, match=why) as exc:
        licensing.verify(lic_jws(v2, **claims), keys=licensing.keyring())
    assert exc.value.kind == "invalid"


def test_license_v2_typ_and_key_purposes_are_separate(v2):
    import jwt

    # a license whose header typ is wrong
    bad = jwt.encode(fx.license_claims(inst_key()), v2["license"], algorithm="EdDSA", headers={"kid": fx.LICENSE_KID})
    with pytest.raises(licensing.LicenseError, match="typ"):
        licensing.verify(bad, keys=licensing.keyring(), now=NOW)
    # a maintenance token is never a license, even signed by a trusted license key under a license kid
    tok = jwt.encode(
        fx.maintenance_claims(inst_key()),
        v2["license"],
        algorithm="EdDSA",
        headers={"kid": fx.LICENSE_KID, "typ": "segark-maintenance+jwt"},
    )
    with pytest.raises(licensing.LicenseError, match="not a license"):
        licensing.verify(tok, keys=licensing.keyring(), now=NOW)
    # a license is never a maintenance credential
    with pytest.raises(licensing.LicenseError, match="typ"):
        licensing.verify_maintenance(
            lic_jws(v2), keys=licensing.maintenance_keyring(), local=(fx.INSTALL_ID, inst_key()), now=NOW
        )
    # the keyrings are disjoint: the license key does not open a maintenance token and vice versa
    assert fx.LICENSE_KID not in licensing.maintenance_keyring()
    assert fx.MAINTENANCE_KID not in licensing.keyring()
    with pytest.raises(licensing.LicenseError) as exc:
        licensing.verify(mnt_jws(v2), keys=licensing.keyring())
    assert exc.value.kind in ("invalid", "unknown_kid")


def test_v2_capacity_is_the_signed_seats_exactly_including_zero(v2, fleet):
    t = make_tenant()
    fill(t, 3)
    store(lic_jws(v2, seats=3))
    with session_scope() as db:
        cap = seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now())
        assert (cap.seats, cap.cause, cap.kind) == (3, "ok", "edr")
    store(lic_jws(v2, seats=0))
    with session_scope() as db:
        cap = seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now())
        assert (cap.seats, cap.cause) == (0, "ok")  # a legitimate zero, not "license missing"
        assert seats.admission_state(cap, 3) == "full"
        assert seats.verdict_for(cap, 3, 0) == seats.SEAT_LIMIT


def test_v2_grace_admits_within_the_signed_seats(v2, fleet):
    exp = int((utc_now() - timedelta(days=5)).timestamp())
    store(lic_jws(v2, seats=10, exp=exp, grace_days=15))
    with session_scope() as db:
        cap = seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now())
    assert (cap.state, cap.seats, cap.cause) == ("grace", 10, "ok")


# ----------------------------------------------------------------------------------- bound_elsewhere


def test_a_license_bound_to_another_installation_opens_no_seat_and_leaves_the_fleet_alone(v2, fleet, api, gw):
    t = make_tenant()
    tok = make_enrollment_token(t)
    device = enroll(gw, tok, hostname="enrolled-before", machine_id="m" * 32)
    other = fx.keys()["license"]
    foreign = fx.sign_license(
        other,
        fx.license_claims(
            ident.key_fingerprint(b"\x07" * 32),
            inst="0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64",
            seats=500,
            iat=int(utc_now().timestamp()),
            nbf=int(utc_now().timestamp()),
            exp=int((utc_now() + timedelta(days=300)).timestamp()),
        ),
    )
    store(foreign)
    with session_scope() as db:
        cap = seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now())
    assert (cap.cause, cap.seats) == ("bound_elsewhere", 0)
    # a right install_id with a wrong key fingerprint is bound elsewhere too
    store(lic_jws(v2, inst_key=ident.key_fingerprint(b"\x09" * 32)))
    with session_scope() as db:
        assert seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now()).cause == "bound_elsewhere"
    store(foreign)
    # new enrollments wait ...
    r = post_enroll(gw, make_enrollment_token(t), machine_id="n" * 32)
    assert r.status_code == 409 and code(r) == "license_required"
    # ... the fleet is untouched: refresh, status, policy keep working
    assert gw.post(f"/devices/{device['device_id']}/session", headers=bearer(device), json={}).status_code == 200
    h = platform_admin(api)
    body = api.get("/api/license", headers=h).json()
    assert body["banner"] == "bound_elsewhere" and body["seats"] == 0 and body["attention"] is True
    # and no identity yet reads as bound elsewhere as well (a bound license needs this installation's identity)
    clear_identity()
    store(lic_jws(v2))
    with session_scope() as db:
        assert seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now()).cause == "bound_elsewhere"


def test_importing_a_bound_elsewhere_or_stale_license_replaces_nothing(v2, fleet, api):
    h = platform_admin(api)
    good = lic_jws(v2, rev=5)
    assert api.put("/api/license", headers=h, json={"token": good}).status_code == 200
    r = api.put("/api/license", headers=h, json={"token": lic_jws(v2, rev=4)})
    assert r.status_code == 400 and r.json()["error"]["code"] == "license_stale_revision"
    assert (
        api.put("/api/license", headers=h, json={"token": lic_jws(v2, rev=4)}, params={"dry_run": "true"}).status_code
        == 400
    )
    assert api.put("/api/license", headers=h, json={"token": good}).status_code == 200  # same rev again: fine
    assert api.put("/api/license", headers=h, json={"token": lic_jws(v2, rev=6, seats=77)}).status_code == 200
    body = api.get("/api/license", headers=h).json()
    assert body["seats"] == 77 and body["rev"] == 6 and body["license_version"] == 2
    foreign = lic_jws(v2, inst="0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64", rev=9)
    r = api.put("/api/license", headers=h, json={"token": foreign})
    assert r.status_code == 400 and r.json()["error"]["code"] == "license_bound_elsewhere"
    assert api.get("/api/license", headers=h).json()["seats"] == 77  # the stored license is still the old one
    # the revision is per (sub, inst): another customer id starts its own
    other = lic_jws(v2, sub="cus_other", rev=1)
    assert api.put("/api/license", headers=h, json={"token": other}).status_code == 200


def test_v1_tokens_keep_the_phase_one_rules(v2, fleet, api):
    """No ``ver``: the Phase 1 classification applies unchanged (the full matrix is in test_seats.py)."""
    import time

    import jwt

    from tests.conftest import SUITE_LICENSE_KEY, SUITE_LICENSE_KID

    now = int(time.time())
    tok = jwt.encode(
        {
            "sub": "cus_v1",
            "plan": "edr_free",
            "features": ["linux_agent"],
            "seats": 50,
            "grace_days": 30,
            "iat": now,
            "exp": now + 86400,
        },
        SUITE_LICENSE_KEY,
        algorithm="EdDSA",
        headers={"kid": SUITE_LICENSE_KID},
    )
    store(tok)
    with session_scope() as db:
        cap = seats.capacity(db.get(PlatformLicense, 1), get_settings(), utc_now())
    assert (cap.kind, cap.seats, cap.cause) == ("edr_free", 50, "ok")
    assert licensing.verify(tok, keys=licensing.keyring()).version == 1


# --------------------------------------------------------------------------------------- the identity


def test_the_identity_is_generated_once_and_its_private_key_never_leaves(api, monkeypatch):
    clear_identity()
    h = platform_admin(api)
    first = api.get("/api/license", headers=h).json()["installation"]
    again = api.get("/api/license", headers=h).json()["installation"]
    assert first["ready"] is True and first == again
    uuid.UUID(first["install_id"])
    assert uuid.UUID(first["install_id"]).version == 4
    assert first["fingerprint"] == ident.key_fingerprint(ident.b64u_decode(first["install_pubkey"]))
    with session_scope() as db:
        row = db.get(PlatformLicense, 1)
        sealed = bytes(row.install_key_sealed)
        priv = ident.unseal(sealed, row.install_id)
        raw = priv.private_bytes(*_raw_private_args())
        assert raw not in sealed and raw.hex() not in sealed.hex()  # sealed, not stored in the clear
        assert ident.b64u(ident.public_raw(priv)) == first["install_pubkey"]
    blob = json.dumps([first, api.get("/api/license", headers=h).json()])
    assert raw.hex() not in blob and ident.b64u(raw) not in blob and "sealed" not in blob
    # the sealed key is bound to the secret storage and the install id
    with pytest.raises(ident.IdentityError):
        ident.unseal(sealed, uuid.uuid4())
    monkeypatch.setattr(get_settings(), "mfa_key", "another-key-" + "x" * 40)
    with pytest.raises(ident.IdentityError):
        ident.unseal(sealed, uuid.UUID(first["install_id"]))
    clear_identity()


def test_two_replicas_racing_create_one_identity(monkeypatch):
    clear_identity()
    results: list[str] = []

    def worker() -> None:
        with session_scope() as db:
            results.append(str(ident.ensure(db).install_id))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(results) == 6 and len(set(results)) == 1
    clear_identity()


def test_without_secret_storage_nothing_is_written(monkeypatch):
    clear_identity()
    monkeypatch.setattr(get_settings(), "mfa_key", None)
    with session_scope() as db, pytest.raises(ident.IdentityError, match="OPENEDR_MFA_KEY"):
        ident.ensure(db)
    with session_scope() as db:
        assert ident.current(db) is None


# ------------------------------------------------------------------------------------- offline request


def test_the_offline_request_is_signed_minimal_and_audited(api, fleet):
    clear_identity()
    h = platform_admin(api)
    t = make_tenant()
    fill(t, 4)
    before = last_id()
    r = api.post("/api/license/request", headers=h)
    assert r.status_code == 200, r.text
    doc = r.json()
    payload = doc["payload"]
    assert set(payload) == {
        "v",
        "kind",
        "install_id",
        "install_pubkey",
        "created_at",
        "nonce",
        "platform_version",
        "current_license_jti",
        "seats_in_use",
    }
    assert payload["v"] == 1 and payload["kind"] == "segark-edr-request" and payload["seats_in_use"] == used() == 4
    assert len(ident.b64u_decode(payload["nonce"])) == 16 and payload["created_at"].endswith("Z")
    assert ident.verify_document(doc, payload["install_pubkey"]) == payload
    # no hostname, ip, user or event data anywhere in the document
    text = json.dumps(doc)
    assert "fill-" not in text and "admin" not in text and "127.0.0.1" not in text
    assert "license.request" in audit_actions(before)
    second = api.post("/api/license/request", headers=h).json()["payload"]
    assert second["nonce"] != payload["nonce"] and second["install_id"] == payload["install_id"]
    clear_identity()


def test_request_cli_writes_the_same_document(fleet, tmp_path, capsys):
    from openedr import cli

    clear_identity()
    out = tmp_path / "req.json"
    assert cli.main(["license-request", "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert ident.verify_document(doc, doc["payload"]["install_pubkey"]) == doc["payload"]
    assert doc["payload"]["kind"] == "segark-edr-request"
    clear_identity()


def test_request_needs_license_admin(api):
    tid = make_tenant()
    _, name = make_user(tid, "analyst")
    assert api.post("/api/license/request", headers=auth(login(api, name))).status_code == 403


# ---------------------------------------------------------------------------------------------- bundle


def rogue_maintenance(k) -> str:
    import jwt

    now = utc_now()
    claims = fx.maintenance_claims(
        inst_key(), iat=int(now.timestamp()), exp=int((now + timedelta(days=90)).timestamp())
    )
    return jwt.encode(
        claims,
        ident.Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
        headers={"kid": "segark-maint-rogue", "typ": "segark-maintenance+jwt"},
    )


def bundle_text(
    k, *, license_overrides: dict[str, Any] | None = None, maintenance: str | None = "default", keys=None, **top
):
    doc = {
        "v": 1,
        "kind": "segark-edr-bundle",
        "install_id": fx.INSTALL_ID,
        "issued_at": "2026-11-11T12:00:00Z",
        "license": lic_jws(k, **(license_overrides or {})),
        "maintenance": mnt_jws(k) if maintenance == "default" else maintenance,
        "keys": {fx.MAINTENANCE_KID: fx.pem(k["maintenance"])} if keys is None else keys,
    }
    doc.update(top)
    return json.dumps(doc)


def test_bundle_dry_run_shows_the_diff_and_apply_imports_and_audits(v2, fleet, api, monkeypatch):
    monkeypatch.setattr(get_settings(), "maintenance_public_keys", {})  # the bundle brings the maintenance key
    h = platform_admin(api)
    t = make_tenant()
    fill(t, 30)
    install(lic_jws(v2, seats=50, rev=1))
    before = last_id()
    text = bundle_text(v2, license_overrides={"seats": 200, "rev": 2})
    dry = api.post("/api/license/bundle", headers=h, json={"bundle": text}, params={"dry_run": "true"})
    assert dry.status_code == 200, dry.text
    diff = dry.json()["preview"]
    assert diff["license"]["before"]["seats"] == 50 and diff["license"]["after"]["seats"] == 200
    assert diff["license"]["before"]["rev"] == 1 and diff["license"]["after"]["rev"] == 2
    assert diff["changed"]["seats"] and diff["changed"]["rev"] and diff["changed"]["maintenance_window"]
    assert diff["maintenance"]["after"]["scope"] == ["agent-stable", "content-stable"]
    assert diff["seats_in_use"] == 30 and diff["keys_added"] == [fx.MAINTENANCE_KID]
    assert api.get("/api/license", headers=h).json()["seats"] == 50  # a dry run saved nothing
    assert "license.bundle_import" not in audit_actions(before)
    done = api.post("/api/license/bundle", headers=h, json={"bundle": text})
    assert done.status_code == 200, done.text
    body = api.get("/api/license", headers=h).json()
    assert body["seats"] == 200 and body["rev"] == 2
    assert body["maintenance"]["valid"] is True and body["maintenance"]["scope"] == ["agent-stable", "content-stable"]
    assert "license.bundle_import" in audit_actions(before)
    with session_scope() as db:
        event = db.scalars(
            select(AuditEvent).where(AuditEvent.id > before, AuditEvent.action == "license.bundle_import")
        ).one()
        assert event.detail["rev"] == 2 and event.detail["seats"] == 200 and "eyJ" not in json.dumps(event.detail)


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda k: bundle_text(k, install_id="0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64"), "wrong_installation"),
        (lambda k: bundle_text(k, license_overrides={"rev": 1}), "license_stale_revision"),
        (
            lambda k: bundle_text(k, license_overrides={"inst": "0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64"}),
            "license_bound_elsewhere",
        ),
        (lambda k: bundle_text(k, license_overrides={"ver": 1}), "license_invalid"),
        (lambda k: bundle_text(k, license_overrides={"exp": 1}), "license_expired"),
        (lambda k: bundle_text(k, maintenance=lic_jws(k)), "maintenance_invalid"),
        (
            lambda k: bundle_text(k, maintenance=mnt_jws(k, inst="0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64")),
            "maintenance_bound_elsewhere",
        ),
        (lambda k: bundle_text(k, maintenance=mnt_jws(k, sub="cus_other")), "maintenance_invalid"),
        (lambda k: bundle_text(k, maintenance=mnt_jws(k, scope=["agent-beta"])), "maintenance_invalid"),
        (lambda k: bundle_text(k, maintenance=rogue_maintenance(k)), "maintenance_unknown_kid"),
        (lambda k: "not json", "not_json"),
        (lambda k: json.dumps({"v": 1, "kind": "something-else"}), "not_a_bundle"),
        (lambda k: bundle_text(k, kind="segark-edr-request"), "not_a_bundle"),
    ],
)
def test_a_bad_bundle_is_refused_whole_and_changes_nothing(v2, fleet, api, make, reason):
    h = platform_admin(api)
    install(lic_jws(v2, seats=50, rev=2))
    with session_scope() as db:
        seen = licensing.stored_token(db)
    r = api.post("/api/license/bundle", headers=h, json={"bundle": make(v2)})
    assert r.status_code == 400, r.text
    assert r.json()["error"]["code"] == f"bundle_{reason}", r.text
    with session_scope() as db:
        assert licensing.stored_token(db) == seen
        assert db.get(PlatformLicense, 1).maintenance_token is None


def test_a_bundle_larger_than_the_limit_is_refused():
    with pytest.raises(license_bundle.BundleError) as exc:
        license_bundle.parse(" " * (license_bundle.MAX_BUNDLE_BYTES + 1))
    assert exc.value.code == "too_large"


def test_a_bundle_only_adds_maintenance_keys(v2, fleet, api):
    """A license key arriving in a bundle is NOT trusted (it would let a bundle forge capacity); a maintenance key is
    added; a different key under a trusted kid is ignored."""
    h = platform_admin(api)
    rogue = ident.Ed25519PrivateKey.generate()
    rogue_pem = fx.pem(rogue)
    other_maint = fx.pem(ident.Ed25519PrivateKey.generate())
    text = bundle_text(
        v2,
        keys={
            fx.MAINTENANCE_KID: fx.pem(v2["maintenance"]),
            "segark-maint-next": other_maint,
            "segark-2099-01": rogue_pem,
            fx.LICENSE_KID: rogue_pem,
            "segark-junk": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        },
    )
    diff = api.post("/api/license/bundle", headers=h, json={"bundle": text}, params={"dry_run": "true"}).json()[
        "preview"
    ]
    assert diff["keys_added"] == ["segark-maint-next"]  # the fixture maintenance kid is already trusted: a no-op
    ignored = {k["kid"] for k in diff["keys_ignored"]}
    assert ignored == {"segark-2099-01", fx.LICENSE_KID, "segark-junk"}
    assert api.post("/api/license/bundle", headers=h, json={"bundle": text}).status_code == 200
    with session_scope() as db:
        row = db.get(PlatformLicense, 1)
        assert set(row.trusted_keys) == {"segark-maint-next"}
        assert "segark-2099-01" not in licensing.keyring() and fx.LICENSE_KID in licensing.keyring()
        assert "segark-maint-next" in licensing.maintenance_keyring(get_settings(), row.trusted_keys)


def test_a_maintenance_key_learned_from_a_bundle_verifies_the_next_credential(v2, fleet, api, monkeypatch):
    h = platform_admin(api)
    monkeypatch.setattr(get_settings(), "maintenance_public_keys", {})  # nothing configured: only the bundle brings it
    assert api.put("/api/license/maintenance", headers=h, json={"token": mnt_jws(v2)}).status_code == 400
    assert api.post("/api/license/bundle", headers=h, json={"bundle": bundle_text(v2)}).status_code == 200
    r = api.put("/api/license/maintenance", headers=h, json={"token": mnt_jws(v2, jti="mnt-2")})
    assert r.status_code == 200 and r.json()["maintenance"]["jti"] == "mnt-2"


def test_bundle_cli_prints_the_diff_and_applies_only_on_request(v2, fleet, tmp_path, capsys):
    from openedr import cli

    install(lic_jws(v2, seats=50, rev=1))
    f = tmp_path / "bundle.json"
    f.write_text(bundle_text(v2, license_overrides={"seats": 90, "rev": 2}))
    assert cli.main(["license-bundle", str(f)]) == 0
    assert json.loads(capsys.readouterr().out)["license"]["after"]["seats"] == 90
    with session_scope() as db:
        assert licensing.verify(licensing.stored_token(db), keys=licensing.keyring()).rev == 1
    before = last_id()
    assert cli.main(["license-bundle", str(f), "--apply"]) == 0
    with session_scope() as db:
        assert licensing.verify(licensing.stored_token(db), keys=licensing.keyring()).rev == 2
    assert "license.bundle_import" in audit_actions(before)
    f.write_text("{}")
    assert cli.main(["license-bundle", str(f), "--apply"]) == 1


# ---------------------------------------------------------------------------- maintenance credential


def test_maintenance_credential_is_stored_like_the_license_and_shown_without_the_token(v2, fleet, api):
    h = platform_admin(api)
    tok = mnt_jws(v2)
    dry = api.put("/api/license/maintenance", headers=h, json={"token": tok}, params={"dry_run": "true"})
    assert dry.status_code == 200 and dry.json()["preview"]["scope"] == ["agent-stable", "content-stable"]
    assert api.get("/api/license", headers=h).json()["maintenance"]["present"] is False
    before = last_id()
    seats_before = api.get("/api/license", headers=h).json()["seats"]
    r = api.put("/api/license/maintenance", headers=h, json={"token": tok})
    assert r.status_code == 200, r.text
    m = r.json()["maintenance"]
    assert m["valid"] is True and m["state"] == "valid" and m["days_left"] >= 539 and m["fingerprint"]
    assert tok not in json.dumps(r.json()) and "maintenance_token" not in json.dumps(r.json())
    assert "license.maintenance_install" in audit_actions(before)
    # it grants no seat: the capacity is still what the license says
    assert api.get("/api/license", headers=h).json()["seats"] == seats_before
    older = mnt_jws(
        v2, jti="old", exp=int((utc_now() + timedelta(days=30)).timestamp()), published_until="2026-12-01T00:00:00Z"
    )
    r = api.put("/api/license/maintenance", headers=h, json={"token": older})
    assert r.status_code == 400 and r.json()["error"]["code"] == "maintenance_stale_revision"
    assert api.delete("/api/license/maintenance", headers=h).status_code == 200
    assert api.delete("/api/license/maintenance", headers=h).status_code == 404
    assert api.get("/api/license", headers=h).json()["maintenance"]["present"] is False


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"ver": 2}, "invalid"),
        ({"aud": "segark-edr"}, "invalid"),
        ({"scope": []}, "invalid"),
        ({"scope": ["agent-stable", "agent-beta"]}, "invalid"),
        ({"published_until": "tomorrow"}, "invalid"),
        ({"inst": "0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64"}, "bound_elsewhere"),
        ({"inst_key": "A" * 43}, "bound_elsewhere"),
        ({"exp": 5}, "expired"),
    ],
)
def test_maintenance_credential_claims(v2, fleet, api, overrides, reason):
    h = platform_admin(api)
    r = api.put("/api/license/maintenance", headers=h, json={"token": mnt_jws(v2, **overrides)})
    assert r.status_code == 400 and r.json()["error"]["code"] == f"maintenance_{reason}", r.text


def test_maintenance_credential_with_an_unknown_kid_or_without_identity(v2, fleet, api):
    import jwt

    h = platform_admin(api)
    rogue = jwt.encode(
        fx.maintenance_claims(
            inst_key(), iat=int(utc_now().timestamp()), exp=int((utc_now() + timedelta(days=9)).timestamp())
        ),
        ident.Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
        headers={"kid": "segark-maint-rogue", "typ": "segark-maintenance+jwt"},
    )
    assert (
        api.put("/api/license/maintenance", headers=h, json={"token": rogue}).json()["error"]["code"]
        == "maintenance_unknown_kid"
    )
    clear_identity()
    r = api.put("/api/license/maintenance", headers=h, json={"token": mnt_jws(v2)})
    assert r.json()["error"]["code"] == "maintenance_bound_elsewhere"


# ------------------------------------------------------------------------ import authorization (gap 2)


def _auth() -> licensing.ImportAuth:
    return licensing.import_authorization_now(get_settings())


DIST = "https://dl.segark.test"


@pytest.fixture
def no_env_token(monkeypatch):
    monkeypatch.setattr(get_settings(), "agent_release_index_token", None)


def test_only_an_edr_license_or_a_maintenance_credential_authorizes_imports(v2, fleet, no_env_token):
    import time

    import jwt

    from tests.conftest import SUITE_LICENSE_KEY, SUITE_LICENSE_KID

    def v1(**claims):
        now = int(time.time())
        payload = {"sub": "cus", "iat": now, "exp": now + 86400 * 30, "grace_days": 30, **claims}
        return jwt.encode(payload, SUITE_LICENSE_KEY, algorithm="EdDSA", headers={"kid": SUITE_LICENSE_KID})

    # authorizing
    for tok in (
        v1(plan="edr_free", seats=50, features=["linux_agent"]),
        v1(plan="edr_pro", seats=10),
        v1(plan="openedr-free", features=["linux_agent", "av_content"], seats=50),
        v1(plan="x", product="edr", seats=5),
        lic_jws(v2),
    ):
        store(tok)
        a = _auth()
        assert a.kind == "license" and a.allowed, tok
    # NOT authorizing: a Pipeline token (same signature and keyring), another product, an ambiguous one, a foreign one
    for tok, why in (
        (v1(plan="starter", seats=100), "other_product"),
        (v1(plan="enterprise", features=["mssp"], seats=100), "other_product"),
        (v1(plan="business", product="pipeline", seats=100), "other_product"),
        (v1(plan="starter", features=["linux_agent"], seats=100), "ambiguous"),
        (lic_jws(v2, inst="0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64"), "bound_elsewhere"),
        (lic_jws(v2, exp=int((utc_now() - timedelta(days=90)).timestamp()), grace_days=10), "invalid"),
    ):
        store(tok)
        a = _auth()
        assert not a.allowed and a.reason == why, (why, a)
    store(None)
    assert _auth().reason == "absent"
    # in its signed grace the license still authorizes
    store(lic_jws(v2, exp=int((utc_now() - timedelta(days=3)).timestamp()), grace_days=10))
    assert _auth().kind == "license"
    # an inconsistent clock pauses admission, not the import (as before Phase 2)
    store(lic_jws(v2))
    with session_scope() as db:
        db.execute(
            update(PlatformLicense).where(PlatformLicense.id == 1).values(installed_at=utc_now() + timedelta(days=30))
        )
    assert _auth().kind == "license"
    store(None)  # the future installed_at must not leak into other tests


def test_the_environment_token_serves_third_party_indexes_only(v2, fleet, monkeypatch):
    """Owner's decision 11/2026: the license lives in the database only. OPENEDR_AGENT_RELEASE_INDEX_TOKEN still
    authorizes (and is the bearer of) a third-party index, never a track of the distribution server."""
    s = get_settings()
    generic = "https://anything.example/index.json"
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", generic)
    monkeypatch.setattr(s, "agent_release_content_index_url", f"{DIST}/v1/content-stable/index.json")
    store(None)
    env = secrets.token_urlsafe(40)
    monkeypatch.setattr(s, "agent_release_index_token", env)
    a = _auth()
    assert a.kind == "none" and a.reason == "absent" and a.allowed
    assert a.covers(generic) and a.bearer_for(generic) == env
    for track in ("agent-stable", "agent-beta", "content-stable", "content-beta"):
        url = f"{DIST}/v1/{track}/index.json"
        assert not a.covers(url) and a.bearer_for(url) is None, track
    tok = lic_jws(v2)
    store(tok)
    a = _auth()
    assert a.kind == "license" and a.bearer_for(f"{DIST}/v1/agent-beta/index.json") == tok
    assert a.bearer_for(generic) == env
    # only distribution-server tracks configured: the variable is not even read (nor validated)
    monkeypatch.setattr(s, "agent_release_index_url", f"{DIST}/v1/agent-stable/index.json")
    monkeypatch.setattr(s, "agent_release_index_token", "short")  # would be refused by secret_policy if read
    a = _auth()
    assert a.kind == "license" and a.operator_token is None
    store(None)
    assert not _auth().allowed


def test_the_environment_token_never_stands_in_for_the_maintenance_scope(v2, fleet, api, monkeypatch):
    h = platform_admin(api)
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_github_repo", None)
    monkeypatch.setattr(s, "agent_release_index_url", "https://cdn.example.test/openedr/index.json")
    env = secrets.token_urlsafe(40)
    monkeypatch.setattr(s, "agent_release_index_token", env)
    store(lic_jws(v2, exp=int((utc_now() - timedelta(days=90)).timestamp()), grace_days=10))  # commercial license over
    tok = mnt_jws(v2, jti="m-env")
    assert api.put("/api/license/maintenance", headers=h, json={"token": tok}).status_code == 200
    a = _auth()
    assert a.kind == "maintenance"
    assert a.bearer_for(f"{DIST}/v1/agent-stable/index.json") == tok
    # a beta track is outside the scope: left out, and the operator token is not sent there instead
    assert not a.covers(f"{DIST}/v1/agent-beta/index.json") and a.bearer_for(f"{DIST}/v1/agent-beta/index.json") is None
    assert a.bearer_for("https://cdn.example.test/openedr/index.json") == env  # the third-party index keeps it


def test_a_maintenance_credential_opens_only_the_stable_tracks_of_its_scope(v2, fleet, no_env_token, api):
    h = platform_admin(api)
    store(lic_jws(v2, exp=int((utc_now() - timedelta(days=90)).timestamp()), grace_days=10))  # commercial license over
    assert not _auth().allowed
    tok = mnt_jws(v2)
    assert api.put("/api/license/maintenance", headers=h, json={"token": tok}).status_code == 200
    a = _auth()
    assert a.kind == "maintenance" and a.scope == frozenset({"agent-stable", "content-stable"})
    assert a.bearer_for(f"{DIST}/v1/agent-stable/index.json") == tok
    assert a.bearer_for(f"{DIST}/v1/content-stable/index.json") == tok
    assert a.bearer_for(f"{DIST}/v1/agent-beta/index.json") is None and not a.covers(f"{DIST}/v1/agent-beta/index.json")
    assert a.bearer_for(f"{DIST}/v1/content-beta/index.json") is None
    assert a.bearer_for("https://cdn.example.test/openedr/index.json") is None  # never to a generic index
    # a narrower scope covers fewer tracks
    assert (
        api.put(
            "/api/license/maintenance", headers=h, json={"token": mnt_jws(v2, scope=["content-stable"], jti="m2")}
        ).status_code
        == 200
    )
    a = _auth()
    assert a.bearer_for(f"{DIST}/v1/agent-stable/index.json") is None and a.bearer_for(
        f"{DIST}/v1/content-stable/index.json"
    )
    # past the support window it is over, and the commercial license is not coming back by itself
    later = utc_now() + timedelta(days=600)
    with session_scope() as db:
        cred = licensing.maintenance_state(db.get(PlatformLicense, 1), get_settings(), later)
        assert cred is not None and cred.state(later) == "expired"
        assert not licensing.import_authorization(db, get_settings(), later).allowed


# ------------------------------------------------------------------------------------------- continuity


@pytest.mark.parametrize(
    "scenario",
    [
        "bound_elsewhere",
        "v2_zero_seats",
        "v2_expired_and_maintenance_expired",
        "identity_lost_after_restore",
        "bundle_refused",
        "everything_removed",
        "importer_without_authorization",
    ],
)
def test_phase_two_states_never_touch_an_enrolled_agent(v2, fleet, api, gw, scenario):
    """None of the new states (a license of another installation, zero seats, expired license AND maintenance, a lost
    identity, a refused bundle, an importer with no authorization) revokes a session or blocks refresh, telemetry,
    policy or a signed action of an enrolled agent, and none of them needs the portal or the registry."""
    from tests.test_seats import _continuity_checks, db_states

    t = make_tenant()
    _, admin_name = make_user(t, "admin")
    admin = auth(login(api, admin_name))
    devices = [
        enroll(gw, make_enrollment_token(t), hostname=f"agent-{i}", machine_id=secrets.token_hex(16)) for i in range(3)
    ]
    other = "0b0f6c52-1d0e-4f7b-8a3c-5d2e9f1a7b64"
    long_ago = int((utc_now() - timedelta(days=400)).timestamp())
    if scenario == "bound_elsewhere":
        store(lic_jws(v2, inst=other, seats=500))
    elif scenario == "v2_zero_seats":
        store(lic_jws(v2, seats=0))
    elif scenario == "v2_expired_and_maintenance_expired":
        store(lic_jws(v2, iat=long_ago, nbf=long_ago, exp=long_ago + 86400, grace_days=1))
        expired = mnt_jws(v2, exp=long_ago + 86400, iat=long_ago)
        cred = licensing.verify_maintenance(
            expired,
            keys=licensing.maintenance_keyring(),
            local=(fx.INSTALL_ID, inst_key()),
            accept_expired=True,
        )
        with session_scope() as db:
            licensing.install_maintenance(db, cred, expired)
        assert not licensing.import_authorization_now(get_settings()).allowed
    elif scenario == "identity_lost_after_restore":
        store(lic_jws(v2))
        clear_identity()
    elif scenario == "bundle_refused":
        store(lic_jws(v2, seats=100, rev=5))
        h = platform_admin(api)
        assert api.post("/api/license/bundle", headers=h, json={"bundle": "garbage"}).status_code == 400
    elif scenario == "everything_removed":
        store(None)
    else:
        store(pipeline_like_token())
        assert not licensing.import_authorization_now(get_settings()).allowed
        out = release_sync.run_once(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
        assert out is not None and out["outcome"] == "no_license"
    from fastapi.testclient import TestClient

    from openedr.gateway.app import app as gateway_app

    with TestClient(gateway_app, base_url="https://gateway") as restarted:
        for device in devices:
            _continuity_checks(api, restarted, device, admin)
    with session_scope() as db:
        reasons = set(
            db.scalars(
                select(DeviceSession.revoke_reason).where(
                    DeviceSession.tenant_id == t, DeviceSession.revoked_at.is_not(None)
                )
            )
        )
    assert reasons <= {"rotated"}  # only the rotations of the refreshes above
    assert db_states(t) == {"active": 3}


def pipeline_like_token() -> str:
    import time

    import jwt

    from tests.conftest import SUITE_LICENSE_KEY, SUITE_LICENSE_KID

    now = int(time.time())
    return jwt.encode(
        {"sub": "cus_pipe", "plan": "business", "features": ["mssp"], "seats": 100, "iat": now, "exp": now + 86400},
        SUITE_LICENSE_KEY,
        algorithm="EdDSA",
        headers={"kid": SUITE_LICENSE_KID},
    )


# ---------------------------------------------------------------------------------- rollout (gap 3)


def test_postpone_moves_the_window_and_is_audited(fleet, api):
    h = platform_admin(api)
    with session_scope() as db:
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(seat_cohort="legacy", seat_mode="observe", seat_enforce_from=utc_now() + timedelta(days=10))
        )
    before = last_id()
    r = api.post("/api/license/enforcement/postpone", headers=h, json={"days": 20})
    assert r.status_code == 200, r.text
    e = r.json()["seat"]["enforcement"]
    assert e["mode"] == "observe" and e["cohort"] == "legacy" and e["days_until_enforce"] in (30, 31)
    assert "license.enforcement_postponed" in audit_actions(before)
    with session_scope() as db:
        event = db.scalars(
            select(AuditEvent).where(AuditEvent.id > before, AuditEvent.action == "license.enforcement_postponed")
        ).one()
        assert event.detail["days"] == 20 and event.detail["before"]["mode"] == "observe"
    for days in (0, 61):
        assert api.post("/api/license/enforcement/postpone", headers=h, json={"days": days}).status_code == 400
    for _ in range(3):  # 30 + 60 + 60 > 120 days from now: refused, nothing changes
        r = api.post("/api/license/enforcement/postpone", headers=h, json={"days": 60})
    assert r.status_code == 400
    with session_scope() as db:
        db.execute(
            update(PlatformLicense).where(PlatformLicense.id == 1).values(seat_mode="enforce", seat_enforce_from=None)
        )
    r = api.post("/api/license/enforcement/postpone", headers=h, json={"days": 7})  # back to observing, with a date
    assert r.status_code == 200 and r.json()["seat"]["enforcement"]["mode"] == "observe"
    tid = make_tenant()
    _, name = make_user(tid, "analyst")
    assert (
        api.post("/api/license/enforcement/postpone", headers=auth(login(api, name)), json={"days": 5}).status_code
        == 403
    )


def test_migration_0047_gives_the_legacy_cohort_a_window_and_new_installations_enforce():
    import os

    from alembic import command
    from sqlalchemy import create_engine, text

    from openedr.cli import _alembic
    from openedr.db import _session_factory, get_engine
    from tests.conftest import _OWNER_URL

    t = make_tenant()
    fill(t, 3)
    app_url = os.environ["OPENEDR_DATABASE_URL"]
    os.environ["OPENEDR_DATABASE_URL"] = _OWNER_URL
    get_settings.cache_clear()
    cfg = _alembic()
    owner = create_engine(_OWNER_URL)
    try:
        with owner.connect() as c:
            states = dict(c.execute(text("SELECT state, count(*) FROM device GROUP BY state")).all())
        command.downgrade(cfg, "0046")
        with owner.connect() as c:
            cols = {
                r[0]
                for r in c.execute(
                    text("SELECT column_name FROM information_schema.columns WHERE table_name='platform_license'")
                )
            }
            assert not {"install_id", "maintenance_token", "usage_seq", "trusted_keys"} & cols
            assert c.execute(text("SELECT to_regclass('usage_report')")).scalar() is None
            assert c.execute(text("SELECT to_regclass('license_revision')")).scalar() is None
            default = c.execute(
                text(
                    "SELECT column_default FROM information_schema.columns "
                    "WHERE table_name='platform_license' AND column_name='seat_mode'"
                )
            ).scalar()
            assert default == "'observe'::character varying"

        def as_0046_left_it(cohort: str, enforce_from: str) -> None:
            sql = f"UPDATE platform_license SET seat_cohort='{cohort}', seat_mode='observe', "  # noqa: S608
            with owner.begin() as conn:
                conn.execute(text(sql + f"seat_enforce_from={enforce_from} WHERE id=1"))

        as_0046_left_it("legacy", "NULL")  # devices existed at 0046 and nobody scheduled anything
        command.upgrade(cfg, "0047")
        with owner.connect() as c:
            row = c.execute(
                text("SELECT seat_mode, seat_cohort, seat_enforce_from, now() AS n FROM platform_license WHERE id=1")
            ).one()
            assert row.seat_mode == "observe" and row.seat_cohort == "legacy"
            days = (row.seat_enforce_from - row.n).total_seconds() / 86400
            assert 29.9 < days < 30.1
            assert dict(c.execute(text("SELECT state, count(*) FROM device GROUP BY state")).all()) == states
        # a date an administrator already set is kept; a new-cohort installation is switched to enforce
        command.downgrade(cfg, "0046")
        as_0046_left_it("legacy", "now() + interval '5 days'")
        command.upgrade(cfg, "0047")
        with owner.connect() as c:
            row = c.execute(text("SELECT seat_enforce_from, now() AS n FROM platform_license WHERE id=1")).one()
            assert 4.9 < (row.seat_enforce_from - row.n).total_seconds() / 86400 < 5.1
        command.downgrade(cfg, "0046")
        as_0046_left_it("new", "NULL")
        command.upgrade(cfg, "head")
        with owner.connect() as c:
            row = c.execute(
                text("SELECT seat_mode, seat_cohort, seat_enforce_from FROM platform_license WHERE id=1")
            ).one()
            assert (row.seat_mode, row.seat_cohort, row.seat_enforce_from) == ("enforce", "new", None)
    finally:
        owner.dispose()
        os.environ["OPENEDR_DATABASE_URL"] = app_url
        get_settings.cache_clear()
        get_engine.cache_clear()
        _session_factory.cache_clear()


# ------------------------------------------------------------------------------------------- metrics


def test_pg_decision_counters_are_exposed_by_both_metrics_endpoints_without_identities(fleet, api, gw):
    t = make_tenant()
    fill(t, 50)
    tok = make_enrollment_token(t)
    r = post_enroll(gw, tok, hostname="secret-hostname-xyz", machine_id="deadbeef" * 4)
    assert r.status_code == 409
    for client in (api, gw):
        text = client.get("/metrics").text
        assert 'openedr_seat_decisions_pg_total{decision="refused"} 1.0' in text, text
        assert 'openedr_seat_decisions_pg_total{decision="would_refuse"} 0.0' in text
        assert "openedr_seat_used 50.0" in text and "openedr_seat_capacity 50.0" in text
        assert "openedr_seat_enforcing 1.0" in text
        seat_lines = "\n".join(line for line in text.splitlines() if "openedr_seat" in line)
        for secret in ("secret-hostname-xyz", "deadbeef", str(t), tok, "127.0.0.1"):
            assert secret not in seat_lines
    # the counter is the database's: a second refusal moves it, whichever process answers
    post_enroll(gw, tok, hostname="h2")
    assert 'openedr_seat_decisions_pg_total{decision="refused"} 2.0' in api.get("/metrics").text


# --------------------------------------------------------------------------- level 0: no network I/O


@pytest.fixture
def no_network(monkeypatch):
    """Any attempt to open a socket or use the real HTTP transports fails the test. (In-process ASGI test clients
    use neither; the database driver speaks through libpq, not Python sockets.)"""
    attempts: list[str] = []

    def blocked(name: str):
        def fail(*args: Any, **kwargs: Any) -> Any:
            attempts.append(name)
            raise AssertionError(f"network I/O attempted: {name}")

        return fail

    monkeypatch.setattr(socket.socket, "connect", blocked("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", blocked("socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", blocked("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", blocked("socket.getaddrinfo"))
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", blocked("httpx.HTTPTransport"))
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", blocked("httpx.AsyncHTTPTransport"))
    yield attempts
    assert attempts == []


def test_the_offline_paths_perform_no_network_io(v2, fleet, api, no_network, tmp_path):
    """Identity, request, bundle (dry run and import), maintenance, usage report (preview and generation) and the
    air-gap release import (tests/test_airgap.py) never touch the network; the guard above fails on any attempt."""
    h = platform_admin(api)
    install(lic_jws(v2, seats=50, rev=1))
    assert api.get("/api/license", headers=h).status_code == 200
    assert api.post("/api/license/request", headers=h).status_code == 200
    text = bundle_text(v2, license_overrides={"rev": 2})
    assert (
        api.post("/api/license/bundle", headers=h, json={"bundle": text}, params={"dry_run": "true"}).status_code == 200
    )
    assert api.post("/api/license/bundle", headers=h, json={"bundle": text}).status_code == 200
    assert api.put("/api/license/maintenance", headers=h, json={"token": mnt_jws(v2, jti="m3")}).status_code == 200
    assert api.post("/api/license/usage-report/preview", headers=h, json={}).status_code == 200
    assert api.post("/api/license/usage-report", headers=h, json={}).status_code == 200
    assert api.get("/api/license/usage-reports", headers=h).status_code == 200
    assert licensing.import_authorization_now(get_settings()).allowed
    # a real network would be needed by run_once; with the guard on it must fail rather than silently connect
    with pytest.raises(AssertionError, match="network I/O"):
        httpx.Client().get("https://example.invalid/")
    no_network.clear()
