"""Real DB/RBAC/MFA and compiler compatibility for the post-install Windows denylist."""

import hashlib
import json
import os
import subprocess
import time
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError

from openedr import revocation_authz
from openedr.db import session_scope
from openedr.models import AuditEvent, Device, DevicePolicy, PolicyChunk, VendorKeyRevocation
from openedr.policy.compiler import compile_device
from openedr.settings import get_settings
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_tls_maintenance import _code, _with_totp

URL = "/api/updates/vendor-revocations"
FP = "a" * 64
AUTHZ_SEED = "5a" * 32
AUTHZ_PUBLIC = revocation_authz.public_key_hex(AUTHZ_SEED)


@pytest.fixture(autouse=True)
def authz_key(monkeypatch):
    """The API's revocation authorization key (OPENEDR_REVOCATION_AUTHZ_KEY). The fresh settings keep the suite
    license's public key (conftest ``_licensed``): without it every enrollment is refused when the file runs alone."""
    license_keys = get_settings().license_public_keys
    monkeypatch.setenv("OPENEDR_REVOCATION_AUTHZ_KEY", AUTHZ_SEED)
    get_settings.cache_clear()
    monkeypatch.setattr(get_settings(), "license_public_keys", license_keys)
    yield
    get_settings.cache_clear()


def person(api, tenant, role="admin", mfa=True):
    uid, name = make_user(tenant, role)
    token = login(api, name)
    if mfa:
        _with_totp(uid)
    return uid, token


def body(**overrides):
    # FP is not a release key of this platform: the operator confirms it is a root pinned in the agent build.
    return {
        "fingerprint": FP,
        "reason": "compromised vendor root, incident 42",
        "mfa_code": _code(),
        "acknowledge": ["unknown_key"],
        **overrides,
    }


def device(gw, tenant, os, kinds):
    enrolled = enroll(gw, make_enrollment_token(tenant), os=os, hostname=f"test-{uuid.uuid4().hex[:10]}")
    did = uuid.UUID(enrolled["device_id"])
    with session_scope() as db:
        row = db.get(Device, did)
        row.status_snapshot = {"policy": {"chunkKinds": kinds}}
        compile_device(db, row)
    return did


def test_revocation_is_tenant_scoped_audited_idempotent_and_only_for_capable_windows(api, gw):
    tenant = make_tenant()
    uid, token = person(api, tenant)
    other = make_tenant()
    _, other_token = person(api, other)
    capable = device(gw, tenant, "windows", "vendor_revocations")
    old = device(gw, tenant, "windows", "allowlists")
    linux = device(gw, tenant, "linux", "vendor_revocations")
    foreign = device(gw, other, "windows", "vendor_revocations")
    # One code for the request and its replay: a fresh _code() after a 30 s step boundary is a NEW, valid code
    # (not a replay), which made this test flaky on slow runners.
    code = _code()
    response = api.post(URL, headers=auth(token), json=body(mfa_code=code))
    assert response.status_code == 200, response.text
    assert response.json()["created"] and response.json()["policies_queued"] == 1
    assert api.get(URL, headers=auth(other_token)).json()["items"] == []
    with session_scope() as db:
        row = db.get(DevicePolicy, capable)
        chunk = next(c for c in row.chunks if c["kind"] == "vendor_revocations")
        assert json.loads(db.get(PolicyChunk, chunk["sha256"]).content) == {"schema": 1, "revoked_key_sha256": [FP]}
        assert row.status == "pending", "compiler never fabricates a signer/device acknowledgement"
        for did in (old, linux):
            row = db.get(DevicePolicy, did)
            assert row is None or not any(c["kind"] == "vendor_revocations" for c in row.chunks)
        row = db.get(DevicePolicy, foreign)
        foreign_chunk = next(c for c in row.chunks if c["kind"] == "vendor_revocations")
        assert json.loads(db.get(PolicyChunk, foreign_chunk["sha256"]).content)["revoked_key_sha256"] == []
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == "vendor_key.revoke")
        ).all()
        assert len(events) == 1 and events[0].detail["policies_queued"] == 1
    # Replay of the MFA step is refused, even for an idempotent operation.
    assert api.post(URL, headers=auth(token), json=body(mfa_code=code)).status_code == 403
    _with_totp(uid)
    retry = api.post(URL, headers=auth(token), json=body(reason="a later retry must retain original reason"))
    assert retry.status_code == 200 and not retry.json()["created"]
    assert retry.json()["reason"] == response.json()["reason"]
    assert retry.json()["id"] == response.json()["id"]
    assert api.delete(f"{URL}/{FP}", headers=auth(token)).status_code in (404, 405)
    # Least-privileged API credentials cannot turn append-only into un-revoke via SQL either.
    with pytest.raises(ProgrammingError), session_scope() as db:
        db.execute(text("DELETE FROM vendor_key_revocation WHERE tenant_id = :t"), {"t": tenant})


def test_requires_admin_fresh_mfa_and_strict_bounded_input(api):
    tenant = make_tenant()
    assert api.get(URL).status_code == 401
    for role in ("viewer", "analyst", "responder"):
        _, token = person(api, tenant, role, mfa=False)
        assert api.get(URL, headers=auth(token)).status_code == 403
        assert api.post(URL, headers=auth(token), json=body()).status_code == 403
    uid, token = person(api, tenant, mfa=False)
    assert api.post(URL, headers=auth(token), json=body()).status_code == 403
    _with_totp(uid)
    for invalid in (
        body(fingerprint="A" * 64),
        body(fingerprint="0" * 63),
        body(keys=[]),
        body(reason="   spaces   "),
        body(reason="bad\x00reason"),
        body(reason="looks benign ‮desrever"),  # a direction override reads differently in the audit
        body(acknowledge=["everything"]),
    ):
        assert api.post(URL, headers=auth(token), json=invalid).status_code == 400
    assert api.post(URL, headers=auth(token), json=body(mfa_code="000000")).status_code == 403
    with session_scope() as db:
        assert not db.scalars(select(VendorKeyRevocation).where(VendorKeyRevocation.tenant_id == tenant)).all()


def test_cumulative_limit_refuses_instead_of_truncating_or_restoring_trust(api):
    tenant = make_tenant()
    _, token = person(api, tenant)
    with session_scope() as db:
        user = uuid.UUID(api.get("/api/auth/me", headers=auth(token)).json()["id"])
        db.add_all(
            [
                VendorKeyRevocation(
                    tenant_id=tenant, fingerprint=f"{n:064x}", reason="retired supplier root", created_by=user
                )
                for n in range(256)
            ]
        )
    response = api.post(URL, headers=auth(token), json=body())
    assert response.status_code == 409 and response.json()["error"]["code"] == "revocation_limit"
    assert len(api.get(URL, headers=auth(token)).json()["items"]) == 256


def test_each_revocation_carries_the_apis_authorization_and_a_repeat_is_audited(api, gw):
    tenant = make_tenant()
    uid, token = person(api, tenant)
    response = api.post(URL, headers=auth(token), json=body())
    assert response.status_code == 200, response.text
    assert response.json()["authorized"] is True
    with session_scope() as db:
        row = db.scalar(select(VendorKeyRevocation).where(VendorKeyRevocation.tenant_id == tenant))
        assert revocation_authz.verify([AUTHZ_PUBLIC], row.authz_signature, tenant, FP, row.id, uid)
        # Bound to the tenant, the row and the requester.
        assert not revocation_authz.verify([AUTHZ_PUBLIC], row.authz_signature, make_tenant(), FP, row.id, uid)
        assert not revocation_authz.verify([AUTHZ_PUBLIC], row.authz_signature, tenant, FP, uuid.uuid4(), uid)
        assert not revocation_authz.verify([AUTHZ_PUBLIC], row.authz_signature, tenant, FP, row.id, uuid.uuid4())
        event = db.scalar(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == "vendor_key.revoke")
        )
        assert event.detail["acknowledged"] == ["unknown_key"]
    _with_totp(uid)
    assert api.post(URL, headers=auth(token), json=body()).json()["created"] is False
    with session_scope() as db:
        repeats = db.scalars(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == "vendor_key.revoke.repeat")
        ).all()
        assert len(repeats) == 1, "the fresh MFA a retry consumes is audited too"


def test_without_the_authorization_key_nothing_is_revoked_and_the_mfa_code_is_kept(api, monkeypatch):
    tenant = make_tenant()
    _, token = person(api, tenant)
    code = _code()
    monkeypatch.delenv("OPENEDR_REVOCATION_AUTHZ_KEY")
    get_settings.cache_clear()
    refused = api.post(URL, headers=auth(token), json=body(mfa_code=code))
    assert refused.status_code == 503 and refused.json()["error"]["code"] == "revocation_authorization_unavailable"
    monkeypatch.setenv("OPENEDR_REVOCATION_AUTHZ_KEY", AUTHZ_SEED)
    get_settings.cache_clear()
    # The same code still works: the refusal happened before the MFA step.
    assert api.post(URL, headers=auth(token), json=body(mfa_code=code)).status_code == 200


def test_an_unknown_key_or_the_last_known_root_needs_explicit_consent(api, monkeypatch):
    from openedr import platform_keys

    roots = [revocation_authz.public_key_hex("01" * 32), revocation_authz.public_key_hex("02" * 32)]
    monkeypatch.setenv("OPENEDR_AGENT_RELEASE_PUBLIC_KEYS", ",".join(roots))
    get_settings.cache_clear()
    first, last = (platform_keys.fingerprint(k) for k in roots)
    tenant = make_tenant()
    uid, token = person(api, tenant)
    unknown = api.post(URL, headers=auth(token), json=body(acknowledge=[]))
    assert unknown.status_code == 409 and unknown.json()["error"]["code"] == "unknown_key"
    assert api.post(URL, headers=auth(token), json=body(fingerprint=first, acknowledge=[])).status_code == 200
    _with_totp(uid)
    blocked = api.post(URL, headers=auth(token), json=body(fingerprint=last, acknowledge=[]))
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "last_known_root"
    assert "automatic updates stop" in blocked.json()["error"]["message"]
    ok = api.post(URL, headers=auth(token), json=body(fingerprint=last, acknowledge=["last_known_root"]))
    assert ok.status_code == 200 and ok.json()["created"]


@pytest.fixture
def as_owner(monkeypatch):
    """Runs the block with the owner database role (the application role cannot UPDATE revocations)."""
    import contextlib

    from openedr.db import _session_factory, get_engine
    from tests.conftest import _OWNER_URL

    def reset() -> None:
        get_settings.cache_clear()
        get_engine.cache_clear()
        _session_factory.cache_clear()

    @contextlib.contextmanager
    def block():
        app_url = get_settings().database_url
        monkeypatch.setenv("OPENEDR_DATABASE_URL", _OWNER_URL)
        reset()
        try:
            yield
        finally:
            monkeypatch.setenv("OPENEDR_DATABASE_URL", app_url)
            reset()

    return block


def _revocation(tenant: uuid.UUID, uid: uuid.UUID, fingerprint: str, signature: str | None = None) -> uuid.UUID:
    """A row written straight into the database (what a SQL injection with the application role can do)."""
    with session_scope() as db:
        row = VendorKeyRevocation(
            tenant_id=tenant, fingerprint=fingerprint, reason="written past the api", created_by=uid
        )
        row.authz_signature = signature
        db.add(row)
        db.flush()
        return row.id


def test_the_operator_authorizes_only_named_legacy_revocations(api, as_owner, capsys):
    """Rows from before migration 0029 are signed one by one (--id); a row written past the API afterwards is
    flagged and never signed by the command, and naming it signs nothing at all."""
    from openedr import cli

    tenant = make_tenant()
    uid, token = person(api, tenant)
    legacy = _revocation(tenant, uid, FP)
    unexpected = _revocation(tenant, uid, "b" * 64)
    with as_owner(), session_scope() as db:
        db.execute(text("INSERT INTO vendor_revocation_legacy (id) VALUES (:id)"), {"id": legacy})
    assert [i["authorized"] for i in api.get(URL, headers=auth(token)).json()["items"]] == [False, False]
    with as_owner():
        assert cli.main(["authorize-vendor-revocations", "--tenant-id", str(tenant)]) == 0
        listed = capsys.readouterr().out
        assert f"id={legacy} [legacy (before 0029)]" in listed
        assert f"id={unexpected} [UNEXPECTED: written past the API, never authorize it]" in listed
        assert "2 revocation(s) without a valid authorization (1 unexpected)" in listed
        both = ["--id", str(legacy), "--id", str(unexpected)]
        assert cli.main(["authorize-vendor-revocations", "--tenant-id", str(tenant), *both]) == 2
        assert f"refused (not a pending row from before 0029): {unexpected}" in capsys.readouterr().err
        with session_scope() as db:
            assert all(
                r.authz_signature is None
                for r in db.scalars(select(VendorKeyRevocation).where(VendorKeyRevocation.tenant_id == tenant))
            )
        assert cli.main(["authorize-vendor-revocations", "--tenant-id", str(tenant), "--id", str(legacy)]) == 0
        assert "1 revocation(s) authorized" in capsys.readouterr().out
    with session_scope() as db:
        row = db.get(VendorKeyRevocation, legacy)
        assert revocation_authz.verify([AUTHZ_PUBLIC], row.authz_signature, tenant, FP, row.id, uid)
        assert db.get(VendorKeyRevocation, unexpected).authz_signature is None
        event = db.scalar(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == "vendor_key.revoke.authorize")
        )
        assert event.actor_id.startswith("cli:") and event.detail == {"revocation_id": str(legacy), "mode": "legacy"}
    assert [i["authorized"] for i in api.get(URL, headers=auth(token)).json()["items"]] == [True, False]


def test_key_rotation_re_signs_only_what_the_old_key_authorized(api, as_owner, monkeypatch, capsys):
    from openedr import cli

    tenant = make_tenant()
    uid, _ = person(api, tenant)
    old_seed = "6b" * 32
    signed = uuid.uuid4()
    with session_scope() as db:
        db.add(
            VendorKeyRevocation(
                id=signed,
                tenant_id=tenant,
                fingerprint=FP,
                reason="authorized by the previous key",
                created_by=uid,
                authz_signature=revocation_authz.sign(old_seed, tenant, FP, signed, uid),
            )
        )
    forged = _revocation(tenant, uid, "b" * 64, signature="0" * 128)
    old_public = revocation_authz.public_key_hex(old_seed)
    with as_owner():
        assert cli.main(["authorize-vendor-revocations", "--tenant-id", str(tenant), "--rotate-from", old_public]) == 0
        out = capsys.readouterr().out
        assert f"id={signed} [rotate]" in out and "1 revocation(s) authorized" in out
    with session_scope() as db:
        row = db.get(VendorKeyRevocation, signed)
        assert revocation_authz.verify([AUTHZ_PUBLIC], row.authz_signature, tenant, FP, signed, uid)
        assert db.get(VendorKeyRevocation, forged).authz_signature == "0" * 128


def test_a_device_never_changes_tenant(api, gw):
    """The signer checks revocations against the device's tenant: moving a device into a tenant holding an
    authorized revocation (or deleting it and reinserting its id there) is refused by the database."""
    from sqlalchemy.exc import IntegrityError

    tenant, other = make_tenant(), make_tenant()
    did = device(gw, tenant, "windows", "vendor_revocations")
    with pytest.raises(IntegrityError, match="never changes tenant"), session_scope() as db:
        db.execute(text("UPDATE device SET tenant_id = :t WHERE id = :d"), {"t": other, "d": did})
    with pytest.raises(IntegrityError, match="bound to another tenant"), session_scope() as db:
        db.execute(text("CREATE TEMP TABLE moved ON COMMIT DROP AS SELECT * FROM device WHERE id = :d"), {"d": did})
        db.execute(text("UPDATE moved SET tenant_id = :t"), {"t": other})
        db.execute(text("DELETE FROM device_policy WHERE device_id = :d"), {"d": did})
        db.execute(text("DELETE FROM device WHERE id = :d"), {"d": did})
        db.execute(text("INSERT INTO device SELECT * FROM moved"))
    # The application role can neither rewrite the binding nor the list of legacy revocations.
    for sql in (
        "UPDATE device_tenant_binding SET tenant_id = gen_random_uuid()",
        "DELETE FROM device_tenant_binding",
        "INSERT INTO vendor_revocation_legacy (id) SELECT id FROM vendor_key_revocation LIMIT 1",
    ):
        with pytest.raises(ProgrammingError, match="permission denied"), session_scope() as db:
            db.execute(text(sql))


def test_the_authorization_seed_never_shows_in_the_settings():
    settings = get_settings()
    assert settings.revocation_authz_secret() == AUTHZ_SEED
    assert AUTHZ_SEED not in repr(settings) and AUTHZ_SEED not in str(settings.model_dump())


def test_downgrade_below_0029_refuses_to_discard_authorizations(scratch):  # noqa: F811
    from alembic import command
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from openedr.cli import _alembic
    from openedr.models import Tenant, User

    cfg = _alembic()
    command.upgrade(cfg, "head")
    engine = create_engine(scratch)
    with Session(engine) as db, db.begin():
        tenant = Tenant(slug="t-downgrade", name="downgrade")
        db.add(tenant)
        db.flush()
        user = User(tenant_id=tenant.id, username="u-downgrade", role="admin", password_hash="x")
        db.add(user)
        db.flush()
        row_id = uuid.uuid4()
        db.add(
            VendorKeyRevocation(
                id=row_id,
                tenant_id=tenant.id,
                fingerprint=FP,
                reason="signed by the api",
                created_by=user.id,
                authz_signature=revocation_authz.sign(AUTHZ_SEED, tenant.id, FP, row_id, user.id),
            )
        )
    engine.dispose()
    with pytest.raises(RuntimeError, match="authorization\\(s\\) would be lost"):
        command.downgrade(cfg, "0028")


from tests.test_policy_migration import scratch  # noqa: E402, F401
from tests.test_windows_agent import needs_signer, real_signer  # noqa: E402, F401


def _sign_until_settled(env: dict[str, str], device_id: uuid.UUID, timeout_s: float = 60.0) -> None:
    """Runs the signer until this device's manifest leaves `pending`: one pass handles at most 100 manifests, and
    the full suite leaves many other tenants' manifests pending. One long-lived process, as in production: it
    remembers the manifests it deferred (revoked devices), while each `--once` would pick the same 100 again."""
    signer = subprocess.Popen(
        [os.environ["OPENEDR_SIGNER_BIN"], "run"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with session_scope() as db:
                if db.get(DevicePolicy, device_id).status != "pending":
                    return
            time.sleep(0.2)
    finally:
        signer.terminate()
        signer.wait(30)


@pytest.fixture
def keyrings_tmp(monkeypatch, tmp_path):
    """Where the real signer exports its keyrings (instead of /var/lib/openedr/keyrings)."""
    keyrings = tmp_path / "keyrings"
    keyrings.mkdir()
    monkeypatch.setattr(get_settings(), "keyrings_dir", str(keyrings))
    return keyrings


@needs_signer
def test_revoked_devices_ahead_in_the_queue_do_not_hold_the_signer(api, gw, keyrings_tmp, real_signer):  # noqa: F811
    """More pending manifests of revoked devices than one pass handles, all older than the live one."""
    env, _ = real_signer
    tenant = make_tenant()
    live = device(gw, tenant, "windows", "vendor_revocations")
    with session_scope() as db:
        old = db.get(DevicePolicy, live)
        for n in range(120):
            gone = Device(tenant_id=tenant, hostname=f"revoked-{n}", os="windows", state="revoked")
            db.add(gone)
            db.flush()
            db.add(
                DevicePolicy(
                    device_id=gone.id,
                    tenant_id=tenant,
                    status="pending",
                    chunks=old.chunks,
                    desired_hash=old.desired_hash,
                    requested_at=old.requested_at - timedelta(days=1),
                )
            )
    _sign_until_settled(env, live)
    with session_scope() as db:
        assert (db.get(DevicePolicy, live).status, db.get(DevicePolicy, live).error) == ("signed", None)


@needs_signer
def test_the_real_signer_delivers_only_authorized_revocations(api, gw, keyrings_tmp, real_signer):  # noqa: F811
    """End to end with the signer binary: an API revocation is signed into the manifest; a row inserted past the
    API is left out by the compiler (the tenant's policy keeps flowing); a chunk forged past the compiler (what a
    SQL injection with the application role could write) fails the device's policy at the signer."""
    from openedr.policy.compiler import canonical_bytes

    env, _ = real_signer
    env = {**env, "OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS": AUTHZ_PUBLIC}
    tenant = make_tenant()
    uid, token = person(api, tenant)
    capable = device(gw, tenant, "windows", "vendor_revocations")
    assert api.post(URL, headers=auth(token), json=body()).status_code == 200
    _sign_until_settled(env, capable)
    with session_scope() as db:
        row = db.get(DevicePolicy, capable)
        assert (row.status, row.error) == ("signed", None), row.error

    def shipped() -> list[str]:
        with session_scope() as db:
            ref = next(c for c in db.get(DevicePolicy, capable).chunks if c["kind"] == "vendor_revocations")
            return json.loads(db.get(PolicyChunk, ref["sha256"]).content)["revoked_key_sha256"]

    _revocation(tenant, uid, "b" * 64)
    with session_scope() as db:
        compile_device(db, db.get(Device, capable))
    _sign_until_settled(env, capable)
    with session_scope() as db:
        assert (db.get(DevicePolicy, capable).status, db.get(DevicePolicy, capable).error) == ("signed", None)
    assert shipped() == [FP]

    blob = canonical_bytes({"schema": 1, "revoked_key_sha256": [FP, "b" * 64]})
    digest = hashlib.sha256(blob).hexdigest()
    with session_scope() as db:
        db.execute(
            text(
                "INSERT INTO policy_chunk (sha256, kind, size, content, created_at) "
                "VALUES (:h, 'vendor_revocations', :n, :c, now()) "
                "ON CONFLICT DO NOTHING"
            ),
            {"h": digest, "n": len(blob), "c": blob},
        )
        policy = db.get(DevicePolicy, capable)
        chunks = [
            {**c, "sha256": digest, "size": len(blob)} if c["kind"] == "vendor_revocations" else c
            for c in policy.chunks
        ]
        policy.chunks = chunks
        policy.desired_hash = hashlib.sha256(canonical_bytes({"chunks": chunks})).hexdigest()
        policy.status = "pending"
    _sign_until_settled(env, capable)
    with session_scope() as db:
        row = db.get(DevicePolicy, capable)
        assert row.status == "failed" and "b" * 64 in row.error and "no valid authorization" in row.error, row.error

    # Without the public key the signer refuses any revocation at all.
    other = make_tenant()
    _, other_token = person(api, other)
    dev = device(gw, other, "windows", "vendor_revocations")
    assert api.post(URL, headers=auth(other_token), json=body()).status_code == 200
    _sign_until_settled({k: v for k, v in env.items() if k != "OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS"}, dev)
    with session_scope() as db:
        row = db.get(DevicePolicy, dev)
        assert row.status == "failed" and "OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS" in row.error, row.error
