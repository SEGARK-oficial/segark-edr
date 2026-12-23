"""Test harness: real PostgreSQL and ClickHouse (tests/services.sh), fresh schema per run.

No mocks for the stores: durability and idempotency are asserted against the real engines.
"""

import json
import os
import tempfile
import uuid
import zlib
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

_ENV = Path(__file__).with_name("test.env")
for _line in _ENV.read_text().splitlines():
    if _line.strip() and not _line.startswith("#"):
        _k, _v = _line.split("=", 1)
        os.environ.setdefault(_k, _v)

from openedr.secret_policy import generate_secret  # noqa: E402

# Safety (N-13): this harness drops schemas. Refuse anything that is not a throwaway test database.
_OWNER_URL = os.environ["OPENEDR_DATABASE_URL"]
if os.environ.get("OPENEDR_ENVIRONMENT") != "test" or "_test" not in _OWNER_URL.rsplit("/", 1)[-1]:
    raise SystemExit("refusing to run: OPENEDR_ENVIRONMENT must be 'test' and the database name must contain '_test'")
if "_test" not in os.environ.get("OPENEDR_CLICKHOUSE_DATABASE", ""):
    raise SystemExit("refusing to run: OPENEDR_CLICKHOUSE_DATABASE must contain '_test'")
# The application runs as the least-privileged role, exactly like in production (N-05).
APP_DB_PASSWORD = "test-only-app-role-password-" + "x" * 8
os.environ["OPENEDR_DATABASE_URL"] = _OWNER_URL.replace(
    "://openedr:test-only-pg-password@", f"://openedr_app:{APP_DB_PASSWORD}@", 1
)
os.environ.setdefault("OPENEDR_CONSOLE_JWT_SECRET", generate_secret(64))
os.environ.setdefault("OPENEDR_MFA_KEY", generate_secret(48))
# The suite exercises tenant isolation, so it runs the (experimental) multi-tenant mode.
os.environ.setdefault("OPENEDR_MULTI_TENANT", "true")
os.environ.setdefault("OPENEDR_PACKAGE_DIR", tempfile.mkdtemp(prefix="openedr-packages-"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from openedr import clickhouse  # noqa: E402
from openedr.api.app import app as api_app  # noqa: E402
from openedr.api.security import hash_password  # noqa: E402
from openedr.cli import _alembic  # noqa: E402
from openedr.credentials import hash_credential, new_credential  # noqa: E402
from openedr.db import _session_factory, get_engine, session_scope  # noqa: E402
from openedr.gateway.app import app as gateway_app  # noqa: E402
from openedr.models import EnrollmentToken, Tenant, User  # noqa: E402
from openedr.settings import get_settings  # noqa: E402
from openedr.timeutil import utc_now  # noqa: E402

PASSWORD = "Correct-Horse-9-Battery"


@pytest.fixture(scope="session", autouse=True)
def _schema() -> Iterator[None]:
    from alembic import command
    from sqlalchemy import create_engine

    owner = create_engine(_OWNER_URL)
    with owner.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    cfg = _alembic()
    os.environ["OPENEDR_DATABASE_URL"], app_url = _OWNER_URL, os.environ["OPENEDR_DATABASE_URL"]
    get_settings.cache_clear()
    command.upgrade(cfg, "head")
    with owner.begin() as conn:
        conn.execute(text(f"ALTER ROLE openedr_app LOGIN PASSWORD '{APP_DB_PASSWORD}'"))
    owner.dispose()
    os.environ["OPENEDR_DATABASE_URL"] = app_url
    get_settings.cache_clear()
    get_engine.cache_clear()
    _session_factory.cache_clear()
    admin = clickhouse._new_client(None)
    admin.command(f"DROP DATABASE IF EXISTS {get_settings().clickhouse_database}")
    admin.command(f"DROP DATABASE IF EXISTS {get_settings().clickhouse_database}_hunt")  # hunting views (0017)
    admin.command(f"DROP DATABASE IF EXISTS {get_settings().clickhouse_database}_conversas")  # conversas com IA (0025)
    admin.close()
    clickhouse.reset_client()
    clickhouse.migrate()
    yield
    _drop_clickhouse_principals()


def _drop_clickhouse_principals() -> None:
    """The ClickHouse server is shared: remove the users, profiles and role this run created (R4-09).
    Every name starts with this run's database name, which contains `_test` (checked above)."""
    db = get_settings().clickhouse_database
    admin = clickhouse._new_client(None)
    try:
        for kind, table in (("USER", "users"), ("SETTINGS PROFILE", "settings_profiles"), ("ROLE", "roles")):
            names = admin.query(
                f"SELECT name FROM system.{table} WHERE startsWith(name, {{p:String}})",  # noqa: S608 - fixed tables
                parameters={"p": f"{db}_"},
            ).result_rows
            for (name,) in names:
                admin.command(f"DROP {kind} IF EXISTS `{name}`")
        # The hunters' own-queries policy on system.processes and their quota (clickhouse.provision_hunter_role).
        admin.command(f"DROP ROW POLICY IF EXISTS `{db}_own_queries` ON system.processes")
        admin.command(f"DROP ROW POLICY IF EXISTS `{db}_hunter_own_queries` ON system.processes")
        admin.command(f"DROP QUOTA IF EXISTS `{db}_hunter_quota`")
    finally:
        admin.close()


@pytest.fixture(autouse=True)
def _pkg_access_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """The suites that are not about package access fetch /pkg anonymously, as before the hardening (the default in
    production is ``strict``); tests/test_pkg_access.py sets ``strict`` itself."""
    monkeypatch.setattr(get_settings(), "pkg_access", "open")
    from openedr.gateway import pkg_access

    pkg_access.DENIALS.clear()


SUITE_LICENSE_KEY = Ed25519PrivateKey.generate()
SUITE_LICENSE_KID = "suite-license"


@pytest.fixture(autouse=True)
def _licensed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every installation holds a SEGARK license (openedr/licensing.py): the suite runs on one signed with its own
    key, so the release importer works. tests/test_license.py removes it where the absence is the point."""
    import time

    import jwt
    from cryptography.hazmat.primitives import serialization
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from openedr.models import PlatformLicense

    pem = (
        SUITE_LICENSE_KEY.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    monkeypatch.setattr(get_settings(), "license_public_keys", {SUITE_LICENSE_KID: pem})
    now = int(time.time())
    token = jwt.encode(
        {"sub": "cus_suite", "plan": "free", "product": "edr", "seats": 1_000_000, "iat": now, "exp": now + 30 * 86400},
        SUITE_LICENSE_KEY,
        algorithm="EdDSA",
        headers={"kid": SUITE_LICENSE_KID},
    )
    with session_scope() as db:
        db.execute(
            pg_insert(PlatformLicense)
            .values(id=1, token=token, kid=SUITE_LICENSE_KID, subject="cus_suite", updated_at=utc_now())
            .on_conflict_do_update(
                index_elements=[PlatformLicense.id],
                set_={"token": token, "kid": SUITE_LICENSE_KID, "subject": "cus_suite", "updated_at": utc_now()},
            )
        )


@pytest.fixture
def second_approval_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every tenant asks for a second, independent administrator (``policy_settings.require_second_approval``, off
    by default since 30/11/2026): for the suites written when four eyes was the only rule for the sensitive response
    actions and the reputation allow list. Tests of the setting itself turn it on through the API instead."""
    from openedr import second_approval

    monkeypatch.setattr(second_approval, "required", lambda _db, _tenant_id: True)


@pytest.fixture
def api() -> Iterator[TestClient]:
    with TestClient(api_app, base_url="https://testserver") as client:
        yield client


@pytest.fixture
def gw() -> Iterator[TestClient]:
    with TestClient(gateway_app, base_url="https://gateway") as client:
        yield client


def make_tenant(slug: str | None = None, mfa_min_role: str | None = None) -> uuid.UUID:
    """A tenant for tests. MFA is optional here unless asked for (production default: admin and up)."""
    with session_scope() as db:
        tenant = Tenant(slug=slug or f"t-{uuid.uuid4().hex[:10]}", name="Test tenant")
        db.add(tenant)
        db.flush()
        tenant.mfa_min_role = mfa_min_role  # after the INSERT: an explicit NULL, not the column default
        db.flush()
        return tenant.id


def make_user(
    tenant_id: uuid.UUID,
    role: str = "admin",
    *,
    must_change: bool = False,
    platform_admin: bool = False,
    username: str | None = None,
) -> tuple[uuid.UUID, str]:
    name = username or f"u-{uuid.uuid4().hex[:10]}"
    with session_scope() as db:
        user = User(
            tenant_id=tenant_id,
            username=name,
            role=role,
            password_hash=hash_password(PASSWORD),
            must_change_password=must_change,
            is_platform_admin=platform_admin,
        )
        db.add(user)
        db.flush()
        return user.id, name


def login(api: TestClient, username: str, password: str = PASSWORD) -> str:
    r = api.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def make_enrollment_token(tenant_id: uuid.UUID, **overrides: Any) -> str:
    secret = new_credential("oet")
    with session_scope() as db:
        db.add(
            EnrollmentToken(
                tenant_id=tenant_id,
                name="test",
                token_hash=hash_credential(secret),
                display_prefix=secret[:10],
                group_name=overrides.get("group_name"),
                tags=overrides.get("tags", {}),
                max_uses=overrides.get("max_uses"),
                allow_session_reauth=overrides.get("allow_session_reauth", False),
                allow_agent_group=overrides.get("allow_agent_group", False),
                expires_at=overrides.get("expires_at", utc_now() + timedelta(days=1)),
                revoked_at=overrides.get("revoked_at"),
            )
        )
    return secret


def authorize_uninstall(device_id: str | uuid.UUID, *, purpose: str = "uninstall") -> None:
    """An open, signed maintenance token for the device (what an administrator's MFA-gated request produces): the
    platform's authorization for the agent's uninstall, which lets ``POST /devices/{id}/deregister`` complete."""
    from openedr.models import Device, MaintenanceToken

    did = uuid.UUID(str(device_id))
    now = utc_now()
    with session_scope() as db:
        db.add(
            MaintenanceToken(
                tenant_id=db.get(Device, did).tenant_id,
                device_id=did,
                purpose=purpose,
                reason="test",
                not_before=now - timedelta(minutes=5),
                not_after=now + timedelta(hours=1),
                state="signed",
            )
        )


def enroll(gw: TestClient, token: str, **extra: Any) -> dict[str, Any]:
    body = {"registration_token": token, "hostname": extra.pop("hostname", "host-1"), **extra}
    r = gw.post("/enroll", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def set_presence(device_id: str | uuid.UUID, **values: Any) -> None:
    """Write the device's ``device_presence`` row (``polled_at``, ``stream_*``), as the gateway would."""
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from openedr.models import Device, DevicePresence

    did = uuid.UUID(str(device_id))
    with session_scope() as db:
        tenant = db.get(Device, did).tenant_id
        db.execute(
            pg_insert(DevicePresence)
            .values(device_id=did, tenant_id=tenant, **values)
            .on_conflict_do_update(index_elements=[DevicePresence.device_id], set_=values)
        )


def promoted_version(policy_id: str | uuid.UUID, content: dict[str, Any], note: str = "promoção (teste)") -> int:
    """A new draft version written straight into the database, as the behavioural promotion does
    (``routes_behavior_policy.promotion_apply``), for a test that needs a rule already in alert without a whole
    shadow measurement: the generic ``POST .../versions`` refuses to promote
    (``routes_policies._require_no_promotion``). The author is the policy's creator. Returns the version number
    (publish it through the API)."""
    from sqlalchemy import func, select

    from openedr.models import Policy, PolicyVersion
    from openedr.policy.types import normalise_content

    with session_scope() as db:
        policy = db.get(Policy, uuid.UUID(str(policy_id)))
        latest = db.execute(
            select(func.max(PolicyVersion.version)).where(PolicyVersion.policy_id == policy.id)
        ).scalar_one()
        number = (latest or 0) + 1
        db.add(
            PolicyVersion(
                policy_id=policy.id,
                tenant_id=policy.tenant_id,
                version=number,
                content=normalise_content(policy.type, content),
                note=note,
                created_by=policy.created_by,
            )
        )
    return number


def feed_request(
    device: dict[str, Any], items: list[dict[str, Any]], batch_id: int = 1, **header_overrides: str
) -> tuple[bytes, dict[str, str]]:
    """A batch exactly as crate 09 sends it: zlib (RFC 1950) and the contract headers."""
    raw = json.dumps({"batchId": batch_id, "items": items}).encode()
    body = zlib.compress(raw)
    headers = {
        "Authorization": f"Bearer {device['session_bearer']}",
        "Content-Type": "application/json",
        "Content-Encoding": "deflate",
        "X-Device-Id": device["device_id"],
        "X-Tenant-Id": device["tenant_id"],
        "X-Batch-Id": str(batch_id),
        "X-Uncompressed-Length": str(len(raw)),
    }
    headers.update(header_overrides)
    return body, headers


def ch_count(where: str, params: dict[str, Any] | None = None) -> int:
    sql = f"SELECT count() FROM events FINAL WHERE {where}"  # noqa: S608 - test helper, literal clauses only
    return int(clickhouse.client().query(sql, parameters=params or {}).result_rows[0][0])


@pytest.fixture
def site(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    """A configured platform for the thin installer and the release importer: gateway URL, pins, CA,
    keyrings and a throwaway release key. Agent releases are platform-wide, so each test starts with an
    empty release registry (and its own payload files)."""
    from sqlalchemy import delete

    from openedr import sitebundle
    from openedr.models import (
        AgentRelease,
        AgentReleaseGplSource,
        AgentReleaseKey,
        AgentReleaseSelection,
        AgentReleaseSync,
        ReleaseTrackStamp,
    )
    from tests.release_helpers import CA, GATEWAY, PINS, RING, new_key

    keyrings = tmp_path / "keyrings"
    keyrings.mkdir()
    for name in sitebundle.KEYRING_FILES:
        (keyrings / name).write_bytes(RING)
    ca = tmp_path / "ca.crt"
    ca.write_bytes(CA)
    sk, pub = new_key()
    s = get_settings()
    monkeypatch.setattr(s, "public_gateway_url", GATEWAY)
    monkeypatch.setattr(s, "spki_pins", PINS)
    monkeypatch.setattr(s, "site_ca_cert_path", str(ca))
    monkeypatch.setattr(s, "keyrings_dir", str(keyrings))
    monkeypatch.setattr(s, "agent_release_public_keys", [pub])
    monkeypatch.setattr(s, "isolation_management_cidrs", [])
    monkeypatch.setattr(s, "update_trust_anchors_path", None)
    monkeypatch.setattr(s, "package_dir", str(tmp_path / "packages"))
    with session_scope() as db:
        db.execute(delete(AgentReleaseSelection))
        db.execute(delete(AgentRelease))
        db.execute(delete(AgentReleaseSync))
        db.execute(delete(AgentReleaseKey))  # learned release-key trust is per test, like the releases
        db.execute(delete(AgentReleaseGplSource))
        db.execute(delete(ReleaseTrackStamp))  # the newest accepted track timestamps (anti-rollback)
        db.add(AgentReleaseSync(id=1))
    return {"sk": sk, "pub": pub, "tmp": tmp_path}
