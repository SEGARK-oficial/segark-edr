"""Seat admission (openedr/seats.py, docs/features/license-seats.md), against the real PostgreSQL.

What is proved here: the seat definition, the capacity of each kind of token (fixtures of the tokens the issuer has
issued), the atomic decision of ``POST /enroll`` (two truly concurrent transactions, retry after commit, race with
retirement, license swap during an enrollment), observe vs enforce, the HTTP answers the agents read, the installer
preflights, and the rule that no license state ever touches an enrolled agent.
"""

import secrets
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from sqlalchemy import func, select, text, update

from openedr import licensing, seats
from openedr.credentials import hash_credential, new_credential
from openedr.db import session_scope
from openedr.metrics import REGISTRY
from openedr.models import (
    AuditEvent,
    Device,
    DeviceSession,
    DeviceState,
    EnrollmentToken,
    InstallGrant,
    InstallLink,
    PlatformLicense,
)
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import (
    SUITE_LICENSE_KEY,
    SUITE_LICENSE_KID,
    auth,
    enroll,
    feed_request,
    login,
    make_enrollment_token,
    make_tenant,
    make_user,
)

DAY = 86400
FILL_HOST = "fill"


# ----------------------------------------------------------------------------------------------------- helpers


def token(**claims: Any) -> str:
    """A license exactly as the EDR issuer (billing_plane/edr.py) emits the free one: plan ``edr_free``, features
    ``linux_agent`` + ``av_content``, 50 seats, 30 days of grace, NO ``product`` claim. Keys override; None drops."""
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": "cus_edr",
        "plan": "edr_free",
        "features": ["linux_agent", "av_content"],
        "seats": 50,
        "grace_days": 30,
        "iat": now,
        "exp": now + 365 * DAY,
        "jti": secrets.token_hex(16),
    }
    payload.update(claims)
    for key in [k for k, v in payload.items() if v is None]:
        del payload[key]
    return jwt.encode(payload, SUITE_LICENSE_KEY, algorithm="EdDSA", headers={"kid": SUITE_LICENSE_KID})


def store_license(tok: str | None, *, installed_at: datetime | None = None) -> None:
    with session_scope() as db:
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(token=tok, installed_at=installed_at or (utc_now() if tok else None), updated_at=utc_now())
        )


def set_mode(mode: str, enforce_from: datetime | None = None) -> None:
    with session_scope() as db:
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(seat_mode=mode, seat_enforce_from=enforce_from)
        )


def counters() -> dict[str, int]:
    with session_scope() as db:
        row = db.get(PlatformLicense, 1)
        assert row is not None
        db.refresh(row)
        return {"observed": int(row.seat_observed_total), "refused": int(row.seat_refused_total)}


@pytest.fixture
def fleet() -> Iterator[None]:
    """An empty fleet, enforce mode and the free EDR license (50 seats). The device table is installation-wide and the
    other suites leave devices behind: they are retired (terminal state) so the numbers below are literal."""
    with session_scope() as db:
        db.execute(update(Device).where(Device.state.in_(seats.OCCUPYING_STATES)).values(state="revoked"))
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(
                seat_mode="enforce",
                seat_enforce_from=None,
                seat_observed_total=0,
                seat_refused_total=0,
                over_limit_since=None,
            )
        )
    store_license(token())
    yield
    set_mode("observe")
    with session_scope() as db:
        db.execute(update(Device).where(Device.state.in_(seats.OCCUPYING_STATES)).values(state="revoked"))


def fill(tenant: uuid.UUID, n: int, state: str = "active", **values: Any) -> list[uuid.UUID]:
    """``n`` enrolled devices straight into the table (what an installation upgraded with a fleet looks like)."""
    ids = []
    with session_scope() as db:
        for i in range(n):
            d = Device(
                tenant_id=tenant,
                hostname=f"{FILL_HOST}-{i}",
                state=state,
                last_seen_at=values.pop("last_seen_at", utc_now()) if i == 0 else utc_now(),
                **values,
            )
            db.add(d)
            db.flush()
            ids.append(d.id)
    return ids


def used() -> int:
    with session_scope() as db:
        return seats.used_seats(db)


def make_grant(tenant: uuid.UUID, **token_overrides: Any) -> tuple[str, uuid.UUID]:
    """A single-use install grant ``oeg_…`` like the one inside a downloaded script; also returns the link id."""
    secret = make_enrollment_token(tenant, **token_overrides)
    grant_secret = new_credential("oeg")
    with session_scope() as db:
        tok = db.execute(
            select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_credential(secret))
        ).scalar_one()
        link = InstallLink(
            tenant_id=tenant,
            enrollment_token_id=tok.id,
            name="seat-test",
            secret_digest=secrets.token_hex(32),
            expires_at=utc_now() + timedelta(hours=2),
            max_uses=5,
        )
        db.add(link)
        db.flush()
        db.add(
            InstallGrant(
                tenant_id=tenant,
                link_id=link.id,
                token_hash=hash_credential(grant_secret),
                expires_at=utc_now() + timedelta(hours=2),
                allowed_sha256=[],
            )
        )
        return grant_secret, link.id


def post_enroll(gw, tok: str, **extra: Any):
    return gw.post("/enroll", json={"registration_token": tok, "hostname": extra.pop("hostname", "host-x"), **extra})


def code(r) -> str:
    return r.json()["error"]["code"]


def snapshot(tenant: uuid.UUID) -> dict[str, int]:
    with session_scope() as db:
        return {
            "devices": int(db.scalar(select(func.count()).select_from(Device).where(Device.tenant_id == tenant)) or 0),
            "sessions": int(
                db.scalar(select(func.count()).select_from(DeviceSession).where(DeviceSession.tenant_id == tenant)) or 0
            ),
            "uses": int(
                db.scalar(
                    select(func.coalesce(func.sum(EnrollmentToken.uses), 0)).where(EnrollmentToken.tenant_id == tenant)
                )
                or 0
            ),
            "grants_used": int(
                db.scalar(
                    select(func.count())
                    .select_from(InstallGrant)
                    .where(InstallGrant.tenant_id == tenant, InstallGrant.used_at.is_not(None))
                )
                or 0
            ),
        }


def events(action: str, tenant: uuid.UUID | None = None) -> list[AuditEvent]:
    with session_scope() as db:
        q = select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)
        if tenant is not None:
            q = q.where(AuditEvent.tenant_id == tenant)
        found = list(db.execute(q).scalars())
        db.expunge_all()
        return found


def platform_admin(api) -> dict[str, str]:
    _, name = make_user(make_tenant(), "admin", platform_admin=True)
    return auth(login(api, name))


def bearer(device: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {device['session_bearer']}"}


# ------------------------------------------------------------------------------------ the token fixtures


def lic(**claims: Any) -> licensing.License:
    return licensing.verify(token(**claims), keys=licensing.keyring())


# The real cutoff is 2026-11-12 (tomorrow, for this suite's clock): the tests move it so both sides are in the past.
TEST_CUTOFF = datetime(2026, 11, 5, tzinfo=UTC)
ISSUED_BEFORE = int(datetime(2026, 11, 1, tzinfo=UTC).timestamp())
ISSUED_AFTER = int(datetime(2026, 11, 8, tzinfo=UTC).timestamp())
PIPELINE = {"features": ["multi_tenant", "reseller"], "grace_days": 15}


@pytest.mark.parametrize(
    ("claims", "kind", "seats_", "reason"),
    [
        # The free token as it exists today (the issuer does not emit a product claim yet).
        ({}, "edr_free", 50, "ok"),
        ({"seats": 80}, "edr_free", 80, "ok"),
        ({"seats": 10}, "edr_free", 50, "ok"),  # the free floor
        ({"seats": None}, "edr_free", 50, "ok"),
        # A new EDR license: EXACTLY the signed capacity, no floor.
        ({"product": "edr", "plan": "edr_team", "seats": 75}, "edr", 75, "ok"),
        ({"product": "edr", "plan": "edr_team", "seats": 10}, "edr", 10, "ok"),
        ({"product": "edr", "plan": "edr_team", "seats": None}, "edr", 0, "seats_missing"),
        ({"product": "edr", "plan": "edr_free", "seats": 50}, "edr_free", 50, "ok"),
        # Legacy EDR plans without the product claim: the old floor only for tokens issued before the cutoff.
        ({"plan": "edr_team", "seats": 30, "iat": ISSUED_BEFORE}, "edr_legacy", 50, "ok"),
        ({"plan": "edr_team", "seats": 120, "iat": ISSUED_BEFORE}, "edr_legacy", 120, "ok"),
        ({"plan": "edr_team", "seats": 30, "iat": ISSUED_AFTER}, "edr_legacy", 30, "ok"),
        ({"plan": "edr_team", "seats": None, "iat": ISSUED_AFTER}, "edr_legacy", 0, "seats_missing"),
        ({"plan": "edr_team", "seats": 30, "iat": None}, "edr_legacy", 50, "ok"),
        # The manual issuance profile in the production ledger (sanitized): plan openedr-free, issued 2026-11-06.
        (
            {
                "plan": "openedr-free",
                "seats": 50,
                "features": ["linux_agent", "av_content", "intel"],
                "iat": ISSUED_BEFORE,
            },
            "edr_legacy",
            50,
            "ok",
        ),
        (
            {"plan": "openedr_team", "seats": 80, "features": ["linux_agent"], "iat": ISSUED_AFTER},
            "edr_legacy",
            80,
            "ok",
        ),
        ({"plan": "OpenEDR-free", "features": ["linux_agent"]}, "ambiguous", 0, "ambiguous"),  # exact prefix only
        # The Pipeline JWT: same signature and keyring, not an EDR license.
        (
            {"plan": "starter", "seats": 25, "features": ["multi_tenant"], "max_organizations": 1},
            "other_product",
            0,
            "other_product",
        ),
        ({"plan": "mssp", "seats": 100, **PIPELINE}, "other_product", 0, "other_product"),
        ({"plan": "community", "seats": 5, "features": []}, "other_product", 0, "other_product"),
        (
            {"plan": "enterprise", "seats": 1000, "features": ["multi_tenant", "sso", "intel"]},
            "other_product",
            0,
            "other_product",
        ),
        ({"product": "pipeline", "plan": "edr_free", "seats": 50}, "other_product", 0, "other_product"),
        ({"product": "EDR", "plan": "edr_free"}, "other_product", 0, "other_product"),  # exact match only
        ({"product": ["edr"], "plan": "edr_free"}, "other_product", 0, "other_product"),
        # Ambiguous: not an edr_* plan, no product, but it carries the EDR entitlement features.
        (
            {"plan": "enterprise", "seats": 500, "features": ["multi_tenant", "linux_agent", "av_content"]},
            "ambiguous",
            0,
            "ambiguous",
        ),
        ({"plan": "business", "seats": 120, "features": ["av_content"]}, "ambiguous", 0, "ambiguous"),
        ({"plan": "EDR_free", "features": []}, "other_product", 0, "other_product"),  # the plan match is exact
    ],
)
def test_token_fixtures_are_classified_by_the_issuers_criteria(claims, kind, seats_, reason, monkeypatch):
    monkeypatch.setattr(licensing, "LEGACY_FLOOR_ISSUED_BEFORE", TEST_CUTOFF)
    ent = licensing.entitlement(lic(**claims))
    assert (ent.kind, ent.seats, ent.reason) == (kind, seats_, reason)


def test_only_an_ambiguous_or_incomplete_token_asks_for_a_reissue():
    assert licensing.entitlement(lic(plan="enterprise", features=["linux_agent"])).reissue_recommended is True
    assert licensing.entitlement(lic(product="edr", plan="edr_team", seats=None)).reissue_recommended is True
    assert licensing.entitlement(lic()).reissue_recommended is False
    assert licensing.entitlement(lic(plan="starter", features=["multi_tenant"])).reissue_recommended is False


def _row(**values: Any) -> PlatformLicense:
    return PlatformLicense(id=1, updated_at=utc_now(), **values)


def _cap(tok: str | None, **row: Any) -> seats.Capacity:
    return seats.capacity(_row(token=tok, **row), get_settings(), utc_now())


def test_capacity_by_license_state():
    now = int(time.time())
    assert _cap(None).cause == "absent" and _cap(None).seats == 0
    ok = _cap(token())
    assert (ok.state, ok.cause, ok.seats, ok.kind) == ("valid", "ok", 50, "edr_free")
    # Expired inside the SIGNED grace: still the same capacity, flagged grace.
    graced = _cap(token(iat=now - 370 * DAY, exp=now - 5 * DAY))
    assert (graced.state, graced.cause, graced.seats, graced.grace) == ("grace", "ok", 50, True)
    past = _cap(token(iat=now - 400 * DAY, exp=now - 40 * DAY))
    assert (past.state, past.cause, past.seats) == ("expired", "expired", 0)
    assert _cap("not-a-jwt").cause == "invalid" and _cap("not-a-jwt").seats == 0
    assert _cap(token(plan="starter", features=["multi_tenant"])).cause == "other_product"
    assert _cap(token(plan="enterprise", features=["linux_agent"])).cause == "ambiguous"


def test_an_inconsistent_clock_is_recoverable_not_a_refusal_of_the_license():
    now = int(time.time())
    future = _cap(token(iat=now + 5 * DAY, nbf=now + 5 * DAY))
    assert (future.cause, future.seats) == ("clock", 0)  # issued "in the future": the clock is behind
    behind = _cap(token(), installed_at=utc_now() + timedelta(days=3))
    assert (behind.cause, behind.seats) == ("clock", 0)
    assert seats.verdict_for(behind, 0, 0) == seats.UNAVAILABLE


# ------------------------------------------------------------------------------------------ seat definition


@pytest.mark.parametrize(
    ("state", "occupies"),
    [
        (DeviceState.ACTIVE.value, True),
        (DeviceState.BLOCKED.value, True),
        (DeviceState.DEREGISTERED.value, False),
        (DeviceState.REVOKED.value, False),
        (DeviceState.SUPERSEDED.value, False),
    ],
)
def test_the_seat_definition_per_device_state(fleet, state, occupies):
    t = make_tenant()
    fill(t, 3, state)
    assert used() == (3 if occupies else 0)


def test_every_caller_shares_one_definition_of_used(fleet, api):
    """The console, the license module and the admission must never count differently (blocked devices hold a seat)."""
    t = make_tenant()
    fill(t, 3)
    fill(t, 2, "blocked")
    fill(t, 4, "revoked")
    with session_scope() as db:
        assert licensing.used_seats(db) == seats.used_seats(db) == seats.occupancy(db).used == 5
    h = platform_admin(api)
    body = api.get("/api/license", headers=h).json()
    assert body["used"] == body["seat"]["used"] == 5


def test_the_count_is_installation_wide_and_includes_offline_and_deregister_pending(fleet):
    a, b = make_tenant(), make_tenant()
    old = utc_now() - timedelta(days=90)
    ids = fill(a, 2, last_seen_at=old) + fill(b, 2, last_seen_at=None)
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(deregister_requested_at=utc_now()))
        occ = seats.occupancy(db)
    assert (occ.used, occ.active, occ.blocked, occ.deregister_pending) == (4, 4, 0, 1)
    fill(a, 1, "blocked")
    with session_scope() as db:
        occ = seats.occupancy(db)
    assert (occ.used, occ.active, occ.blocked) == (5, 4, 1)


# --------------------------------------------------------------------------------------------- admission


def test_49_of_50_admits_one_then_the_next_is_refused_with_409_seat_limit_reached(fleet, gw):
    a, b = make_tenant(), make_tenant()
    fill(a, 49)
    r = post_enroll(gw, make_enrollment_token(b), hostname="the-50th")
    assert r.status_code == 200 and used() == 50
    r = post_enroll(gw, make_enrollment_token(b), hostname="the-51st")
    assert r.status_code == 409 and code(r) == "seat_limit_reached"
    assert set(r.json()) == {"error"} and set(r.json()["error"]) == {"code", "message"}
    assert "retry-after" not in r.headers
    assert used() == 50


def test_50_of_50_refuses_and_changes_nothing_but_the_decision_record(fleet, gw):
    t = make_tenant()
    fill(t, 50)
    before = snapshot(t)
    tok = make_enrollment_token(t, max_uses=3)
    r = post_enroll(gw, tok)
    assert r.status_code == 409 and code(r) == "seat_limit_reached"
    assert snapshot(t) == {**before, "uses": 0}
    with session_scope() as db:
        assert db.scalar(select(EnrollmentToken.uses).where(EnrollmentToken.token_hash == hash_credential(tok))) == 0
    (ev,) = events("seat.refused", t)
    assert ev.outcome == "denied" and ev.detail["verdict"] == "seat_limit" and ev.detail["used"] == 50
    assert "hostname" not in ev.detail and "host-x" not in str(ev.detail)  # no identity in the decision record
    assert counters()["refused"] == 1


def test_52_and_53_of_50_keep_the_whole_fleet_and_refuse_only_the_newcomer(fleet, gw):
    t = make_tenant()
    ids = fill(t, 53)
    r = post_enroll(gw, make_enrollment_token(t))
    assert r.status_code == 409 and code(r) == "seat_limit_reached"
    assert used() == 53
    with session_scope() as db:
        assert (
            db.scalar(select(func.count()).select_from(Device).where(Device.id.in_(ids), Device.state == "active"))
            == 53
        )


def test_52_of_50_legacy_after_a_real_enrollment_keeps_the_enrolled_agent_working(fleet, gw):
    t = make_tenant()
    set_mode("observe")
    fill(t, 52)
    device = enroll(gw, make_enrollment_token(t))  # observe: admitted above the cap (53/50), would_refuse recorded
    set_mode("enforce")
    assert used() == 53
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409
    r = gw.post(f"/devices/{device['device_id']}/session", headers=bearer(device), json={})
    assert r.status_code == 200 and "session_bearer" in r.json()


@pytest.mark.parametrize("state", ["revoked", "deregistered", "superseded"])
def test_a_terminal_state_frees_the_seat(fleet, gw, state):
    t = make_tenant()
    ids = fill(t, 50)
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(state=state))
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200
    assert used() == 50


def test_a_blocked_device_keeps_its_seat_until_it_is_retired(fleet, api, gw):
    t = make_tenant()
    _, admin = make_user(t, "admin")
    h = auth(login(api, admin))
    ids = fill(t, 50)
    assert api.post(f"/api/devices/{ids[0]}/block", headers=h).status_code == 200
    assert used() == 50
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409  # blocked still holds the seat
    assert api.post(f"/api/devices/{ids[0]}/revoke", headers=h).status_code == 200  # explicit retirement
    assert used() == 49
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200


def test_deregister_pending_keeps_the_seat_and_the_confirmed_removal_frees_it(fleet, api, gw):
    t = make_tenant()
    _, admin = make_user(t, "admin")
    h = auth(login(api, admin))
    ids = fill(t, 50)
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(deregister_requested_at=utc_now()))
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409
    r = api.post(f"/api/devices/{ids[0]}/deregister/confirm", headers=h, json={"reason": "planned uninstall"})
    assert r.status_code == 200 and used() == 49
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200


def test_unblock_never_changes_occupancy_and_is_never_refused(fleet, api, gw):
    t = make_tenant()
    _, admin = make_user(t, "admin")
    h = auth(login(api, admin))
    ids = fill(t, 50)
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(state="blocked"))
    assert used() == 50
    r = api.post(f"/api/devices/{ids[0]}/unblock", headers=h)
    assert r.status_code == 200 and used() == 50
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409
    # Even above the cap (legacy 53/50) an existing device can be unblocked.
    extra = fill(t, 3)
    assert api.post(f"/api/devices/{extra[0]}/block", headers=h).status_code == 200
    assert api.post(f"/api/devices/{extra[0]}/unblock", headers=h).status_code == 200
    assert used() == 53


def test_the_cap_is_installation_wide_across_tenants(fleet, gw):
    a, b = make_tenant(), make_tenant()
    fill(a, 50)
    assert post_enroll(gw, make_enrollment_token(b)).status_code == 409


def test_offline_devices_hold_their_seats(fleet, gw):
    t = make_tenant()
    fill(t, 50, last_seen_at=utc_now() - timedelta(days=120))
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409


# ------------------------------------------------------------------ grants (Linux), direct tokens, retry


def test_a_refused_grant_stays_usable_and_is_consumed_only_by_the_admission(fleet, gw):
    t = make_tenant()
    ids = fill(t, 50)
    grant, _ = make_grant(t)
    before = snapshot(t)
    r = post_enroll(gw, grant)
    assert r.status_code == 409 and code(r) == "seat_limit_reached"
    assert snapshot(t) == {**before, "uses": 0}
    with session_scope() as db:
        g = db.execute(select(InstallGrant).where(InstallGrant.token_hash == hash_credential(grant))).scalar_one()
        assert g.used_at is None and g.device_id is None
    # A seat is freed: the SAME grant now enrolls, once.
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(state="revoked"))
    ok = post_enroll(gw, grant)
    assert ok.status_code == 200
    # Retry after the commit (the answer was lost): the grant is spent. No second seat, no earlier bearer returned.
    again = post_enroll(gw, grant)
    assert again.status_code == 403 and code(again) == "enrollment_refused"
    assert "session_bearer" not in again.text and used() == 50


def test_a_refusal_does_not_spend_a_limited_direct_token(fleet, gw):
    t = make_tenant()
    ids = fill(t, 50)
    tok = make_enrollment_token(t, max_uses=1)
    assert post_enroll(gw, tok).status_code == 409
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(state="revoked"))
    assert post_enroll(gw, tok).status_code == 200  # the single use was still there
    assert post_enroll(gw, tok).status_code == 403


def test_retry_with_a_direct_token_after_a_lost_answer_never_takes_an_extra_seat(fleet, gw):
    """The first enrollment committed and its answer was lost. The identity never authenticated, so the retry (same
    token, same host, inside the window) replaces it one for one at the cap (tests/test_enroll_retry.py has the whole
    matrix). An identity that WAS used keeps the clone behavior: at the cap the retry is refused and nothing changes;
    once it went quiet the retry replaces it one for one."""
    t = make_tenant()
    fill(t, 49)
    tok = make_enrollment_token(t)
    machine = secrets.token_hex(16)
    first = post_enroll(gw, tok, machine_id=machine)  # committed; the response is "lost"
    assert first.status_code == 200 and used() == 50
    d1 = first.json()
    assert gw.post(f"/devices/{d1['device_id']}/session", headers=bearer(d1), json={}).status_code == 200  # used now
    again = post_enroll(gw, tok, machine_id=machine)
    assert again.status_code == 409 and code(again) == "seat_limit_reached" and used() == 50
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(d1["device_id"]))
            .values(last_seen_at=utc_now() - timedelta(days=1))
        )
    second = post_enroll(gw, tok, machine_id=machine)
    assert second.status_code == 200 and used() == 50  # replaced, not added
    d2 = second.json()
    assert d2["device_id"] != d1["device_id"]
    assert gw.post(f"/devices/{d1['device_id']}/session", headers=bearer(d1), json={}).status_code in (401, 410)
    assert gw.post(f"/devices/{d2['device_id']}/session", headers=bearer(d2), json={}).status_code == 200


# --------------------------------------------------------------------------- replacement and clones


def test_a_reinstall_replaces_one_for_one_at_the_cap(fleet, gw):
    t = make_tenant()
    fill(t, 49)
    machine = secrets.token_hex(16)
    old = enroll(gw, make_enrollment_token(t), machine_id=machine)
    assert used() == 50
    with session_scope() as db:  # the old agent went quiet: this is a reinstall of the same host
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(old["device_id"]))
            .values(last_seen_at=utc_now() - timedelta(days=2))
        )
    new = enroll(gw, make_enrollment_token(t), machine_id=machine)
    assert used() == 50 and new["device_id"] != old["device_id"]
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(old["device_id"])).state == "superseded"
    # Above the cap too (53/50): the replacement keeps the number, it never adds.
    fill(t, 3)
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(new["device_id"]))
            .values(last_seen_at=utc_now() - timedelta(days=2))
        )
    enroll(gw, make_enrollment_token(t), machine_id=machine)
    assert used() == 53


def test_a_clone_is_the_newcomer_and_the_original_keeps_its_protection(fleet, gw):
    t = make_tenant()
    fill(t, 48)
    machine = secrets.token_hex(16)
    original = enroll(gw, make_enrollment_token(t), machine_id=machine)  # 49
    clone_ok = enroll(gw, make_enrollment_token(t), machine_id=machine)  # 50: both stay active (existing rule)
    assert used() == 50
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(clone_ok["device_id"])).possible_clone_of == uuid.UUID(original["device_id"])
    third = post_enroll(gw, make_enrollment_token(t), machine_id=machine)  # a third copy at the cap
    assert third.status_code == 409 and code(third) == "seat_limit_reached"
    r = gw.post(f"/devices/{original['device_id']}/session", headers=bearer(original), json={})
    assert r.status_code == 200  # the refusal touched nobody's session


# ----------------------------------------------------------------------------------- license states


def test_no_license_pauses_new_enrollment_with_409_license_required(fleet, gw):
    store_license(None)
    t = make_tenant()
    r = post_enroll(gw, make_enrollment_token(t))
    assert r.status_code == 409 and code(r) == "license_required"


def test_a_pipeline_license_does_not_open_seats_and_an_ambiguous_one_asks_for_reissue(fleet, api, gw):
    t = make_tenant()
    store_license(token(plan="starter", seats=500, features=["multi_tenant"]))
    assert code(post_enroll(gw, make_enrollment_token(t))) == "license_required"
    h = platform_admin(api)
    store_license(token(plan="enterprise", seats=500, features=["multi_tenant", "linux_agent"]))
    r = post_enroll(gw, make_enrollment_token(t))
    assert r.status_code == 409 and code(r) == "license_required"
    view = api.get("/api/license", headers=h).json()
    assert view["seat"]["reissue_recommended"] is True and view["seat"]["cause"] == "ambiguous"
    assert view["banner"] == "other_product" and view["seats"] == 0


def test_a_license_in_its_signed_grace_admits_within_the_capacity(fleet, gw):
    now = int(time.time())
    store_license(token(iat=now - 370 * DAY, exp=now - 5 * DAY, seats=2, product="edr", plan="edr_team"))
    t = make_tenant()
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200
    assert code(post_enroll(gw, make_enrollment_token(t))) == "seat_limit_reached"


def test_an_expired_license_past_its_grace_pauses_new_enrollment(fleet, gw):
    now = int(time.time())
    store_license(token(iat=now - 400 * DAY, exp=now - 60 * DAY))
    r = post_enroll(gw, make_enrollment_token(make_tenant()))
    assert r.status_code == 409 and code(r) == "license_required"


def test_an_inconsistent_clock_answers_503_enrollment_unavailable_and_keeps_the_grant(fleet, gw):
    store_license(token(), installed_at=utc_now() + timedelta(days=3))
    t = make_tenant()
    grant, _ = make_grant(t)
    before = snapshot(t)
    r = post_enroll(gw, grant)
    assert r.status_code == 503 and code(r) == "enrollment_unavailable"
    assert r.headers["retry-after"] == str(seats.RETRY_AFTER_S)
    assert snapshot(t) == {**before, "uses": 0}
    store_license(token())  # the clock was fixed: the same grant enrolls
    assert post_enroll(gw, grant).status_code == 200


def test_a_lock_timeout_is_recoverable_503_and_nothing_is_written(fleet, gw, monkeypatch):
    monkeypatch.setattr(seats, "LOCK_TIMEOUT_MS", 200)
    t = make_tenant()
    grant, _ = make_grant(t)
    holder = threading.Event()
    release = threading.Event()

    def hold() -> None:
        with session_scope() as db:
            seats.lock_installation(db)
            holder.set()
            release.wait(10)

    th = threading.Thread(target=hold)
    th.start()
    assert holder.wait(10)
    try:
        before = snapshot(t)
        r = post_enroll(gw, grant)
        assert r.status_code == 503 and code(r) == "enrollment_unavailable"
        assert snapshot(t) == {**before, "uses": 0}
    finally:
        release.set()
        th.join()
    assert post_enroll(gw, grant).status_code == 200


# --------------------------------------------------------------------------------- observe vs enforce


def test_the_default_is_observe_and_it_refuses_nothing_but_audits_the_would_refuse(fleet, gw):
    set_mode("observe")
    t = make_tenant()
    fill(t, 50)
    r = post_enroll(gw, make_enrollment_token(t))
    assert r.status_code == 200 and used() == 51
    (ev,) = events("seat.would_refuse", t)
    assert ev.outcome == "success" and ev.detail["mode"] == "observe" and ev.detail["verdict"] == "seat_limit"
    assert counters() == {"observed": 1, "refused": 0}
    assert events("seat.refused", t) == []


def test_a_fresh_installation_row_defaults_to_enforce():
    """Migration 0047: an installation without a legacy cohort enforces from the start."""
    assert str(PlatformLicense.__table__.c.seat_mode.server_default.arg) == "enforce"
    assert str(PlatformLicense.__table__.c.seat_cohort.server_default.arg) == "new"
    assert seats.effective_mode(None, utc_now()) == "enforce"
    assert (
        seats.effective_mode(PlatformLicense(id=1, seat_mode="observe", updated_at=utc_now()), utc_now()) == "observe"
    )


def test_enforce_from_is_the_observation_window(fleet, gw):
    t = make_tenant()
    fill(t, 50)
    set_mode("observe", enforce_from=utc_now() + timedelta(days=30))
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200  # still observing
    set_mode("observe", enforce_from=utc_now() - timedelta(minutes=1))  # the window is over
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 409
    set_mode("observe")  # rollback: nothing refused, data kept
    assert post_enroll(gw, make_enrollment_token(t)).status_code == 200


def test_the_enforcement_switch_api_is_audited_and_for_license_admins_only(fleet, api):
    h = platform_admin(api)
    r = api.put(
        "/api/license/enforcement",
        headers=h,
        json={"mode": "observe", "enforce_from": (utc_now() + timedelta(days=30)).isoformat()},
    )
    assert r.status_code == 200
    e = r.json()["seat"]["enforcement"]
    assert e["mode"] == "observe" and e["effective"] == "observe" and e["days_until_enforce"] in (29, 30)
    r = api.put("/api/license/enforcement", headers=h, json={"mode": "enforce"})
    assert (
        r.json()["seat"]["enforcement"]["effective"] == "enforce"
        and r.json()["seat"]["enforcement"]["enforce_from"] is None
    )
    assert (
        api.put(
            "/api/license/enforcement", headers=h, json={"mode": "enforce", "enforce_from": utc_now().isoformat()}
        ).status_code
        == 400
    )
    assert api.put("/api/license/enforcement", headers=h, json={"mode": "nope"}).status_code == 400
    assert len(events("license.enforcement")) >= 2
    t = make_tenant()
    _, other = make_user(t, "admin")
    assert (
        api.put("/api/license/enforcement", headers=auth(login(api, other)), json={"mode": "observe"}).status_code
        == 403
    )
    assert api.put("/api/license/enforcement", json={"mode": "observe"}).status_code == 401


# ------------------------------------------------------------------------------------------ status API


def test_the_status_api_has_the_table_of_visible_states_and_the_counts(fleet, api):
    h = platform_admin(api)
    t = make_tenant()
    fill(t, 10)
    s = api.get("/api/license", headers=h).json()["seat"]
    assert s["admission"]["state"] == "open" and s["used"] == 10 and s["seats"] == 50 and s["remaining"] == 40
    assert [r["id"] for r in s["states"]] == ["open", "full", "grace", "paused", "unavailable"]
    assert [r["id"] for r in s["states"] if r["current"]] == ["open"]
    fill(t, 40)
    s = api.get("/api/license", headers=h).json()["seat"]
    assert s["admission"]["state"] == "full" and s["admission"]["refuses_now"] is True and s["remaining"] == 0
    fill(t, 3)
    s = api.get("/api/license", headers=h).json()["seat"]
    assert s["over_by"] == 3 and s["used"] == 53
    store_license(None)
    assert api.get("/api/license", headers=h).json()["seat"]["admission"]["state"] == "paused"
    now = int(time.time())
    store_license(token(iat=now - 370 * DAY, exp=now - 5 * DAY, seats=500))
    assert api.get("/api/license", headers=h).json()["seat"]["admission"]["state"] == "grace"
    store_license(token(), installed_at=utc_now() + timedelta(days=3))
    assert api.get("/api/license", headers=h).json()["seat"]["admission"]["state"] == "unavailable"


def test_observe_shows_both_the_old_and_the_proposed_count(fleet, api):
    h = platform_admin(api)
    t = make_tenant()
    fill(t, 5)
    fill(t, 2, "blocked")
    s = api.get("/api/license", headers=h).json()["seat"]
    assert s["used"] == 7 and s["used_before_0046"] == 5 and s["blocked"] == 2


def test_the_license_preview_reports_the_kind_and_the_capacity(fleet, api):
    h = platform_admin(api)
    r = api.put(
        "/api/license",
        headers=h,
        params={"dry_run": "true"},
        json={"token": token(plan="enterprise", features=["linux_agent"], seats=300)},
    )
    p = r.json()["preview"]
    assert p["license_kind"] == "ambiguous" and p["seats"] == 0 and p["reissue_recommended"] is True
    p = api.put("/api/license", headers=h, params={"dry_run": "true"}, json={"token": token()}).json()["preview"]
    assert p["license_kind"] == "edr_free" and p["seats"] == 50


# ------------------------------------------------------------------------------------------- metrics


def _seat_samples() -> list[tuple[dict[str, str], float]]:
    out = []
    for family in REGISTRY.collect():
        if family.name == "openedr_seat_decisions":
            out += [(s.labels, s.value) for s in family.samples if s.name.endswith("_total")]
    return out


def test_metrics_per_decision_carry_no_identity_or_token(fleet, gw):
    t = make_tenant()
    fill(t, 50)
    tok = make_enrollment_token(t)
    post_enroll(gw, tok, hostname="very-secret-host")
    samples = _seat_samples()
    assert any(lbl["decision"] == "refused" and lbl["reason"] == "seat_limit" and v >= 1 for lbl, v in samples)
    allowed = {"path", "mode", "decision", "reason"}
    for lbl, _ in samples:
        assert set(lbl) == allowed
        assert lbl["path"] in {"enroll", "preflight_linux", "preflight_windows", "unblock", "block"}
        assert lbl["mode"] in {"observe", "enforce"}
        assert lbl["decision"] in {"admitted", "replaced", "would_refuse", "refused"}
        assert lbl["reason"] in {"ok", "replacement", "seat_limit", "license_required", "unavailable"}
        assert "very-secret-host" not in str(lbl) and tok not in str(lbl) and str(t) not in str(lbl)


# ------------------------------------------------------------------------------------ concurrency


def _enroll_in_thread(gw_app, tok: str, results: list, i: int, barrier: threading.Barrier) -> None:
    from fastapi.testclient import TestClient

    with TestClient(gw_app, base_url="https://gateway") as client:
        barrier.wait(15)
        results[i] = post_enroll(client, tok, hostname=f"race-{i}")


def test_two_concurrent_transactions_at_49_of_50_admit_exactly_one(fleet, gw, monkeypatch):
    """Different tenants, distinct grants. Both transactions hold their own grant/link/token locks and meet at the
    admission; the installation lock lets one through and the other counts AFTER it committed."""
    from openedr.gateway.app import app as gateway_app

    a, b = make_tenant(), make_tenant()
    fill(a, 49)
    grants = [make_grant(a)[0], make_grant(b)[0]]
    meet = threading.Barrier(2)
    real_admit = seats.admit
    waits: list[float] = []

    def meeting_admit(db, *, replaces):
        meet.wait(15)  # both transactions are open (grants consumed in them) right before the decision
        t0 = time.monotonic()
        decision = real_admit(db, replaces=replaces)
        waits.append(time.monotonic() - t0)
        return decision

    monkeypatch.setattr(seats, "admit", meeting_admit)
    start = threading.Barrier(2)
    results: list[Any] = [None, None]
    threads = [
        threading.Thread(target=_enroll_in_thread, args=(gateway_app, grants[i], results, i, start)) for i in range(2)
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join(30)
    statuses = sorted(r.status_code for r in results)
    assert statuses == [200, 409], [r.text for r in results]
    assert used() == 50
    loser = next(i for i, r in enumerate(results) if r.status_code == 409)
    assert code(results[loser]) == "seat_limit_reached"
    # The refused grant is untouched and works as soon as a seat exists.
    with session_scope() as db:
        g = db.execute(
            select(InstallGrant).where(InstallGrant.token_hash == hash_credential(grants[loser]))
        ).scalar_one()
        assert g.used_at is None
        db.execute(
            update(Device).where(Device.tenant_id == a, Device.hostname == f"{FILL_HOST}-0").values(state="revoked")
        )
    monkeypatch.setattr(seats, "admit", real_admit)
    assert post_enroll(gw, grants[loser]).status_code == 200
    assert used() == 50


def test_many_concurrent_enrollments_never_pass_the_cap(fleet, monkeypatch):
    from openedr.gateway.app import app as gateway_app

    tenants = [make_tenant() for _ in range(6)]
    fill(tenants[0], 44)
    toks = [make_enrollment_token(t) for t in tenants for _ in range(2)]  # 12 contenders for 6 seats
    start = threading.Barrier(len(toks))
    results: list[Any] = [None] * len(toks)
    threads = [
        threading.Thread(target=_enroll_in_thread, args=(gateway_app, toks[i], results, i, start))
        for i in range(len(toks))
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join(60)
    assert sorted({r.status_code for r in results}) == [200, 409]
    assert sum(r.status_code == 200 for r in results) == 6
    assert used() == 50


def test_a_race_with_a_retirement_never_admits_above_the_cap(fleet, gw):
    t = make_tenant()
    ids = fill(t, 50)
    tok = make_enrollment_token(t)
    # The retirement is in flight (its transaction has not committed): the admission still sees 50 and refuses.
    holder_ready, finish = threading.Event(), threading.Event()

    def retire() -> None:
        with session_scope() as db:
            db.execute(update(Device).where(Device.id == ids[0]).values(state="revoked"))
            holder_ready.set()
            finish.wait(10)

    th = threading.Thread(target=retire)
    th.start()
    assert holder_ready.wait(10)
    try:
        assert post_enroll(gw, tok).status_code == 409
    finally:
        finish.set()
        th.join()
    assert used() == 49
    assert post_enroll(gw, tok).status_code == 200  # the committed retirement freed it; the token is intact
    assert used() == 50


@pytest.mark.parametrize(("swap_seats", "expected"), [(60, 200), (10, 409)])
def test_a_license_swap_during_an_enrollment_is_seen_whole(fleet, gw, swap_seats, expected):
    """The installation lock is held (as ``licensing.install`` holds it) while the enrollment arrives; the license is
    replaced and committed under it; the enrollment then decides with the NEW license, never a mix."""
    t = make_tenant()
    fill(t, 50)
    holder_ready, finish = threading.Event(), threading.Event()
    new_token = token(seats=swap_seats, plan="edr_team", product="edr")

    def swap() -> None:
        with session_scope() as db:
            row = seats.lock_installation(db)
            holder_ready.set()
            finish.wait(10)
            row.token = new_token
            row.installed_at = utc_now()

    th = threading.Thread(target=swap)
    th.start()
    assert holder_ready.wait(10)
    result: list[Any] = []
    enrolling = threading.Thread(target=lambda: result.append(post_enroll(gw, make_enrollment_token(t))))
    enrolling.start()
    time.sleep(0.5)
    assert enrolling.is_alive()  # blocked on the installation lock
    finish.set()
    th.join()
    enrolling.join(15)
    assert result[0].status_code == expected


# ---------------------------------------------------------------------------------------- preflights


def test_linux_preflight_is_indicative_and_leaves_the_grant_usable(fleet, gw):
    t = make_tenant()
    ids = fill(t, 50, last_seen_at=utc_now())
    grant, _ = make_grant(t)
    with session_scope() as db:
        gid = db.execute(select(InstallGrant.id).where(InstallGrant.token_hash == hash_credential(grant))).scalar_one()
    r = gw.get(f"/install/check/{gid}")
    assert r.status_code == 409 and code(r) == "seat_limit_reached"
    set_mode("observe")
    assert gw.get(f"/install/check/{gid}").status_code == 200  # observe: nothing refused
    set_mode("enforce")
    with session_scope() as db:  # a quiet device in the tenant: this could be a reinstall, /enroll decides
        db.execute(update(Device).where(Device.id == ids[0]).values(last_seen_at=utc_now() - timedelta(days=3)))
    assert gw.get(f"/install/check/{gid}").status_code == 200
    store_license(token(), installed_at=utc_now() + timedelta(days=3))
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == ids[0]).values(last_seen_at=utc_now()))
    r = gw.get(f"/install/check/{gid}")
    assert r.status_code == 503 and code(r) == "enrollment_unavailable" and "retry-after" in r.headers


def test_the_installer_script_tells_a_seat_refusal_from_a_dead_link():
    from openedr import install_script

    for part in (install_script.ACQUIRE_THIN, install_script.ACQUIRE_FULL):
        assert '"$CHECK_CODE" = 409' in part and "licença" in part


def test_windows_claim_preflight_refuses_before_taking_a_use_or_minting_a_grant(fleet, gw):
    t = make_tenant()
    fill(t, 50)
    secret = new_credential("oil")
    tok = make_enrollment_token(t)
    with session_scope() as db:
        tid = db.execute(
            select(EnrollmentToken.id).where(EnrollmentToken.token_hash == hash_credential(tok))
        ).scalar_one()
        db.add(
            InstallLink(
                tenant_id=t,
                enrollment_token_id=tid,
                name="win",
                secret_digest=hash_credential(secret),
                expires_at=utc_now() + timedelta(hours=2),
                max_uses=1,
            )
        )
    body = {
        "token": secret,
        "hostname": "win-1",
        "machine_id": secrets.token_hex(16),
        "os_version": "10.0.26100",
        "is_server": False,
        "arch": "x86_64",
    }
    r = gw.post("/install/windows/claim", json=body)
    assert r.status_code == 409 and code(r) == "seat_limit_reached"
    with session_scope() as db:
        link = db.execute(select(InstallLink).where(InstallLink.tenant_id == t)).scalar_one()
        assert link.uses == 0
        assert db.scalar(select(func.count()).select_from(InstallGrant).where(InstallGrant.link_id == link.id)) == 0
    # Below the cap the preflight passes (the claim then goes on to the signer, which this suite does not run).
    with session_scope() as db:
        db.execute(update(Device).where(Device.tenant_id == t).values(state="revoked"))
    assert gw.post("/install/windows/claim", json=body).status_code != 409


# --------------------------------------------------------------------------------------- continuity


def _continuity_checks(api, gw, device: dict[str, Any], admin: dict[str, str]) -> None:
    """Everything an enrolled agent does, in one place: refresh, telemetry, policy, signed action + ack."""
    did = device["device_id"]
    r = gw.post(f"/devices/{did}/session", headers=bearer(device), json={})
    assert r.status_code == 200, r.text
    device["session_bearer"] = r.json()["session_bearer"]
    body, headers = feed_request(
        device,
        [
            {
                "query": "process_events",
                "timestamp": int(time.time()),
                "columns": {"pid": "1", "path": "/bin/true", "cmdline": "true", "uid": "0"},
            }
        ],
        batch_id=int(time.time() * 1000) % 10_000_000,
    )
    assert gw.post(f"/devices/{did}/feeds/process_events", content=body, headers=headers).status_code == 202
    assert gw.get(f"/devices/{did}/policy", headers=bearer(device)).status_code in (200, 404)
    r = api.post(
        f"/api/devices/{did}/actions",
        headers=admin,
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": False}, "reason": "continuity check"},
    )
    assert r.status_code == 201, r.text
    action_id = r.json()["id"]
    from openedr.models import Action

    with session_scope() as db:
        db.execute(
            update(Action).where(Action.id == uuid.UUID(action_id)).values(envelope={"version": 1, "note": "signed"})
        )
    polled = gw.get(f"/devices/{did}/commands/applications/ISOLATION;AV;CORE", headers=bearer(device))
    assert polled.status_code == 200 and [c["id"] for c in polled.json()["commands"]] == [action_id]
    ack = gw.post(
        f"/devices/{did}/commands/{action_id}/ack",
        json={"status": "succeeded", "code": 0, "summary": "ok"},
        headers=bearer(device),
    )
    assert ack.status_code == 200
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(did))
        assert d.state == "active"
        assert (
            db.scalar(
                select(func.count())
                .select_from(DeviceSession)
                .where(DeviceSession.device_id == d.id, DeviceSession.revoked_at.is_(None))
            )
            >= 1
        )


@pytest.mark.parametrize(
    "scenario",
    ["removed", "expired_past_grace", "other_product", "downgrade_to_one_seat", "clock_inconsistent", "enforce_at_cap"],
)
def test_enrolled_agents_keep_working_in_every_license_state(fleet, api, gw, scenario):
    """With agents enrolled and enforcement ON, expire or remove the license (or break the clock, or downgrade it):
    refresh, telemetry, policy and a signed action keep working; the fleet is intact; no session is revoked."""
    t = make_tenant()
    _, admin_name = make_user(t, "admin")
    admin = auth(login(api, admin_name))
    devices = [
        enroll(gw, make_enrollment_token(t), hostname=f"agent-{i}", machine_id=secrets.token_hex(16)) for i in range(3)
    ]
    now = int(time.time())
    if scenario == "removed":
        store_license(None)
    elif scenario == "expired_past_grace":
        store_license(token(iat=now - 400 * DAY, exp=now - 60 * DAY))
    elif scenario == "other_product":
        store_license(token(plan="starter", features=["multi_tenant"], seats=500))
    elif scenario == "downgrade_to_one_seat":
        store_license(token(product="edr", plan="edr_team", seats=1))
    elif scenario == "clock_inconsistent":
        store_license(token(), installed_at=utc_now() + timedelta(days=10))
    else:
        fill(t, 50)
    with session_scope() as db:
        before = db.scalar(
            select(func.count())
            .select_from(DeviceSession)
            .where(DeviceSession.tenant_id == t, DeviceSession.revoked_at.is_not(None))
        )
    # New enrollment is paused / refused ...
    r = post_enroll(gw, make_enrollment_token(t), hostname="newcomer")
    assert r.status_code in (409, 503)
    # ... and a "restart" of the gateway changes nothing for the enrolled ones.
    from fastapi.testclient import TestClient

    from openedr.gateway.app import app as gateway_app

    with TestClient(gateway_app, base_url="https://gateway") as restarted:
        for device in devices:
            _continuity_checks(api, restarted, device, admin)
    with session_scope() as db:
        after = db.scalar(
            select(func.count())
            .select_from(DeviceSession)
            .where(DeviceSession.tenant_id == t, DeviceSession.revoked_at.is_not(None))
        )
        # only the rotations of the refreshes above (each one revokes its predecessor as "rotated")
        reasons = set(
            db.scalars(
                select(DeviceSession.revoke_reason).where(
                    DeviceSession.tenant_id == t, DeviceSession.revoked_at.is_not(None)
                )
            )
        )
    assert reasons <= {"rotated"} and after >= before
    assert db_states(t) == {"active": 3}


def db_states(tenant: uuid.UUID) -> dict[str, int]:
    with session_scope() as db:
        rows = db.execute(
            select(Device.state, func.count())
            .where(Device.tenant_id == tenant, Device.hostname.like("agent-%"))
            .group_by(Device.state)
        ).all()
        return {s: int(n) for s, n in rows}


def test_a_commercial_refusal_is_never_an_answer_an_agent_reads_as_removal(fleet, gw):
    """The agents classify 401/403 as a refused credential, 410 as removal and 408/425/429/5xx as transient; 409 is a
    permanent enrollment failure that wipes nothing. The codes used here must stay out of the first two groups."""
    t = make_tenant()
    fill(t, 50)
    refused = post_enroll(gw, make_enrollment_token(t))
    store_license(token(), installed_at=utc_now() + timedelta(days=3))
    unavailable = post_enroll(gw, make_enrollment_token(t))
    assert refused.status_code == 409 and unavailable.status_code == 503
    for r in (refused, unavailable):
        assert r.status_code not in (401, 403, 410)
        assert "code" not in r.json() and code(r) in {"seat_limit_reached", "enrollment_unavailable"}


# ------------------------------------------------------------------------------------------ migration


def test_migration_0046_backfill_is_additive_reversible_and_touches_no_device():
    import os

    from alembic import command
    from sqlalchemy import create_engine

    from openedr.cli import _alembic
    from openedr.db import _session_factory, get_engine
    from tests.conftest import _OWNER_URL

    t = make_tenant()
    ids = fill(t, 4) + fill(t, 2, "blocked") + fill(t, 3, "revoked")
    with session_scope() as db:
        states_before = dict(db.execute(select(Device.state, func.count()).group_by(Device.state)).all())
        expected_baseline = int(
            db.scalar(select(func.count()).select_from(Device).where(Device.state.in_(("active", "blocked")))) or 0
        )
        sessions_before = db.scalar(select(func.count()).select_from(DeviceSession))
    app_url = os.environ["OPENEDR_DATABASE_URL"]
    os.environ["OPENEDR_DATABASE_URL"] = _OWNER_URL
    get_settings.cache_clear()
    cfg = _alembic()
    owner = create_engine(_OWNER_URL)
    try:
        command.downgrade(cfg, "0045")
        with owner.connect() as c:
            cols = {
                r[0]
                for r in c.execute(
                    text("SELECT column_name FROM information_schema.columns WHERE table_name='platform_license'")
                )
            }
            assert not {"seat_mode", "seat_cohort", "seat_enforce_from"} & cols
            assert c.execute(text("SELECT to_regclass('ix_device_seat_occupying')")).scalar() is None
        command.upgrade(cfg, "head")
        with owner.connect() as c:
            row = c.execute(
                text(
                    "SELECT seat_mode, seat_cohort, seat_baseline_devices, seat_observed_total, seat_refused_total "
                    "FROM platform_license WHERE id = 1"
                )
            ).one()
            assert row.seat_mode == "observe" and row.seat_cohort == "legacy"
            assert row.seat_baseline_devices == expected_baseline and (
                row.seat_observed_total,
                row.seat_refused_total,
            ) == (0, 0)
            states_after = dict(c.execute(text("SELECT state, count(*) FROM device GROUP BY state")).all())
            assert states_after == states_before  # no device row moved
            assert c.execute(text("SELECT count(*) FROM device_session")).scalar() == sessions_before
            assert c.execute(text("SELECT to_regclass('ix_device_seat_occupying')")).scalar() is not None
    finally:
        owner.dispose()
        os.environ["OPENEDR_DATABASE_URL"] = app_url
        get_settings.cache_clear()
        get_engine.cache_clear()
        _session_factory.cache_clear()
    assert len(ids) == 9
