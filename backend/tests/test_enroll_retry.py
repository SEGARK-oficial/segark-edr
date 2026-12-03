"""Lost-answer retry of ``POST /enroll`` (gateway/enroll_retry.py, docs/features/license-seats.md): the first attempt
committed, its answer never arrived, the agent retries with the same credential from the same host. An identity that
NEVER authenticated is superseded one for one (no new seat); one that was ever used keeps the clone behavior.

Real PostgreSQL; the cap is exercised at 50/50 and 53/50."""

import secrets
import threading
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update

from openedr.db import session_scope
from openedr.gateway import pkg_access
from openedr.models import AuditEvent, Device, DevicePresence, DeviceSession, EnrollmentToken, InstallGrant
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import make_enrollment_token, make_tenant, set_presence
from tests.test_seats import bearer, code, events, fill, make_grant, post_enroll, snapshot, used
from tests.test_seats import fleet as fleet

WINDOW = get_settings().enroll_retry_window_s


def host() -> str:
    return secrets.token_hex(16)


def device_state(device_id: str) -> str:
    with session_scope() as db:
        return db.get(Device, uuid.UUID(device_id)).state


def refresh(gw, d: dict[str, Any]):
    return gw.post(f"/devices/{d['device_id']}/session", headers=bearer(d), json={})


def at_the_cap(tenant: uuid.UUID, below: int = 1) -> None:
    fill(tenant, 50 - below)


# ----------------------------------------------------------------------------------------------- direct token


def test_a_retry_with_the_same_token_and_host_supersedes_the_unused_identity_at_the_cap(fleet, gw):
    t = make_tenant()
    at_the_cap(t)  # 49: the first attempt takes the last seat
    tok = make_enrollment_token(t)
    machine = host()
    first = post_enroll(gw, tok, machine_id=machine)  # committed; the answer is "lost"
    assert first.status_code == 200 and used() == 50
    retry = post_enroll(gw, tok, machine_id=machine)
    assert retry.status_code == 200, retry.text
    assert used() == 50  # the same seat: one for one
    d1, d2 = first.json(), retry.json()
    assert d1["device_id"] != d2["device_id"]
    assert device_state(d1["device_id"]) == "superseded" and device_state(d2["device_id"]) == "active"
    # the bearer of the lost answer is not handed back, and is dead; the new one works
    assert refresh(gw, d1).status_code in (401, 410)
    assert refresh(gw, d2).status_code == 200
    detail = [e.detail for e in events("device.enroll") if e.detail.get("lost_response_retry")]
    assert (
        detail
        and detail[-1]["lost_response_retry"] == [d1["device_id"]]
        and detail[-1]["superseded"] == [d1["device_id"]]
    )


def test_a_retry_does_not_spend_a_second_use_of_a_limited_token(fleet, gw):
    t = make_tenant()
    tok = make_enrollment_token(t, max_uses=1)
    machine = host()
    assert post_enroll(gw, tok, machine_id=machine).status_code == 200
    with session_scope() as db:
        uses = db.scalar(select(EnrollmentToken.uses).where(EnrollmentToken.tenant_id == t))
    assert post_enroll(gw, tok, machine_id=machine).status_code == 200  # exhausted token, but it is a retry
    with session_scope() as db:
        assert db.scalar(select(EnrollmentToken.uses).where(EnrollmentToken.tenant_id == t)) == uses == 1
    # a different host meets the exhausted token as before
    assert post_enroll(gw, tok, machine_id=host()).status_code == 403


def test_the_retry_works_above_the_cap_too_53_of_50(fleet, gw):
    t = make_tenant()
    fill(t, 52)
    tok = make_enrollment_token(t)
    machine = host()
    assert post_enroll(gw, tok, machine_id=machine).status_code == 409  # 52/50: no seat for a new identity
    # a legacy installation is over the cap through earlier fleet; the first attempt of this host got in
    # (observe window), then the retry must not need another seat
    from tests.test_seats import set_mode

    set_mode("observe")
    assert post_enroll(gw, tok, machine_id=machine).status_code == 200 and used() == 53
    set_mode("enforce")
    assert post_enroll(gw, tok, machine_id=machine).status_code == 200
    assert used() == 53


@pytest.mark.parametrize(
    "use",
    ["status_poll", "refresh", "presence_poll", "stream", "status_report", "deregister_request", "package"],
)
def test_an_identity_that_was_ever_used_keeps_the_clone_behavior(fleet, gw, monkeypatch, use):
    t = make_tenant()
    at_the_cap(t)
    tok = make_enrollment_token(t)
    machine = host()
    first = post_enroll(gw, tok, machine_id=machine).json()
    did = uuid.UUID(first["device_id"])
    if use == "status_poll":
        assert gw.get(f"/devices/{first['device_id']}/policy", headers=bearer(first)).status_code in (200, 204, 404)
    elif use == "refresh":
        assert refresh(gw, first).status_code == 200
        first = {**first, "session_bearer": first["session_bearer"]}
    elif use == "presence_poll":
        set_presence(did, polled_at=utc_now())
    elif use == "stream":
        set_presence(did, stream_id="1.abc", stream_opened_at=utc_now())
    elif use == "status_report":
        with session_scope() as db:
            db.execute(update(Device).where(Device.id == did).values(last_status_at=utc_now()))
    elif use == "deregister_request":
        with session_scope() as db:
            db.execute(update(Device).where(Device.id == did).values(deregister_requested_at=utc_now()))
    elif use == "package":
        monkeypatch.setattr(get_settings(), "pkg_access", "strict")
        pkg_access.DENIALS.clear()
        assert gw.get(f"/pkg/{'0' * 64}.tar.gz", headers=bearer(first)).status_code == 404  # authorized, not found
    before = snapshot(t)
    retry = post_enroll(gw, tok, machine_id=machine)
    assert retry.status_code == 409 and code(retry) == "seat_limit_reached", (use, retry.text)
    assert snapshot(t) == before and used() == 50
    assert device_state(first["device_id"]) == "active"


def test_the_window_is_short(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    tok = make_enrollment_token(t)
    machine = host()
    first = post_enroll(gw, tok, machine_id=machine).json()
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(first["device_id"]))
            .values(enrolled_at=utc_now() - timedelta(seconds=WINDOW + 5))
        )
    assert post_enroll(gw, tok, machine_id=machine).status_code == 409  # too old to be a lost answer
    assert device_state(first["device_id"]) == "active"


def test_it_needs_the_same_token_and_the_same_host(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    tok = make_enrollment_token(t)
    machine = host()
    first = post_enroll(gw, tok, machine_id=machine).json()
    other_token = make_enrollment_token(t)
    assert post_enroll(gw, other_token, machine_id=machine).status_code == 409  # another credential
    assert post_enroll(gw, tok, machine_id=host()).status_code == 409  # another host
    assert post_enroll(gw, tok).status_code == 409  # no machine_id at all
    # a retry of ANOTHER tenant's token cannot reach this tenant's identity either
    t2 = make_tenant()
    assert post_enroll(gw, make_enrollment_token(t2), machine_id=machine).status_code == 409
    assert device_state(first["device_id"]) == "active" and used() == 50


# ------------------------------------------------------------------------------------------------ spent grant


def test_a_spent_grant_retried_by_the_same_host_supersedes_the_unused_identity(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    grant, link = make_grant(t)
    machine = host()
    first = post_enroll(gw, grant, machine_id=machine)
    assert first.status_code == 200 and used() == 50
    retry = post_enroll(gw, grant, machine_id=machine)
    assert retry.status_code == 200, retry.text
    assert used() == 50
    d1, d2 = first.json(), retry.json()
    assert device_state(d1["device_id"]) == "superseded" and device_state(d2["device_id"]) == "active"
    assert refresh(gw, d1).status_code in (401, 410)
    with session_scope() as db:  # the grant now names the identity that holds the seat
        g = db.scalars(select(InstallGrant).where(InstallGrant.link_id == link)).one()
        assert str(g.device_id) == d2["device_id"] and g.used_at is not None
    # the answer of the retry is lost too: a second retry, the same way (chained)
    again = post_enroll(gw, grant, machine_id=machine)
    assert again.status_code == 200 and used() == 50
    assert device_state(d2["device_id"]) == "superseded"
    assert refresh(gw, again.json()).status_code == 200


def test_a_spent_grant_is_refused_as_before_when_the_identity_was_used_or_the_host_differs(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    grant, _ = make_grant(t)
    machine = host()
    first = post_enroll(gw, grant, machine_id=machine).json()
    assert post_enroll(gw, grant, machine_id=host()).status_code == 403  # another host
    assert post_enroll(gw, grant).status_code == 403  # no machine id
    assert refresh(gw, first).status_code == 200  # the identity is in use now
    before = snapshot(t)
    again = post_enroll(gw, grant, machine_id=machine)
    assert again.status_code == 403 and code(again) == "enrollment_refused" and "session_bearer" not in again.text
    assert snapshot(t) == before and device_state(first["device_id"]) == "active"


def test_a_revoked_link_or_expired_window_stops_a_grant_retry(fleet, gw):
    from openedr.models import InstallLink

    t = make_tenant()
    grant, link = make_grant(t)
    machine = host()
    assert post_enroll(gw, grant, machine_id=machine).status_code == 200
    with session_scope() as db:
        db.execute(update(InstallLink).where(InstallLink.id == link).values(revoked_at=utc_now()))
    assert post_enroll(gw, grant, machine_id=machine).status_code == 403
    grant2, _ = make_grant(t)
    d = post_enroll(gw, grant2, machine_id=host()).json()
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(d["device_id"]))
            .values(enrolled_at=utc_now() - timedelta(seconds=WINDOW + 5))
        )
    assert post_enroll(gw, grant2, machine_id=host()).status_code == 403


def test_a_fresh_grant_is_a_new_attempt_not_a_retry(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    machine = host()
    secret = make_enrollment_token(t)
    assert post_enroll(gw, secret, machine_id=machine).status_code == 200
    grant, _ = make_grant(t)
    fresh = post_enroll(gw, grant, machine_id=machine)
    assert fresh.status_code == 409 and code(fresh) == "seat_limit_reached"  # the direct-token identity is not its


# ------------------------------------------------------------------------------------ atomicity / concurrency


def test_concurrent_retries_leave_exactly_one_identity_per_host_and_the_same_seat_count(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    tok = make_enrollment_token(t)
    machine = host()
    assert post_enroll(gw, tok, machine_id=machine).status_code == 200
    results: list[int] = []

    def attempt() -> None:
        from fastapi.testclient import TestClient

        from openedr.gateway.app import app

        with TestClient(app, base_url="https://gateway") as c:
            results.append(post_enroll(c, tok, machine_id=machine).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(5)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    assert sorted(results) == [200] * 5, results  # each retry replaced the previous unused identity
    assert used() == 50
    with session_scope() as db:
        active = db.scalar(
            select(func.count())
            .select_from(Device)
            .where(Device.tenant_id == t, Device.machine_id_hash == machine, Device.state == "active")
        )
    assert active == 1


def test_a_retry_racing_the_first_use_never_leaves_two_active_identities(fleet, gw):
    """The first request of the earlier identity and the retry at once: either the retry took the unused identity
    (it is superseded and the agent learns it with a 410), or the identity was used first and the retry is a clone
    that needs its own seat. Never two identities holding one host's seat."""
    t = make_tenant()
    at_the_cap(t)
    tok = make_enrollment_token(t)
    machine = host()
    first = post_enroll(gw, tok, machine_id=machine).json()
    out: dict[str, int] = {}

    def use() -> None:
        from fastapi.testclient import TestClient

        from openedr.gateway.app import app

        with TestClient(app, base_url="https://gateway") as c:
            out["use"] = c.get(f"/devices/{first['device_id']}/policy", headers=bearer(first)).status_code

    def retry() -> None:
        from fastapi.testclient import TestClient

        from openedr.gateway.app import app

        with TestClient(app, base_url="https://gateway") as c:
            out["retry"] = post_enroll(c, tok, machine_id=machine).status_code

    threads = [threading.Thread(target=use), threading.Thread(target=retry)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    assert used() == 50
    with session_scope() as db:
        assert (
            db.scalar(
                select(func.count())
                .select_from(Device)
                .where(Device.tenant_id == t, Device.machine_id_hash == machine, Device.state == "active")
            )
            == 1
        ) or out["retry"] == 409
    assert out["retry"] in (200, 409)


def test_a_refused_retry_is_audited_without_identities_and_changes_nothing(fleet, gw):
    t = make_tenant()
    at_the_cap(t)
    grant, _ = make_grant(t)
    machine = host()
    first = post_enroll(gw, grant, machine_id=machine).json()
    refresh(gw, first)
    with session_scope() as db:
        last = db.scalar(select(func.max(AuditEvent.id)))
    assert post_enroll(gw, grant, machine_id=machine).status_code == 403
    with session_scope() as db:
        denied = db.scalars(
            select(AuditEvent).where(
                AuditEvent.id > last, AuditEvent.action == "device.enroll", AuditEvent.outcome == "denied"
            )
        ).all()
        assert len(denied) == 1 and machine not in str(denied[0].detail)


def test_sessions_of_the_superseded_identity_are_all_revoked(fleet, gw):
    t = make_tenant()
    tok = make_enrollment_token(t)
    machine = host()
    first = post_enroll(gw, tok, machine_id=machine).json()
    post_enroll(gw, tok, machine_id=machine)
    with session_scope() as db:
        rows = db.scalars(select(DeviceSession).where(DeviceSession.device_id == uuid.UUID(first["device_id"]))).all()
        assert rows and all(r.revoked_at is not None and r.revoke_reason == "superseded" for r in rows)
        assert db.get(DevicePresence, uuid.UUID(first["device_id"])) is None
