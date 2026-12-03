"""Usage report (usage_report.py, contract §6): on demand, shown in full before download, monotonic ``seq``,
gaps, counters only, never sent. Real PostgreSQL."""

import json
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update

from openedr import install_identity as ident
from openedr import usage_report
from openedr.db import session_scope
from openedr.models import AuditEvent, Device, PlatformLicense, UsageReport
from openedr.timeutil import utc_now
from tests.conftest import auth, login, make_tenant, make_user
from tests.test_licensing_v2 import audit_actions, install, last_id, lic_jws, no_network
from tests.test_licensing_v2 import v2 as v2
from tests.test_seats import fleet as fleet

__all__ = ["no_network"]


def admin(api) -> dict[str, str]:
    return auth(login(api, make_user(make_tenant(), "admin", platform_admin=True)[1]))


def device(tenant, *, hostname: str, enrolled, state: str = "active", changed=None) -> None:
    with session_scope() as db:
        db.add(
            Device(
                tenant_id=tenant,
                hostname=hostname,
                state=state,
                enrolled_at=enrolled,
                state_changed_at=changed,
                last_seen_at=enrolled,
            )
        )


def set_cursor(start, refused_total: int = 0, mark: int = 0) -> None:
    with session_scope() as db:
        db.execute(
            update(PlatformLicense)
            .where(PlatformLicense.id == 1)
            .values(usage_last_end=start, seat_refused_total=refused_total, usage_refusals_mark=mark)
        )


@pytest.fixture
def licensed(v2, fleet):
    install(lic_jws(v2, seats=100, rev=1))
    with session_scope() as db:
        # The report aggregates the whole installation and earlier tests leave devices behind: move every retired or
        # "future" one out of any period these tests look at (their history is of no use to anything else).
        db.execute(
            update(Device)
            .where((Device.state.not_in(["active", "blocked"])) | (Device.enrolled_at > utc_now()))
            .values(enrolled_at=utc_now() - timedelta(days=4000), state_changed_at=utc_now() - timedelta(days=3999))
        )
        db.query(UsageReport).delete()
        db.execute(update(PlatformLicense).values(usage_seq=0, usage_last_end=None, usage_refusals_mark=0))
    yield v2


def minutes(base, n: int):
    return base + timedelta(minutes=n)


def test_the_counters_come_from_the_device_history_with_the_single_seat_definition(licensed, api):
    h = admin(api)
    start = (utc_now() - timedelta(minutes=100)).replace(microsecond=0)
    set_cursor(start, refused_total=7, mark=2)
    t = make_tenant()
    device(t, hostname="d-before-active", enrolled=start - timedelta(hours=1))  # holds a seat at the start
    device(
        t,
        hostname="e-before-gone",
        enrolled=start - timedelta(hours=2),
        state="deregistered",
        changed=minutes(start, 40),
    )
    device(t, hostname="a-new", enrolled=minutes(start, 10))
    device(t, hostname="b-new-gone", enrolled=minutes(start, 20), state="revoked", changed=minutes(start, 30))
    device(t, hostname="c-blocked", enrolled=minutes(start, 25), state="blocked")  # a blocked device keeps its seat
    device(
        t,
        hostname="old-terminal",
        enrolled=start - timedelta(hours=3),
        state="revoked",
        changed=start - timedelta(hours=2),
    )
    r = api.post("/api/license/usage-report/preview", headers=h, json={})
    assert r.status_code == 200, r.text
    p = r.json()["payload"]
    assert p["period_start"] == ident.rfc3339(start) and p["seq"] == 1
    assert (p["seats_start"], p["seats_end"]) == (2, 3)  # start: d + e; end: d + a + c
    assert (p["admissions"], p["retirements"]) == (3, 2)  # a, b, c in; b, e out
    assert p["peak_concurrent"] == 5  # d, e, a, b, c at the same time (minute 25-30)
    assert p["refusals"] == 5  # refused since the previous report: 7 - 2
    assert p["gaps"] == [] and p["kind"] == "segark-edr-usage" and p["v"] == 1
    assert p["license_jti"] == "lic-test-0001"


def test_preview_consumes_nothing_and_generation_is_monotonic_signed_and_audited(licensed, api):
    h = admin(api)
    t = make_tenant()
    set_cursor(utc_now() - timedelta(hours=2))
    device(t, hostname="host-secret-name", enrolled=utc_now() - timedelta(hours=1))
    first_preview = api.post("/api/license/usage-report/preview", headers=h, json={}).json()["payload"]
    again = api.post("/api/license/usage-report/preview", headers=h, json={}).json()["payload"]
    assert first_preview["seq"] == again["seq"] == 1
    with session_scope() as db:
        assert db.scalar(select(func.count()).select_from(UsageReport)) == 0
        assert db.get(PlatformLicense, 1).usage_seq == 0
    before = last_id()
    r = api.post("/api/license/usage-report", headers=h, json={})
    assert r.status_code == 200, r.text
    doc = r.json()
    payload = doc["payload"]
    assert payload["seq"] == 1 and set(payload) == set(first_preview)
    with session_scope() as db:
        pub = db.get(PlatformLicense, 1).install_pubkey
    assert ident.verify_document(doc, pub) == payload
    second = api.post("/api/license/usage-report", headers=h, json={}).json()["payload"]
    assert second["seq"] == 2 and second["period_start"] == payload["period_end"]  # each starts where the last ended
    assert second["admissions"] == 0 and second["retirements"] == 0
    listing = api.get("/api/license/usage-reports", headers=h).json()["reports"]
    assert [x["seq"] for x in listing] == [2, 1]
    assert api.get("/api/license/usage-reports/1", headers=h).json() == doc  # downloadable again, byte for byte
    assert api.get("/api/license/usage-reports/9", headers=h).status_code == 404
    assert audit_actions(before).count("license.usage_report") == 2
    # counters only: nothing that identifies an endpoint, host, address or person
    text = json.dumps(doc)
    for forbidden in ("host-secret-name", "hostname", "127.0.0.1", "testclient", "@", "machine"):
        assert forbidden not in text
    with session_scope() as db:
        event = db.scalars(select(AuditEvent).where(AuditEvent.action == "license.usage_report")).first()
        assert "host-secret-name" not in json.dumps(event.detail)


def test_a_seq_is_never_reused_even_after_the_reports_are_deleted(licensed, api):
    h = admin(api)
    api.post("/api/license/usage-report", headers=h, json={})
    api.post("/api/license/usage-report", headers=h, json={})
    with session_scope() as db:
        db.query(UsageReport).delete()
    third = api.post("/api/license/usage-report", headers=h, json={}).json()["payload"]
    assert third["seq"] == 3


def test_gaps_are_detected_for_the_clock_and_declared_for_restore_and_missing(licensed, api):
    h = admin(api)
    # the previous report ends in the future: the clock went back
    future = (utc_now() + timedelta(days=2)).replace(microsecond=0)
    set_cursor(future)
    p = api.post("/api/license/usage-report/preview", headers=h, json={}).json()["payload"]
    assert [g["reason"] for g in p["gaps"]] == ["clock"] and p["gaps"][0]["to"] == ident.rfc3339(future)
    assert p["period_start"] == p["period_end"] == ident.rfc3339(future)  # no negative period
    set_cursor(utc_now() - timedelta(days=1))
    declared = [
        {"from": "2026-11-01T00:00:00Z", "to": "2026-11-03T00:00:00Z", "reason": "restore"},
        {"from": "2026-11-05T00:00:00Z", "to": "2026-11-06T00:00:00Z", "reason": "missing"},
    ]
    p = api.post("/api/license/usage-report", headers=h, json={"gaps": declared}).json()["payload"]
    assert [g["reason"] for g in p["gaps"]] == ["restore", "missing"]
    assert all(g["from"].endswith("Z") and g["to"].endswith("Z") for g in p["gaps"])
    # a device enrolled "in the future" is a clock gap too
    t = make_tenant()
    device(t, hostname="from-the-future", enrolled=utc_now() + timedelta(days=3))
    p = api.post("/api/license/usage-report/preview", headers=h, json={}).json()["payload"]
    assert any(g["reason"] == "clock" for g in p["gaps"])


@pytest.mark.parametrize(
    "gap",
    [
        {"from": "2026-11-03T00:00:00Z", "to": "2026-11-01T00:00:00Z", "reason": "restore"},
        {
            "from": "2026-11-01T00:00:00Z",
            "to": "2026-11-03T00:00:00Z",
            "reason": "clock",
        },  # clock is detected, not declared
        {"from": "yesterday", "to": "2026-11-03T00:00:00Z", "reason": "missing"},
        {"from": "2026-11-01T00:00:00", "to": "2026-11-03T00:00:00Z", "reason": "missing"},  # no zone
    ],
)
def test_declared_gaps_are_validated(licensed, api, gap):
    h = admin(api)
    r = api.post("/api/license/usage-report/preview", headers=h, json={"gaps": [gap]})
    assert r.status_code in (400, 422), r.text
    with session_scope() as db:
        assert db.scalar(select(func.count()).select_from(UsageReport)) == 0


def test_without_a_license_or_an_identity_there_is_nothing_to_report(v2, fleet, api):
    h = admin(api)
    with session_scope() as db:
        db.execute(update(PlatformLicense).where(PlatformLicense.id == 1).values(token=None, jti=None))
    r = api.post("/api/license/usage-report/preview", headers=h, json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "usage_no_license"
    install(lic_jws(v2, seats=10, rev=1))
    from tests.test_licensing_v2 import clear_identity

    clear_identity()
    r = api.post("/api/license/usage-report", headers=h, json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "usage_no_identity"


def test_only_license_admins_can_read_or_make_reports(licensed, api):
    _, name = make_user(make_tenant(), "analyst")
    h = auth(login(api, name))
    for call in (
        lambda: api.post("/api/license/usage-report/preview", headers=h, json={}),
        lambda: api.post("/api/license/usage-report", headers=h, json={}),
        lambda: api.get("/api/license/usage-reports", headers=h),
        lambda: api.get("/api/license/usage-reports/1", headers=h),
    ):
        assert call().status_code == 403


def test_the_cli_previews_and_generates(licensed, tmp_path, capsys):
    from openedr import cli

    assert cli.main(["usage-report", "--preview"]) == 0
    assert json.loads(capsys.readouterr().out)["payload"]["seq"] == 1
    out = tmp_path / "usage.json"
    before = last_id()
    assert (
        cli.main(["usage-report", "--out", str(out), "--gap", "2026-11-01T00:00:00Z,2026-11-02T00:00:00Z,restore"]) == 0
    )
    doc = json.loads(out.read_text())
    assert doc["payload"]["seq"] == 1 and doc["payload"]["gaps"][0]["reason"] == "restore"
    with session_scope() as db:
        assert ident.verify_document(doc, db.get(PlatformLicense, 1).install_pubkey) == doc["payload"]
    assert "license.usage_report" in audit_actions(before)
    assert cli.main(["usage-report", "--gap", "bad"]) == 2


def test_the_report_makes_no_network_io(licensed, api, no_network):
    h = admin(api)
    assert api.post("/api/license/usage-report/preview", headers=h, json={}).status_code == 200
    assert api.post("/api/license/usage-report", headers=h, json={}).status_code == 200


def test_peak_counts_simultaneous_seats_and_frees_before_it_takes(licensed):
    """At the same instant a departure frees the seat before an arrival takes one (a one-for-one replacement is not a
    peak of two)."""
    start = (utc_now() - timedelta(hours=2)).replace(microsecond=0)
    t = make_tenant()
    swap = minutes(start, 30)
    device(t, hostname="old", enrolled=minutes(start, -10), state="superseded", changed=swap)
    device(t, hostname="new", enrolled=swap)
    set_cursor(start)
    with session_scope() as db:
        payload: dict[str, Any] = usage_report.preview(db)
    assert payload["peak_concurrent"] == 1 and payload["seats_start"] == 1 and payload["seats_end"] == 1
    assert (payload["admissions"], payload["retirements"]) == (1, 1)
