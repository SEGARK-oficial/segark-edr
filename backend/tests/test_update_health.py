"""Update health (Onda 4, team UPD; agent contract §8.6 and §8.7, docs/features/updates.md §5.1): the
``update`` check of device_health, its SQL twin, and the device list's "desatualizado" built on it."""

import copy
import uuid
from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import device_health
from openedr.db import session_scope
from openedr.models import Device
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_gateway_status import agent_status_xml

# A healthy computerStatus (every attribute a string, as crate 14 writes it), so the update check is the
# only one that can move the overall state.
HEALTHY: dict[str, Any] = {
    "timestamp": "2026-10-23T10:00:00Z",
    "sensorHealth": {"state": "connected", "programsAttached": "159", "lostSamples": "0", "exportDropped": "0"},
    "logSources": {"sources": "0", "active": "0"},
    "policy": {"revApplied": "5-abc", "hasError": "false"},
    "datafeed": {"enabled": "true", "dailyDataLimitExceeded": "false", "droppedRows": "0", "pendingBatches": "0"},
}
NOW = utc_now()
STATUS_AT = NOW - timedelta(seconds=30)


def _unix(dt: datetime) -> str:
    return str(int(dt.timestamp()))


def _update(**attrs: str) -> dict[str, Any]:
    """An Onda 4 ``<update>`` that checked a minute before the status, healthy, then ``attrs``."""
    base = {
        "agentVersion": "3.2.0",
        "lastCheck": _unix(STATUS_AT - timedelta(minutes=1)),
        "lastResult": "no_change",
        "lastSuccess": _unix(STATUS_AT - timedelta(minutes=1)),
        "failStreak": "0",
        "installFailStreak": "0",
        "productMode": "auto",
    }
    return {**base, **attrs}


def _snap(update: dict[str, Any] | None) -> dict[str, Any]:
    out = copy.deepcopy(HEALTHY)
    if update is not None:
        out["update"] = update
    return out


OLD_AGENT = {"agentVersion": "3.1.0", "lastCheck": _unix(STATUS_AT), "lastResult": "ok", "lastError": ""}
# name: (enrolled before the status, <update> attributes, overall state, reason codes)
CASES: dict[str, tuple[timedelta, dict[str, Any] | None, str, list[str]]] = {
    "agent without <update>": (timedelta(days=9), None, "good", []),
    "agent before Onda 4 (no health attributes)": (timedelta(days=9), OLD_AGENT, "good", []),
    "healthy": (timedelta(days=9), _update(), "good", []),
    "first check still pending": (timedelta(hours=1), _update(lastCheck="0", lastSuccess="0"), "good", []),
    "never checked (the field defect)": (
        timedelta(hours=3),
        _update(lastCheck="0", lastSuccess="0", lastResult=""),
        "bad",
        ["update_never_checked"],
    ),
    "never checked, old agent": (
        timedelta(days=2),
        {**OLD_AGENT, "lastCheck": "0", "lastResult": ""},
        "bad",
        ["update_never_checked"],
    ),
    "garbage lastCheck reads as never": (timedelta(days=2), _update(lastCheck="soon"), "bad", ["update_never_checked"]),
    "one failure": (
        timedelta(days=9),
        _update(failStreak="1", lastResult="failed:catalog_expired"),
        "warning",
        ["update_failures"],
    ),
    "three failures": (timedelta(days=9), _update(failStreak="3"), "warning", ["update_failures"]),
    "four failures": (timedelta(days=9), _update(failStreak="4"), "bad", ["update_failing"]),
    "two installs failed": (timedelta(days=9), _update(installFailStreak="2"), "good", []),
    "three installs failed": (timedelta(days=9), _update(installFailStreak="3"), "bad", ["update_install_failing"]),
    "catalog read 71 h ago": (
        timedelta(days=9),
        _update(lastSuccess=_unix(STATUS_AT - timedelta(hours=71))),
        "good",
        [],
    ),
    "catalog read 73 h ago": (
        timedelta(days=9),
        _update(lastSuccess=_unix(STATUS_AT - timedelta(hours=73))),
        "bad",
        ["update_stale"],
    ),
    "never read the catalog, enrolled 4 days ago": (
        timedelta(days=4),
        _update(lastSuccess="0", lastResult="failed:network"),
        "bad",
        ["update_never_succeeded"],
    ),
    "never read the catalog, enrolled a day ago": (
        timedelta(days=1),
        _update(lastSuccess="0", lastResult="failed:network"),
        "good",
        [],
    ),
    "stale and failing": (
        timedelta(days=9),
        _update(lastSuccess=_unix(STATUS_AT - timedelta(days=5)), failStreak="99", installFailStreak="7"),
        "bad",
        ["update_stale", "update_failing", "update_install_failing"],
    ),
    "garbage streaks read as zero": (timedelta(days=9), _update(failStreak="-4", installFailStreak="x"), "good", []),
}


def _device(tenant: uuid.UUID, enrolled_before: timedelta, update: dict[str, Any] | None, hostname: str) -> uuid.UUID:
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=hostname,
            state="active",
            enrolled_at=STATUS_AT - enrolled_before,
            last_seen_at=STATUS_AT,
            last_status_at=STATUS_AT,
            status_snapshot=_snap(update),
        )
        db.add(d)
        db.flush()
        return d.id


@pytest.fixture(scope="module")
def case_devices() -> dict[str, uuid.UUID]:
    tenant = make_tenant()
    return {
        name: _device(tenant, enrolled, upd, f"u-{i:02d}")
        for i, (name, (enrolled, upd, *_)) in enumerate(CASES.items())
    }


@pytest.mark.parametrize("name", list(CASES))
def test_update_health_and_its_sql_twin_agree(case_devices, name):
    *_, expected, reasons = CASES[name]
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, case_devices[name])
        health = device_health.evaluate(device, NOW, timeout)
        sql_state, sql_bad = db.execute(
            select(device_health.state_expr(NOW, timeout), device_health.update_bad_expr()).where(
                Device.id == device.id
            )
        ).one()
    assert health.state == expected, health.checks
    assert sql_state == expected
    assert health.reasons == reasons
    check = next(c for c in health.checks if c.key == "update")
    assert bool(sql_bad) == (check.state == device_health.BAD)


def test_update_check_metrics_are_parsed_values():
    with session_scope() as db:
        tenant = make_tenant()
        d = db.get(Device, _device(tenant, timedelta(days=9), _update(failStreak="2", productMode="scheduled"), "m"))
        check = device_health.update_check(d)
    assert check.state == "warning" and check.codes == ["update_failures"]
    assert check.metrics["failStreak"] == 2 and check.metrics["productMode"] == "scheduled"
    assert isinstance(check.metrics["lastSuccess"], int) and check.metrics["lastResult"] == "no_change"
    with session_scope() as db:
        d = db.get(Device, _device(tenant, timedelta(days=9), _update(productMode="weekly"), "m2"))
        assert device_health.update_check(d).metrics["productMode"] is None  # only the three modes


# ------------------------------------------------------------------------------ API


def _status(device: dict[str, Any], update_xml: str) -> str:
    return agent_status_xml(device["device_id"], device["tenant_id"]).replace("<datafeed ", update_xml + "<datafeed ")


def _post(gw, device: dict[str, Any], xml: str) -> None:
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def test_the_device_api_shows_update_health_and_desatualizado_counts_it(api, gw):
    tenant = make_tenant()
    _, name = make_user(tenant, "viewer")
    viewer = login(api, name)
    token = make_enrollment_token(tenant)
    failing, never, fine = (enroll(gw, token, hostname=h) for h in ("failing", "never", "fine"))
    now = int(utc_now().timestamp())
    _post(
        gw,
        failing,
        _status(
            failing,
            f'<update agentVersion="3.2.0" pendingVersion="" contentSequence="1" content="signatures:1" '
            f'lastCheck="{now}" lastResult="failed:catalog_signature" lastError="catalog_signature" '
            f'lastErrorAt="{now}" lastSuccess="{now - 3600 * 5}" failStreak="5" installFailStreak="0" '
            f'productMode="scheduled"/>',
        ),
    )
    _post(gw, fine, _status(fine, f'<update agentVersion="3.2.0" lastCheck="{now}" lastResult="no_change"/>'))
    with session_scope() as db:  # the "never" host was enrolled 3 h ago and its updater never ran
        db.get(Device, uuid.UUID(never["device_id"])).enrolled_at = utc_now() - timedelta(hours=3)
    _post(gw, never, _status(never, '<update agentVersion="3.2.0" lastCheck="0" lastResult=""/>'))

    detail = api.get(f"/api/devices/{failing['device_id']}", headers=auth(viewer)).json()
    upd = detail["update"]
    assert upd["state"] == "outdated" and upd["health"] == {"state": "bad", "codes": ["update_failing"]}
    assert (upd["fail_streak"], upd["install_fail_streak"], upd["product_mode"]) == (5, 0, "scheduled")
    assert upd["last_success_at"] is not None and upd["last_result"] == "failed:catalog_signature"
    assert detail["health"]["state"] == "bad" and "update_failing" in detail["health"]["reasons"]
    checks = {c["key"]: c for c in detail["health"]["checks"]}
    assert checks["update"]["metrics"]["failStreak"] == 5
    never_view = api.get(f"/api/devices/{never['device_id']}", headers=auth(viewer)).json()["update"]
    assert never_view["state"] == "outdated" and never_view["health"]["codes"] == ["update_never_checked"]
    fine_view = api.get(f"/api/devices/{fine['device_id']}", headers=auth(viewer)).json()["update"]
    assert fine_view["health"] == {"state": "ok", "codes": ["update_ok"]}
    assert fine_view["fail_streak"] is None and fine_view["last_success_at"] is None  # agent before Onda 4
    assert fine_view["state"] == "unknown"  # no release selection on this platform

    # "desatualizado" (update=outdated) counts the bad check: the list, the filter and the facets agree
    listed = api.get("/api/devices", params={"update": "outdated"}, headers=auth(viewer)).json()["items"]
    assert {d["id"] for d in listed} == {failing["device_id"], never["device_id"]}
    assert {d["id"]: d["update"]["health"]["codes"] for d in listed}[never["device_id"]] == ["update_never_checked"]
    facets = api.get("/api/devices/facets", headers=auth(viewer)).json()["facets"]["update"]
    assert {f["value"]: f["count"] for f in facets}["outdated"] == 2
    bad = api.get("/api/devices", params={"health": "bad"}, headers=auth(viewer)).json()["items"]
    assert {d["id"] for d in bad} == {failing["device_id"], never["device_id"]}


def test_product_deferred_and_update_now_are_validated_and_shown(api, gw):
    """Contract §8.6 (Onda 4): ``productDeferred`` and ``updateNow`` are optional tokens, stored with the rest of
    ``<update>``; anything else (and an older agent without them) is unknown. With ``lastCheck=0`` the agent
    sends ``lastResult`` empty: never checked, no result."""
    from openedr.gateway.status_xml import parse_update

    for deferred in ("window", "paused", "scheduled"):
        assert parse_update({"productDeferred": deferred}).product_deferred == deferred
    for state in ("pending", "done", "coalesced", "paused", "expired"):
        assert parse_update({"updateNow": state}).update_now == state
    for junk in ("", " ", "WINDOW", "later", "pending;x", "x" * 300, "pendin"):
        report = parse_update({"productDeferred": junk, "updateNow": junk})
        assert (report.product_deferred, report.update_now) == (None, None), junk
    report = parse_update({"lastCheck": "0", "lastResult": ""})
    assert (report.last_check, report.last_result) == (None, None)

    tenant = make_tenant()
    viewer = login(api, make_user(tenant, "viewer")[1])
    token = make_enrollment_token(tenant)
    device, older = enroll(gw, token, hostname="new-agent"), enroll(gw, token, hostname="old-agent")
    now = int(utc_now().timestamp())
    _post(
        gw,
        device,
        _status(
            device,
            f'<update agentVersion="3.2.0" lastCheck="{now}" lastResult="no_change" lastSuccess="{now}" '
            'failStreak="0" installFailStreak="0" productMode="scheduled" productDeferred="scheduled" '
            'updateNow="pending"/>',
        ),
    )
    _post(gw, older, _status(older, f'<update agentVersion="3.1.0" lastCheck="{now}" lastResult="ok"/>'))
    upd = api.get(f"/api/devices/{device['device_id']}", headers=auth(viewer)).json()["update"]
    assert (upd["product_deferred"], upd["update_now"]) == ("scheduled", "pending")
    old = api.get(f"/api/devices/{older['device_id']}", headers=auth(viewer)).json()["update"]
    assert (old["product_deferred"], old["update_now"]) == (None, None)
    # The next status replaces the element as a whole: the request was served, nothing deferred any more.
    _post(gw, device, _status(device, f'<update agentVersion="3.2.0" lastCheck="{now}" updateNow="done"/>'))
    upd = api.get(f"/api/devices/{device['device_id']}", headers=auth(viewer)).json()["update"]
    assert (upd["product_deferred"], upd["update_now"]) == (None, "done")
