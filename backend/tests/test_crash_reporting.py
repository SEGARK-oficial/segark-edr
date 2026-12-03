"""Agent crash reporting (Linux agent docs/contratos/crash-reporting.md, pacote I): ``<crashes count lastAt
lastComponent lastVersion lastLocation/>`` in every ``computerStatus``.

The backend keeps the recognised attributes only (the panic message never leaves the host and an unknown attribute
is dropped), warns for 24 h when a panic appears that the previous status did not show (``count`` grew, or
``lastAt`` moved forward at the agent's cap of 20 records), shows the record on the device page and groups the same
panic (component + version + location) across the tenant's hosts."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from openedr.db import session_scope
from openedr.device_health import CRASH_NEW, crash_news
from openedr.gateway.status_xml import parse_crashes, parse_status
from openedr.models import Device
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_gateway_status import agent_status_xml

LOCATION = "crates/linux/14_agent_daemon/x.rs:10:5"


def crashes_xml(count: int, last_at: int | None = None, extra: str = "", **attrs: str) -> str:
    if count == 0:
        return f'<crashes count="0"{extra}/>'
    values = {
        "lastComponent": "sensor-agentd",
        "lastVersion": "3.0.0",
        "lastLocation": LOCATION,
        **attrs,
    }
    rest = "".join(f' {k}="{v}"' for k, v in values.items())
    return f'<crashes count="{count}" lastAt="{last_at}"{rest}{extra}/>'


def post(gw, device: dict, fragment: str = "") -> None:
    xml = agent_status_xml(device["device_id"], device["tenant_id"]).replace(
        "</cs:computerStatus>", f"{fragment}</cs:computerStatus>"
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def snapshot(device: dict) -> dict:
    with session_scope() as db:
        return dict(db.get(Device, uuid.UUID(device["device_id"])).status_snapshot or {})


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    hosts = {name: enroll(gw, token, hostname=name) for name in ("web-1", "web-2", "db-1")}
    other = enroll(gw, make_enrollment_token(make_tenant()), hostname="other-1")
    return {"admin": login(api, make_user(tenant, "admin")[1]), "other": other, **hosts}


def _detail(api, org, device: dict) -> dict:
    r = api.get(f"/api/devices/{device['device_id']}", headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    return r.json()


def _crashes(view: dict) -> dict:
    return {c["key"]: c for c in view["health"]["checks"]}["crashes"]


# ------------------------------------------------------------------------------ parser


def test_the_parser_keeps_the_recognised_attributes_only():
    now = int(utc_now().timestamp())
    full = {
        "count": "2",
        "lastAt": str(now),
        "lastComponent": "sensor-agentd",
        "lastVersion": "3.0.0",
        "lastLocation": LOCATION,
    }
    assert parse_crashes({**full, "message": "panicked at 'secret /home/x'", "backtrace": "..."}) == full
    assert parse_crashes({"count": "0", "lastAt": str(now)}) == {"count": "0"}
    # A count that is not a number drops the content; a bad value drops that attribute only.
    assert parse_crashes({"count": "-1", "lastComponent": "x"}) == {}
    assert parse_crashes({"count": "two"}) == {}
    assert parse_crashes({"count": "9999999"}) == {}
    assert parse_crashes("x") == {}
    assert parse_crashes(
        {"count": "1", "lastAt": "0", "lastComponent": "a b", "lastVersion": "<1>", "lastLocation": "x\ny:1:2"}
    ) == {"count": "1"}
    # A cargo registry path (absolute) is a valid location.
    registry = "/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.40.0/src/runtime/x.rs:12:9"
    assert parse_crashes({"count": "1", "lastLocation": registry})["lastLocation"] == registry
    assert parse_crashes({"count": "1", "lastLocation": "x" * 257}) == {"count": "1"}


def test_the_platform_record_cannot_come_from_the_agent(gw, org):
    """``crashNew`` is the gateway's own view: an element with that name from the agent is ignored."""
    now = int(utc_now().timestamp())
    xml = agent_status_xml(org["web-1"]["device_id"], org["web-1"]["tenant_id"]).replace(
        "</cs:computerStatus>", f'<crashNew at="{now}" from="0" to="9"/>{crashes_xml(0)}</cs:computerStatus>'
    )
    report = parse_status(xml.encode())
    assert "crashNew" not in report.extensions and report.extensions["crashes"] == {"count": "0"}
    post(gw, org["web-1"], f'<crashNew at="{now}" from="0" to="9"/>{crashes_xml(0)}')
    assert CRASH_NEW not in snapshot(org["web-1"])


def test_crash_news_rules():
    now = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
    stamp = int(now.timestamp())
    record = {"at": str(stamp), "from": "1", "to": "2"}
    one = {"count": "1", "lastAt": str(stamp - 600)}
    two = {"count": "2", "lastAt": str(stamp - 60)}
    assert crash_news(one, two, None, now) == record
    assert crash_news(two, two, record, now) == record  # carried while nothing new
    assert crash_news(two, two, None, now) is None
    # At the agent's cap (20 records) the count stops growing: a newer lastAt is still a new panic.
    capped = {"count": "20", "lastAt": str(stamp - 600)}
    assert crash_news(capped, {"count": "20", "lastAt": str(stamp - 5)}, None, now) == {
        "at": str(stamp),
        "from": "20",
        "to": "20",
    }
    # Fewer records (the state directory was cleaned, a reinstall) is not a new panic.
    assert crash_news(two, one, None, now) is None
    # No previous <crashes>: only a panic of the last 24 h counts.
    assert crash_news(None, two, None, now) == {"at": str(stamp), "from": "0", "to": "2"}
    old = {"count": "2", "lastAt": str(stamp - 25 * 3600)}
    assert crash_news(None, old, None, now) is None
    assert crash_news({}, {"count": "0"}, None, now) is None
    # The agent stopped reporting <crashes> (a downgrade): the record goes with it.
    assert crash_news(two, None, record, now) is None
    assert crash_news(two, {}, record, now) is None
    # A garbage carried record keeps the known keys only.
    assert crash_news(two, two, {"at": "1", "evil": "x"}, now) == {"at": "1"}


# ------------------------------------------------------------------------------ gateway and device page


def test_a_new_panic_warns_for_a_day_and_shows_on_the_device_page(api, gw, org):
    web = org["web-1"]
    now = int(utc_now().timestamp())
    post(gw, web)  # an agent before crash reporting
    check = _crashes(_detail(api, org, web))
    assert check["state"] == "off" and check["codes"] == ["crashes_unreported"]

    post(gw, web, crashes_xml(0))
    view = _detail(api, org, web)
    assert _crashes(view)["state"] == "ok" and _crashes(view)["codes"] == ["no_crashes"]
    assert view["crash_peers"] is None

    post(gw, web, crashes_xml(1, now - 30, extra=' message="panicked at secret"'))
    view = _detail(api, org, web)
    check = _crashes(view)
    assert check["state"] == "warning" and check["codes"] == ["crash_new"]
    assert "crash_new" in view["health"]["reasons"] and view["health"]["state"] == "warning"
    assert check["metrics"] == {
        "crashCount": 1,
        "lastCrashAt": now - 30,
        "crashComponent": "sensor-agentd",
        "crashVersion": "3.0.0",
        "crashLocation": LOCATION,
        "newCrashAt": check["metrics"]["newCrashAt"],
    }
    assert check["metrics"]["newCrashAt"] >= now
    assert "message" not in snapshot(web)["crashes"]  # never stored
    assert view["crash_peers"] == 1

    # The same record on the next status: still the same new panic (carried), not a second one.
    first = snapshot(web)[CRASH_NEW]
    post(gw, web, crashes_xml(1, now - 30))
    assert snapshot(web)[CRASH_NEW] == first
    assert _crashes(_detail(api, org, web))["state"] == "warning"

    # A day later (the reference is the status), the old record alone is OK.
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(web["device_id"]))
        d.status_snapshot = {**d.status_snapshot, CRASH_NEW: {**first, "at": str(int(first["at"]) - 25 * 3600)}}
    check = _crashes(_detail(api, org, web))
    assert check["state"] == "ok" and check["codes"] == ["crashes_recorded"]

    # Another panic: the count grew.
    post(gw, web, crashes_xml(2, now - 5))
    assert snapshot(web)[CRASH_NEW]["from"] == "1" and snapshot(web)[CRASH_NEW]["to"] == "2"
    assert _crashes(_detail(api, org, web))["state"] == "warning"

    # The agent stopped reporting <crashes>: nothing to judge.
    post(gw, web)
    assert CRASH_NEW not in snapshot(web)
    assert _crashes(_detail(api, org, web))["state"] == "off"


def test_the_first_report_of_an_old_panic_is_not_new(api, gw, org):
    old = int((utc_now() - timedelta(days=3)).timestamp())
    post(gw, org["web-2"], crashes_xml(3, old))
    check = _crashes(_detail(api, org, org["web-2"]))
    assert check["state"] == "ok" and check["codes"] == ["crashes_recorded"] and check["metrics"]["crashCount"] == 3


def test_the_same_panic_is_grouped_across_hosts_of_the_tenant(api, gw, org):
    now = int(utc_now().timestamp())
    post(gw, org["web-1"], crashes_xml(1, now - 100))
    post(gw, org["web-2"], crashes_xml(4, now - 10))
    post(gw, org["db-1"], crashes_xml(1, now - 50, lastVersion="3.0.1", lastLocation="crates/linux/x.rs:1:1"))
    post(gw, org["other"], crashes_xml(1, now - 1))  # another tenant: never counted
    r = api.get("/api/devices/crash-groups", headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    assert [(i["component"], i["version"], i["location"], i["devices"]) for i in items] == [
        ("sensor-agentd", "3.0.0", LOCATION, 2),
        ("sensor-agentd", "3.0.1", "crates/linux/x.rs:1:1", 1),
    ]
    assert items[0]["last_at"] == datetime.fromtimestamp(now - 10, UTC).isoformat().replace("+00:00", "Z")
    assert _detail(api, org, org["web-1"])["crash_peers"] == 2
    assert _detail(api, org, org["db-1"])["crash_peers"] == 1
    # A host whose records were cleaned leaves the group.
    post(gw, org["web-2"], crashes_xml(0))
    assert _detail(api, org, org["web-1"])["crash_peers"] == 1
    assert api.get("/api/devices/crash-groups").status_code == 401
