"""Who was seen logged in on a device (openedr.device_users): the session rows the agents already send (Linux utmp/wtmp
and sshd logins in ``user_events``, Windows WTS sessions in ``windows_logged_in_users``) become the accounts of the
device and its last logged-in user, shown on the endpoint."""

import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from openedr import device_users
from openedr.db import session_scope
from openedr.models import Device, DeviceUser
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    return {
        "tenant": tenant,
        "linux": enroll(gw, make_enrollment_token(tenant), hostname="srv-1"),
        "windows": enroll(gw, make_enrollment_token(tenant), hostname="wks-1", os="windows"),
        "viewer": login(api, viewer),
    }


_batch = iter(range(1, 10_000))


def _post(gw, device, items):
    body, headers = feed_request(device, items, batch_id=next(_batch))
    r = gw.post(f"/devices/{device['device_id']}/feeds/x", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _session(what, user, tty, host, ts, uid="1000", feed="user_events"):
    code = {"login": "1112", "logout": "1113", "dead": "1106"}[what]
    return ar.item(
        feed,
        {
            "uid": uid,
            "pid": "4242",
            "message": f"{what} user={user} tty={tty} host={host} pid=4242",
            "type": code,
            "path": f"/dev/{tty}",
            "address": "" if host == "-" else host,
            "terminal": tty,
            "time": str(ts),
            "eid": f"utmp:utmp:1:{ts}:{what}:{tty}",
        },
        ts,
    )


def _ssh(user, src, ts, uid="1000"):
    return ar.item(
        "user_events",
        {
            "uid": uid,
            "pid": "900",
            "message": f"login_ok user={user} target=- src={src} port=50022 method=publickey",
            "type": "1112",
            "path": "",
            "address": src,
            "terminal": "",
            "time": str(ts),
            "eid": f"journal:1:{ts}:{user}",
        },
        ts,
    )


def _wts(user, domain, station, state, op, ts, session_id="2"):
    return ar.item(
        "windows_logged_in_users",
        {"session_id": session_id, "user": user, "domain": domain, "station": station, "state": state, "_op": op},
        ts,
    )


def _device(api, org, which):
    r = api.get(f"/api/devices/{org[which]['device_id']}", headers=auth(org["viewer"]))
    assert r.status_code == 200, r.text
    return r.json()


def _users(api, org, which):
    r = api.get(f"/api/devices/{org[which]['device_id']}/users", headers=auth(org["viewer"]))
    assert r.status_code == 200, r.text
    return r.json()


def test_an_endpoint_nobody_logged_into_says_so(api, org):
    assert _device(api, org, "linux")["last_user"] is None
    answer = _users(api, org, "linux")
    assert answer["items"] == [] and answer["total"] == 0 and answer["last_user"] is None and answer["os"] == "linux"


def test_linux_sessions_and_ssh_logins_become_the_last_user_of_the_endpoint(api, gw, org):
    now = int(time.time())
    _post(
        gw,
        org["linux"],
        [
            _session("login", "root", "tty1", "-", now - 3600, uid="0"),
            # the same SSH login twice: the sshd line, then its utmp record a second later
            _ssh("ana", "10.20.4.7", now - 600),
            _session("login", "ana", "pts/0", "10.20.4.7", now - 599),
            # not logons: a tmux pane, a failed login, sudo, a name the agent redacted
            _session("login", "ana", "pts/5", "tmux(4242).%0", now - 300),
            ar.item("user_events", {"message": "login_failed user=eve target=- src=10.9.9.9 port=1 method=password",
                                    "type": "1112", "time": str(now - 100)}, now - 100),
            ar.item("user_events", {"message": "sudo user=ana target=root src=- port=0 method=-", "type": "1123",
                                    "time": str(now - 90)}, now - 90),
            _ssh("<redacted-user>", "10.9.9.9", now - 80, uid="4294967295"),
        ],
    )  # fmt: skip
    device = _device(api, org, "linux")
    assert device["last_user"]["display"] == "ana" and device["last_user"]["kind"] == "ssh"
    assert device["last_user"]["seen_at"] == datetime.fromtimestamp(now - 599, UTC).isoformat().replace("+00:00", "Z")
    answer = _users(api, org, "linux")
    assert [u["display"] for u in answer["items"]] == ["ana", "root"] and answer["total"] == 2
    ana, root = answer["items"]
    # one account, the newest observation: SSH (the sshd line said so), from where, on which terminal
    assert (ana["kind"], ana["origin"], ana["terminal"], ana["account_id"]) == ("ssh", "10.20.4.7", "pts/0", "1000")
    assert ana["session"] == "open" and ana["last_logoff_at"] is None and ana["source"] == "utmp"
    assert (root["kind"], root["origin"], root["terminal"], root["account_id"]) == ("console", "", "tty1", "0")

    # the logout names the terminal, not the user: it ends whoever was last seen on it
    _post(gw, org["linux"], [_session("logout", "-", "pts/0", "-", now - 60)])
    ana = _users(api, org, "linux")["items"][0]
    assert ana["session"] == "closed" and ana["last_logoff_at"] is not None
    assert _users(api, org, "linux")["items"][1]["session"] == "open"  # root on tty1 is untouched
    # the last user is who logged in last, even after logging out
    assert _device(api, org, "linux")["last_user"]["display"] == "ana"


def test_the_same_logon_delivered_again_late_or_by_the_scheduled_copy_changes_nothing(api, gw, org):
    now = int(time.time())
    _post(gw, org["linux"], [_session("login", "ana", "pts/0", "10.20.4.7", now - 50)])
    first = _users(api, org, "linux")
    _post(
        gw,
        org["linux"],
        [
            # an older login of another account arrives late (wtmp replay): it is listed, but is not the last user
            _session("login", "bruno", "pts/1", "10.20.4.9", now - 5000),
            # the scheduled copy of the same table: its item time is the runner's clock, the row's own `time` is the
            # login's
            {
                **_session("login", "ana", "pts/0", "10.20.4.7", now - 50, feed="priv_login_session_events"),
                "timestamp": now,
            },
            # the sshd line of ana's login arrives after its utmp record: still one logon, and it was SSH
            _ssh("ana", "10.20.4.7", now - 51),
            # a scheduled row without a usable time is not dated by the runner's clock
            {
                **_session("login", "carla", "pts/3", "10.0.0.1", now - 40, feed="priv_login_session_events"),
                "columns": {"message": "login user=carla tty=pts/3 host=10.0.0.1 pid=1", "time": "x"},
            },
            # a row dated in the future is a clock problem, not a logon
            {
                **_session("login", "dora", "pts/4", "10.0.0.2", now + 86400, feed="priv_login_session_events"),
                "timestamp": now,
            },
            # the wtmp history query is not a source (see the module): it adds nobody
            ar.item("priv_remote_login_history",
                    {"username": "erin", "tty": "pts/9", "host": "10.0.0.3", "time": str(now - 5)}, now),
        ],
    )  # fmt: skip
    answer = _users(api, org, "linux")
    assert [u["display"] for u in answer["items"]] == ["ana", "bruno"]
    assert answer["items"][0]["last_seen_at"] == first["items"][0]["last_seen_at"]
    assert answer["items"][0]["kind"] == "ssh"
    assert _device(api, org, "linux")["last_user"]["display"] == "ana"


def test_windows_sessions_snapshot_added_and_removed(api, gw, org):
    now = int(time.time())
    _post(
        gw,
        org["windows"],
        [
            _wts("ana.souza", "CORP", "Console", "active", "snapshot", now - 7200, "1"),
            _wts("svc admin", "WKS-1", "", "disconnected", "snapshot", now - 7200, "3"),
        ],
    )
    answer = _users(api, org, "windows")
    by_name = {u["display"]: u for u in answer["items"]}
    assert set(by_name) == {"CORP\\ana.souza", "WKS-1\\svc admin"} and answer["os"] == "windows"
    assert (by_name["CORP\\ana.souza"]["kind"], by_name["CORP\\ana.souza"]["session_state"]) == ("console", "active")
    # a session that was there when the agent looked is not a logon EVENT
    assert by_name["CORP\\ana.souza"]["last_logon_at"] is None and by_name["CORP\\ana.souza"]["session"] == "open"
    assert by_name["WKS-1\\svc admin"]["kind"] == "unknown"

    # an RDP session appears, the console one ends
    _post(
        gw,
        org["windows"],
        [
            _wts("Bruno", "corp", "RDP-Tcp#4", "active", "added", now - 3600, "5"),
            _wts("ana.souza", "CORP", "Console", "active", "removed", now - 3600, "1"),
        ],
    )
    device = _device(api, org, "windows")
    assert device["last_user"]["display"] == "corp\\Bruno" and device["last_user"]["kind"] == "rdp"
    users = {u["display"]: u for u in _users(api, org, "windows")["items"]}
    assert users["corp\\Bruno"]["last_logon_at"] is not None and users["corp\\Bruno"]["terminal"] == "RDP-Tcp#4"
    assert users["CORP\\ana.souza"]["session"] == "closed" and users["CORP\\ana.souza"]["last_logoff_at"] is not None

    # the daily snapshot lists every session that exists: the ones it does not list are over. The account is one
    # whatever the case the host wrote it in, and a disconnected session keeps how it was opened.
    _post(gw, org["windows"], [_wts("bruno", "CORP", "", "disconnected", "snapshot", now - 60, "5")])
    users = {u["display"]: u for u in _users(api, org, "windows")["items"]}
    assert set(users) == {"CORP\\bruno", "CORP\\ana.souza", "WKS-1\\svc admin"}
    assert (users["CORP\\bruno"]["kind"], users["CORP\\bruno"]["session_state"]) == ("rdp", "disconnected")
    assert users["WKS-1\\svc admin"]["session"] == "closed" and users["WKS-1\\svc admin"]["session_state"] == ""


def test_a_feed_of_the_other_platform_and_untrusted_names_are_ignored(api, gw, org):
    now = int(time.time())
    _post(gw, org["linux"], [_wts("mallory", "X", "Console", "active", "snapshot", now)])
    _post(
        gw,
        org["windows"],
        [
            _session("login", "mallory", "tty1", "-", now),
            _wts("<script>alert(1)</script>", "X", "Console", "active", "snapshot", now),
            _wts("a" * 200, "X", "Console", "active", "snapshot", now),
            _wts("bad\x07name", "X", "Console", "active", "snapshot", now),
        ],
    )
    assert _users(api, org, "linux")["total"] == 0 and _users(api, org, "windows")["total"] == 0


def test_finding_the_endpoints_of_an_account(api, gw, org):
    now = int(time.time())
    _post(gw, org["linux"], [_ssh("ana", "10.20.4.7", now - 30), _session("login", "root", "tty1", "-", now - 10)])
    _post(gw, org["windows"], [_wts("Ana", "CORP", "Console", "active", "snapshot", now - 5)])
    t = org["viewer"]

    def hosts(**params):
        r = api.get("/api/devices", params=params, headers=auth(t))
        assert r.status_code == 200, r.text
        return sorted(d["hostname"] for d in r.json()["items"])

    # by account, wherever it was seen (not only as the last user): root was last on srv-1, ana was there too
    assert hosts(user="ana") == ["srv-1", "wks-1"]
    assert hosts(user="corp\\ana") == ["wks-1"]
    assert hosts(user="nobody") == []
    # the search box finds an endpoint by its last user as well as by its name
    assert hosts(q="root") == ["srv-1"] and hosts(q="CORP") == ["wks-1"] and hosts(q="wks") == ["wks-1"]
    listed = api.get("/api/devices", headers=auth(t)).json()["items"]
    assert {d["hostname"]: d["last_user"]["display"] for d in listed} == {"srv-1": "root", "wks-1": "CORP\\Ana"}
    # another organisation sees none of it
    other = make_tenant()
    _, outsider = make_user(other, "viewer")
    token = login(api, outsider)
    assert api.get("/api/devices", params={"user": "ana"}, headers=auth(token)).json()["items"] == []
    assert api.get(f"/api/devices/{org['linux']['device_id']}/users", headers=auth(token)).status_code == 404


def test_the_accounts_kept_per_device_are_bounded_and_old_ones_are_forgotten(gw, org, monkeypatch):
    now = int(time.time())
    monkeypatch.setattr(device_users, "MAX_USERS", 3)
    _post(gw, org["linux"], [_ssh(f"user{i}", "10.0.0.1", now - 100 + i) for i in range(6)])
    with session_scope() as db:
        device_id = uuid.UUID(org["linux"]["device_id"])
        names = db.execute(select(DeviceUser.name).where(DeviceUser.device_id == device_id)).scalars().all()
        assert sorted(names) == ["user3", "user4", "user5"]  # the most recently seen stay
        assert db.get(Device, device_id).last_user == "user5"
        # the sweep forgets accounts nobody has seen for a year (of every device: the count is at least these 3)
        assert device_users.purge(db, now=utc_now() + device_users.RETENTION + timedelta(days=1)) >= 3
        assert db.execute(select(DeviceUser.name).where(DeviceUser.device_id == device_id)).scalars().all() == []
        # the device keeps saying who was last, even after the accounts were forgotten
        assert db.get(Device, device_id).last_user == "user5"


def test_reading_one_row():
    now = utc_now()
    at = now - timedelta(minutes=5)
    ts = str(int(at.timestamp()))
    seen = device_users.read("user_events", {"message": "login user=ana tty=tty2 host=:0 pid=1", "time": ts}, at, now)
    assert isinstance(seen, device_users.Seen) and (seen.kind, seen.origin, seen.terminal) == ("console", "", "tty2")
    # a domain account on Linux keeps the name the host recorded
    winbind = {"message": "login user=CORP\\ana tty=pts/2 host=10.0.0.9 pid=1", "time": ts}
    domain = device_users.read("user_events", winbind, at, now)
    assert isinstance(domain, device_users.Seen) and domain.name == "CORP\\ana" and domain.kind == "remote"
    left = device_users.read("user_events", {"message": "dead user=- tty=pts/2 host=- pid=1", "time": ts}, at, now)
    assert left == device_users.Left("", "pts/2", datetime.fromtimestamp(int(ts), UTC))
    assert device_users.read("user_events", {"message": "boot user=- tty=~ host=- pid=0", "time": ts}, at, now) is None
    assert device_users.read("process_events", {"message": "login user=a tty=t host=- pid=1"}, at, now) is None
    assert device_users.display("ana", "CORP") == "CORP\\ana" and device_users.display("ana") == "ana"
