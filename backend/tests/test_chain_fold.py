"""Lab, 2026-12-05: one blocked write to ``/etc/ld.so.preload`` raised 7 alerts and joined an intruder's case.

* The same rule on the processes of one chain (``bash`` → ``sudo`` → ``sh``) is one alert of the chain
  (openedr/alerts.py ``_fold_chains``).
* A known login session other than the case's never joins it by time proximity, and an alert joined by proximity
  only never teaches the case its keys (openedr/auto_cases.py).
"""

import json
import time
from typing import Any

import pytest

from openedr import auto_cases
from openedr.settings import get_settings
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_auto_cases import BOOT, _detection, _node, _send

RULE = "LD preload hijack"


@pytest.fixture
def auto_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "auto_cases_enabled", True)


def _admin_lineage(t: int, *top: dict[str, Any]) -> list[dict[str, Any]]:
    """``top`` (the process first) under the administrator's ``bash -c`` of SSH session 15."""
    return [
        *top,
        _node(8660, 8659, "/bin/bash", "bash -c sudo -n sh -c ': >> /etc/ld.so.preload'", t - 1),
        _node(8659, 8583, "/usr/sbin/sshd", "/usr/sbin/sshd -D -R", t - 2),
        _node(8583, 1526, "/usr/sbin/sshd", "/usr/sbin/sshd -D -R", t - 3),
        {"pid": 1526, "ppid": 1, "guid": f"{BOOT}:1526:3030", "cmdline": "sshd: /usr/sbin/sshd -D [listener]"},
        {"pid": 1, "ppid": 0, "guid": f"{BOOT}:1:11", "cmdline": "/sbin/init"},
    ]


def _setup(api, gw) -> tuple[dict[str, str], dict[str, Any]]:
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    return auth(login(api, analyst)), enroll(gw, make_enrollment_token(tenant), hostname="ubuntu24")


def _items(api, headers: dict[str, str], device_id: str) -> list[dict[str, Any]]:
    r = api.get("/api/alerts", params={"device_id": device_id, "status": "", "limit": 200}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _detail(api, headers: dict[str, str], alert_id: str) -> dict[str, Any]:
    return api.get(f"/api/alerts/{alert_id}", headers=headers).json()


def test_one_rule_on_a_process_chain_is_one_alert_that_names_every_process(api, gw):
    headers, device = _setup(api, gw)
    t = int(time.time()) - 3600
    bash = _admin_lineage(t)[0]
    sudo = _node(8661, 8660, "/usr/bin/sudo", "sudo -n sh -c ': >> /etc/ld.so.preload'", t)
    sh = _node(8662, 8661, "/usr/bin/sh", "sh -c ': >> /etc/ld.so.preload'", t)
    sudo2 = _node(8663, 8660, "/usr/bin/sudo", "sudo -n ls -la /etc/ld.so.preload", t + 1)
    ls = _node(8664, 8663, "/usr/bin/ls", "ls -la /etc/ld.so.preload", t + 1)
    rows = [
        _detection("cf-1", 8660, "critical", RULE, "/bin/bash", [bash, *_admin_lineage(t)[1:]], t, session="15"),
        _detection("cf-2", 8661, "critical", RULE, "/usr/bin/sudo", _admin_lineage(t, sudo), t, session="15"),
        _detection("cf-3", 8662, "critical", RULE, "/usr/bin/sh", _admin_lineage(t, sh, sudo), t, session=""),
        _detection("cf-4", 8664, "critical", RULE, "/usr/bin/ls", _admin_lineage(t + 1, ls, sudo2), t + 1, session=""),
    ]
    _send(gw, device, rows, 1)
    alerts = [a for a in _items(api, headers, device["device_id"]) if a["title"] == RULE]
    assert len(alerts) == 1, [a["summary"].get("exe") for a in alerts]
    s = _detail(api, headers, alerts[0]["id"])["summary"]
    assert s["exe"] == "/bin/bash" and s["occurrences"] == "4"
    repeats = s["chain_repeats"].split("\n")
    assert len(repeats) == 3 and any(r.startswith("/usr/bin/sh (pid 8662)") for r in repeats), repeats

    # The agent delivers the same batch again: nothing counts twice.
    _send(gw, device, rows, 2)
    alerts = [a for a in _items(api, headers, device["device_id"]) if a["title"] == RULE]
    assert len(alerts) == 1
    assert _detail(api, headers, alerts[0]["id"])["summary"]["occurrences"] == "4"

    # Later, another child of the same bash: one more occurrence of the stored alert. Another login session's
    # process with the same rule is its own alert.
    sh2 = _node(8670, 8660, "/usr/bin/sh", "sh -c 'cat /etc/ld.so.preload'", t + 60)
    other = [
        _node(9100, 9099, "/bin/bash", "bash -c 'echo x > /etc/ld.so.preload'", t + 60),
        _node(9099, 1526, "/usr/sbin/sshd", "/usr/sbin/sshd -D -R", t + 50),
        {"pid": 1526, "ppid": 1, "guid": f"{BOOT}:1526:3030", "cmdline": "sshd: /usr/sbin/sshd -D [listener]"},
    ]
    _send(
        gw,
        device,
        [
            _detection("cf-5", 8670, "critical", RULE, "/usr/bin/sh", _admin_lineage(t + 60, sh2), t + 60, session=""),
            _detection("cf-6", 9100, "critical", RULE, "/bin/bash", other, t + 60, session="16"),
        ],
        3,
    )
    alerts = sorted(
        (a for a in _items(api, headers, device["device_id"]) if a["title"] == RULE), key=lambda a: a["summary"]["pid"]
    )
    assert [a["summary"]["pid"] for a in alerts] == ["8660", "9100"]
    s = _detail(api, headers, alerts[0]["id"])["summary"]
    assert s["occurrences"] == "5" and "pid 8670" in s["chain_repeats"]


def test_the_tamper_intent_of_sudo_and_of_its_shell_is_one_alert(api, gw):
    headers, device = _setup(api, gw)
    t = int(time.time()) - 3600
    sudo = _node(8661, 8660, "/usr/bin/sudo", "sudo -n sh -c ': >> /etc/ld.so.preload'", t)
    sh = _node(8662, 8661, "/usr/bin/sh", "sh -c ': >> /etc/ld.so.preload'", t)
    base = "categoria=preload operacao=redirect_write alvo=/etc/ld.so.preload via=exec autorizado=false"
    rows = []
    for alert_id, pid, exe, lineage, requester in (
        ("ct-1", 8661, "/usr/bin/sudo", _admin_lineage(t, sudo), "uid=1001 comm=sudo solicitante_loginuid=1001"),
        ("ct-2", 8662, "/usr/bin/sh", _admin_lineage(t, sh, sudo), "uid=? comm=? solicitante_loginuid=?"),
    ):
        row = _detection(alert_id, pid, "high", "Preload", exe, lineage, t, session="15" if pid == 8661 else "")
        row["columns"].update(
            policy_id="SENSOR-TAMPER-PRELOAD", details=f"{base} pid={pid} {requester} solicitante_pid={pid}"
        )
        rows.append(row)
    _send(gw, device, rows, 1)
    intents = [a for a in _items(api, headers, device["device_id"]) if a["policy_id"] == "SENSOR-TAMPER-PRELOAD"]
    assert len(intents) == 1, [a["title"] for a in intents]
    s = _detail(api, headers, intents[0]["id"])["summary"]
    assert s["occurrences"] == "2" and "pid 8662" in s["chain_repeats"]


def _intrusion_lineage(t: int, *top: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        *top,
        _node(7800, 1526, "/usr/sbin/sshd", "/usr/sbin/sshd -D -R", t - 30),
        {"pid": 1526, "ppid": 1, "guid": f"{BOOT}:1526:3030", "cmdline": "sshd: /usr/sbin/sshd -D [listener]"},
        {"pid": 1, "ppid": 0, "guid": f"{BOOT}:1:11", "cmdline": "/sbin/init"},
    ]


def _daemon_lineage(t: int, *top: dict[str, Any]) -> list[dict[str, Any]]:
    return [*top, {"pid": 1, "ppid": 0, "guid": f"{BOOT}:1:11", "cmdline": "/sbin/init"}]


def test_another_login_session_never_joins_by_proximity_and_a_proximity_link_teaches_no_keys(api, gw, auto_on):
    headers, device = _setup(api, gw)
    t = int(time.time()) - 3 * 3600
    sftp = _node(7940, 7800, "/usr/lib/openssh/sftp-server", "/usr/lib/openssh/sftp-server", t)
    intrusion = _detection(
        "cs-1", 7940, "high", "Miner", "/usr/lib/openssh/sftp-server", _intrusion_lineage(t, sftp), t, "10"
    )
    _send(gw, device, [intrusion], 1)
    # 5 min later, a medium alert of a daemon with no login session: joins the intrusion's case by proximity only.
    daemon = _node(9500, 1, "/usr/local/bin/agentx", "/usr/local/bin/agentx --serve", t + 300)
    weak = _detection(
        "cs-2", 9500, "medium", "Odd daemon", "/usr/local/bin/agentx", _daemon_lineage(t + 300, daemon), t + 300, ""
    )
    _send(gw, device, [weak], 2)
    # 13 min later, the administrator tests the host from SSH session 15: another actor, its own case.
    bash = _admin_lineage(t + 780)[0]
    admin = _detection(
        "cs-3", 8660, "critical", "Admin test", "/bin/bash", [bash, *_admin_lineage(t + 780)[1:]], t + 780, "15"
    )
    _send(gw, device, [admin], 3)
    # 50 min later, a child of the daemon: it shares only the proximity-linked alert's process, so no case.
    child = _node(9501, 9500, "/usr/bin/curl", "curl http://203.0.113.9/x", t + 3000)
    late = _detection(
        "cs-4", 9501, "medium", "Late child", "/usr/bin/curl", _daemon_lineage(t + 3000, child, daemon), t + 3000, ""
    )
    _send(gw, device, [late], 4)

    by_title = {a["title"]: a for a in _items(api, headers, device["device_id"])}
    case = by_title["Miner"]["case_id"]
    assert case and by_title["Odd daemon"]["case_id"] == case
    assert by_title["Admin test"]["case_id"] and by_title["Admin test"]["case_id"] != case
    assert by_title["Late child"]["case_id"] is None

    events = api.get(f"/api/cases/{case}", headers=headers).json()
    linked = json.dumps(events, ensure_ascii=False)
    assert auto_cases.PROXIMITY_REASON in linked and "Admin test" not in linked
