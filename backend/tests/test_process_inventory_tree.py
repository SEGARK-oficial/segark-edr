"""Process tree up to the root (docs/features/inventario-de-processos.md): the agent's process inventory
(`action = snapshot`, ClickHouse 0016) names the processes that were running before the sensor started, a missing
parent comes back as `gap` instead of a silent stop, a child is listed once however many inventories name it, and
the lineage of another detection of the same process fills the chain when no alert was named."""

import time

import pytest

from openedr import search
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_detection_context import G_BASH, G_CHILD, G_NC, G_SSHD, _alert, _with_context

BOOT = "1d6abf4f"
G_INIT = f"{BOOT}:1:2"
G_AGENTD = f"{BOOT}:35284:3237376"
G_SYSTEMCTL = f"{BOOT}:49128:4564878"


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    device = enroll(gw, make_enrollment_token(tenant))
    return {"tenant": tenant, "device": device, "analyst": login(api, analyst)}


def _post(gw, device, items, batch_id=1):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/x", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _snapshot(pid, parent, path, cmdline, ts, guid, parent_guid=""):
    """A Linux inventory row: the live table's exec row with `mode = snapshot`."""
    row = ar.process(pid, parent, path, cmdline, ts, guid=guid, parent_guid=parent_guid)
    row["columns"].update(mode="snapshot", syscall="snapshot")
    return row


def _tree(api, org, **params):
    dev = org["device"]["device_id"]
    r = api.get(f"/api/devices/{dev}/process-tree", params=params, headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    return r.json()


def test_the_inventory_takes_the_tree_to_init_even_when_it_came_after_the_childs_exec(api, gw, org):
    """The screenshot case: `systemctl` (exec seen) started by `sensor-agentd`, which was running before the sensor.
    The agent inventoried agentd and init when the sensor (re)started, AFTER the systemctl exec."""
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            ar.process(49128, 35284, "/usr/bin/systemctl", "systemctl show sensor-ebpf.service", now - 120,
                       uid=999, guid=G_SYSTEMCTL, parent_guid=G_AGENTD),
            _snapshot(1, 0, "/usr/lib/systemd/systemd", "/sbin/init", now - 30, G_INIT),
            _snapshot(35284, 1, "/opt/sensor/bin/sensor-agentd", "sensor-agentd", now - 30, G_AGENTD, G_INIT),
            # the daily inventory names systemctl's parent and systemctl again (it was still running)
            _snapshot(35284, 1, "/opt/sensor/bin/sensor-agentd", "sensor-agentd", now - 10, G_AGENTD, G_INIT),
            _snapshot(49128, 35284, "/usr/bin/systemctl", "systemctl show", now - 10, G_SYSTEMCTL, G_AGENTD),
        ],
    )  # fmt: skip
    tree = _tree(api, org, guid=G_SYSTEMCTL)
    assert tree["process"]["columns"]["path"] == "/usr/bin/systemctl"
    assert tree["process"]["columns"]["action"] == "", "the exec, not the later inventory row"
    paths = [a["columns"]["path"] for a in tree["ancestors"]]
    assert paths == ["/opt/sensor/bin/sensor-agentd", "/usr/lib/systemd/systemd"]
    assert {a["columns"]["action"] for a in tree["ancestors"]} == {"snapshot"}
    assert tree["gap"] is None, "init is the root: nothing missing above it"

    # agentd itself, known only from the inventory: its exec happened before anything was recorded, and its child
    # (exec + inventory row) is listed once, as the exec
    agentd = _tree(api, org, guid=G_AGENTD)
    assert agentd["process"]["columns"]["action"] == "snapshot"
    assert [(c["columns"]["path"], c["columns"]["action"]) for c in agentd["children"]] == [("/usr/bin/systemctl", "")]


def test_a_parent_with_no_row_is_a_gap_and_another_detections_lineage_fills_it(api, gw, org):
    """An older agent (no inventory): bash's parent sshd has no row. Without an alert named, the tree reports the gap
    and brings the lineage of the newest detection whose chain has this process."""
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            ar.process(200, 100, "/usr/bin/bash", "bash -i", now - 60, guid=G_BASH, parent_guid=G_SSHD),
            ar.process(300, 200, "/usr/bin/nc", "nc -e /bin/sh", now - 50, guid=G_NC, parent_guid=G_BASH),
            ar.process(400, 300, "/bin/sh", "sh", now - 40, guid=G_CHILD, parent_guid=G_NC),
        ],
    )
    plain = _tree(api, org, guid=G_CHILD)
    assert [a["columns"]["path"] for a in plain["ancestors"]] == ["/usr/bin/nc", "/usr/bin/bash"]
    assert plain["gap"] == {"pid": 100, "guid": G_SSHD, "start": None, "reason": "not_recorded"}
    assert plain["lineage"] == [] and plain["lineage_alert_id"] is None

    _post(gw, org["device"], [_with_context("c-gap", now - 45)], batch_id=2)
    listed, _ = _alert(api, org["analyst"], "c-gap")
    filled = _tree(api, org, guid=G_CHILD)
    assert filled["lineage_alert_id"] == listed["id"]
    assert [n["exe"] for n in filled["lineage"]] == ["/usr/bin/nc", "/usr/bin/bash", "/usr/sbin/sshd"]
    assert filled["gap"]["guid"] == G_SSHD, "the gap stays: the lineage is the alert's reading, not telemetry"

    # another tenant's detection never fills this device's chain
    other = make_tenant()
    _, analyst = make_user(other, "analyst")
    second = enroll(gw, make_enrollment_token(other))
    _post(gw, second, [ar.process(400, 300, "/bin/sh", "sh", now - 40, guid=G_CHILD, parent_guid=G_NC)], batch_id=3)
    r = api.get(
        f"/api/devices/{second['device_id']}/process-tree", params={"guid": G_CHILD}, headers=auth(login(api, analyst))
    )
    assert r.status_code == 200 and r.json()["lineage"] == []


def test_the_pid_tree_of_an_agent_without_guids_names_the_missing_parent_by_pid(api, gw, org):
    now = int(time.time())
    _post(gw, org["device"], [ar.process(700, 650, "/usr/bin/python3", "python3 job.py", now - 20)])
    tree = _tree(api, org, pid=700)
    assert tree["process"]["columns"]["path"] == "/usr/bin/python3"
    assert tree["gap"] == {"pid": 650, "guid": "", "start": None, "reason": "no_identity"}
    # a child of init is at the root: no gap
    _post(gw, org["device"], [ar.process(710, 1, "/usr/sbin/cron", "cron", now - 10)], batch_id=2)
    assert _tree(api, org, pid=710)["gap"] is None


def test_a_windows_inventory_row_is_found_and_its_guid_gives_the_start(api, gw, org):
    now = int(time.time())
    created = (now - 7200) * 10_000_000 + 116_444_736_000_000_000
    explorer = f"win:900:{created}"
    child = f"win:5000:{created + 10_000_000_000}"

    def win(pid, parent, path, ts, guid, parent_guid, action):
        row = ar.process(pid, parent, path, "", ts, guid=guid, parent_guid=parent_guid)
        row["columns"].update(action=action, source="snapshot", win_subject="Process")
        row["columns"].pop("mode", None)
        return row

    _post(
        gw,
        org["device"],
        [
            win(5000, 900, r"C:\Windows\System32\cmd.exe", now - 60, child, explorer, "start"),
            win(900, 700, r"C:\Windows\explorer.exe", now - 5, explorer, f"win:700:{created - 1}", "snapshot"),
        ],
    )
    tree = _tree(api, org, guid=child)
    assert [a["columns"]["path"] for a in tree["ancestors"]] == [r"C:\Windows\explorer.exe"]
    # userinit (700) already left: named by explorer's row, with the start its guid carries
    assert tree["gap"]["pid"] == 700 and tree["gap"]["reason"] == "not_recorded"
    assert tree["gap"]["start"] is not None


def test_guid_helpers():
    assert search.guid_pid(G_AGENTD) == 35284
    assert search.guid_pid("x") is None
    assert search.guid_start(G_AGENTD) is None, "a Linux guid carries ticks since boot, not a wall-clock instant"
    assert search.guid_start(f"win:4:{116_444_736_000_000_000 + 10_000_000}") == 1
    assert search.guid_start("win:4:0") is None
    assert search.is_snapshot({"columns": {"action": "Snapshot"}})
    assert not search.is_snapshot({"columns": {"action": "start"}}) and not search.is_snapshot(None)
