"""Fleet updates (``GET /api/updates/fleet``, docs/features/fleet-updates.md): per release ring and platform, what the
ring offers and where the tenant's endpoints stand against it (current, behind, failing, staged, deferred, silent),
the Windows hosts included, with the device list filtered by ring one click away."""

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import update

from openedr.db import session_scope
from openedr.models import Device
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_install_plan import empty_fleet as empty_fleet
from tests.test_release_rings import people as people
from tests.test_release_rings import post_status
from tests.test_release_rings import single_ring as single_ring
from tests.test_release_sync import ci_release, sync
from tests.test_release_sync import gh as gh
from tests.test_updates_ed25519 import isolated as isolated
from tests.test_updates_ed25519 import upd as upd
from tests.test_windows_agent import WIN, _status, _windows_release


def up(
    version: str, *, ring: str = "", pending: str = "", deferred: str = "", mode: str = "auto", fail: int = 0
) -> str:
    """The ``<update>`` element of a status, with the attributes the fleet view reads."""
    now = int(utc_now().timestamp())
    return (
        f'<update agentVersion="{version}" pendingVersion="{pending}" contentSequence="0" content="" lastCheck="{now}" '
        f'lastResult="{"failed:download" if fail else "no_change"}" lastError="" lastErrorAt="0" lastSuccess="{now}" '
        f'failStreak="{fail}" installFailStreak="0" productMode="{mode}" productDeferred="{deferred}" updateNow="" '
        f'ring="{ring}" updatingSchema="2"/>'
    )


def fleet(api, token: str) -> dict[str, Any]:
    r = api.get("/api/updates/fleet", headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def cell(body: dict[str, Any], ring: str, target: str) -> dict[str, Any]:
    row = next(r for r in body["rings"] if r["name"] == ring)
    return next(t for t in row["targets"] if t["target"] == target)


def listed(api, token: str, **params: str) -> set[str]:
    """The ids of the devices the list shows with these filters (a status renames the host: ids, not names)."""
    r = api.get("/api/devices", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return {d["id"] for d in r.json()["items"]}


def ids(*devices: dict[str, Any]) -> set[str]:
    return {d["device_id"] for d in devices}


def test_the_fleet_view_says_per_ring_and_platform_what_is_offered_and_where_the_hosts_are(
    api, gw, site, upd, people, empty_fleet
):
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    upd.add("v90.0.0", ci_release(site, "90.0.0", arches=("x86_64",)))
    sync(upd)
    win = _windows_release(api, site, root, version="90.0.0")
    body = {"name": "canary", "position": 0, "soak_hours": 48, "min_healthy_pct": 100, "auto_progress": False}
    assert api.post("/api/updates/rings", json=body, headers=auth(root)).status_code == 201
    r = api.put("/api/updates/rings/groups", json={"group": "lab", "ring": "canary"}, headers=auth(admin))
    assert r.status_code == 200, r.text
    token = make_enrollment_token(tenant)
    lab = enroll(gw, make_enrollment_token(tenant, group_name="lab"), hostname="lab-1", arch="x86_64")
    hosts = {n: enroll(gw, token, hostname=n, arch="x86_64") for n in ("b-current", "b-behind", "b-failing", "b-quiet")}
    windows = enroll(gw, token, hostname="WIN-01", os="windows", arch="x86_64")
    post_status(gw, lab, up("90.0.0", ring="canary"))
    post_status(gw, hosts["b-current"], up("90.0.0", mode="scheduled"))
    post_status(gw, hosts["b-behind"], up("89.0.0", pending="90.0.0", deferred="window", mode="scheduled"))
    post_status(gw, hosts["b-failing"], up("90.0.0", fail=4))
    assert _status(gw, windows, "Windows Server 2022", extra=up(win["version"])) == 200
    with session_scope() as db:  # a host that stopped talking a day ago
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(hosts["b-quiet"]["device_id"]))
            .values(last_seen_at=utc_now() - timedelta(days=1))
        )
    # a newer release: it enters the first ring only, and waits there for its gate
    upd.add("v90.1.0", ci_release(site, "90.1.0", arches=("x86_64",)))
    sync(upd)

    body = fleet(api, root)
    assert [r["name"] for r in body["rings"]] == ["canary", "broad"] and body["default"] == "broad"
    canary = next(r for r in body["rings"] if r["name"] == "canary")
    assert canary["groups"] == ["lab"] and canary["is_default"] is False
    c = cell(body, "canary", "x86_64")
    assert c["release"]["version"] == "90.1.0" and c["pinned"] is False and c["held"] is None
    assert (c["devices"], c["states"]["outdated"], c["states"]["current"]) == (1, 1, 0)  # lab-1 still runs 90.0.0

    b = cell(body, "broad", "x86_64")
    assert b["release"]["version"] == "90.0.0"
    assert b["devices"] == 4
    assert b["states"] == {"outdated": 2, "current": 1, "ahead": 0, "unknown": 1}  # failing counts as outdated
    assert (b["failing"], b["staged"], b["silent"]) == (1, 1, 1)
    assert b["deferred"] == {"window": 1, "scheduled": 0, "paused": 0}
    assert b["modes"] == {"auto": 1, "scheduled": 2, "paused": 0, "unreported": 1}
    assert b["last_reported_at"] is not None
    # what is holding 90.1.0 back from this ring: the previous ring's gate (still soaking, its host not on it)
    assert b["notes"] == ["gate_blocked"] and b["held"]["candidate"]["version"] == "90.1.0"
    assert b["held"]["source"] == "canary" and "soaking" in b["held"]["blockers"] and b["held"]["hosts"] == 1

    # Windows hosts have an update target too: the ring's windows-x86_64 release
    w = cell(body, "broad", WIN)
    assert (w["os"], w["release"]["version"], w["devices"], w["states"]["current"]) == ("windows", "90.0.0", 1, 1)
    assert [t["target"] for t in canary["targets"]] == ["x86_64", WIN]  # aarch64: neither shipped nor run
    assert body["totals"]["devices"] == 6 and body["totals"]["states"]["current"] == 2
    assert next(r for r in body["rings"] if r["name"] == "broad")["devices"] == 5

    # the same counts open as devices: the list filters by ring, with the other filters
    assert listed(api, admin, ring="canary") == ids(lab)
    assert listed(api, admin, ring="broad", update="outdated") == ids(hosts["b-behind"], hosts["b-failing"])
    assert listed(api, admin, ring="broad", platform="windows", update="current") == ids(windows)
    assert listed(api, admin, ring="broad", update="unknown") == ids(hosts["b-quiet"])
    assert api.get("/api/devices", params={"ring": "No Such"}, headers=auth(admin)).status_code == 400
    assert listed(api, admin, ring="ghost") == set()
    # every count of a cell opens exactly the hosts it counted: same target (architecture), active hosts only, and
    # "com falha" apart from "atrás" (a failing host counts inside outdated, so "atrás" leaves it out)
    cell_of = {"ring": "broad", "target": "x86_64", "state": "active"}
    assert listed(api, admin, **cell_of, update="current") == ids(hosts["b-current"])
    assert listed(api, admin, **cell_of, update="outdated", update_check="ok") == ids(hosts["b-behind"])
    assert listed(api, admin, **cell_of, update_check="bad") == ids(hosts["b-failing"])
    assert listed(api, admin, **cell_of, update="unknown") == ids(hosts["b-quiet"])
    assert listed(api, admin, **cell_of, online="false") == ids(hosts["b-quiet"])
    assert len(listed(api, admin, **cell_of)) == b["devices"]
    assert listed(api, admin, ring="broad", target=WIN, state="active") == ids(windows)
    assert listed(api, admin, ring="broad", target="aarch64") == set()
    for bad in ({"target": "mips"}, {"update_check": "maybe"}):
        assert api.get("/api/devices", params=bad, headers=auth(admin)).status_code == 400
    detail = api.get(f"/api/devices/{windows['device_id']}", headers=auth(admin)).json()["update"]
    assert (detail["state"], detail["target_version"], detail["ring"]) == ("current", "90.0.0", "broad")

    # every role of the tenant reads its fleet; the gate's platform-wide host counts are for platform administrators
    _, viewer = make_user(tenant, "viewer")
    seen = fleet(api, login(api, viewer))
    assert cell(seen, "broad", "x86_64")["devices"] == 4
    held = cell(fleet(api, admin), "broad", "x86_64")["held"]
    assert held["blockers"] == b["held"]["blockers"] and held["hosts"] is None and held["healthy"] is None
    # another tenant sees the same rings and offers, and none of these hosts
    other = make_tenant()
    _, stranger = make_user(other, "admin")
    theirs = fleet(api, login(api, stranger))
    assert theirs["totals"]["devices"] == 0 and cell(theirs, "broad", "x86_64")["release"]["version"] == "90.0.0"
    assert next(r for r in theirs["rings"] if r["name"] == "canary")["groups"] == []
    assert api.get("/api/updates/fleet").status_code == 401


def test_a_host_that_reads_another_catalog_and_a_ring_without_a_release_are_said(
    api, gw, site, upd, people, empty_fleet
):
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    upd.add("v91.0.0", ci_release(site, "91.0.0", arches=("x86_64",)))
    sync(upd)
    old = enroll(gw, make_enrollment_token(tenant), hostname="old-agent", arch="x86_64")
    # an agent before the ring contract (no updatingSchema): assigned to a ring it cannot follow
    now = int(utc_now().timestamp())
    legacy = (
        f'<update agentVersion="91.0.0" pendingVersion="" contentSequence="0" content="" lastCheck="{now}" '
        f'lastResult="no_change" lastError="" lastErrorAt="0" lastSuccess="{now}" failStreak="0" installFailStreak="0" '
        'productMode="paused" productDeferred="paused" updateNow=""/>'
    )
    post_status(gw, old, legacy)
    assert api.post("/api/updates/rings", json={"name": "late"}, headers=auth(root)).status_code == 201
    r = api.put(
        "/api/updates/rings/devices", json={"device_ids": [old["device_id"]], "ring": "late"}, headers=auth(admin)
    )
    assert r.status_code == 200, r.text
    late = cell(fleet(api, root), "late", "x86_64")
    # the new ring has no release yet (it waits for its base): said, with the host counted and not "behind"
    assert late["release"] is None and "awaiting_base" in late["notes"]
    assert (late["devices"], late["not_following"], late["states"]["unknown"]) == (1, 1, 1)
    assert late["deferred"]["paused"] == 1 and late["modes"]["paused"] == 1
    assert listed(api, admin, ring="late") == ids(old)
