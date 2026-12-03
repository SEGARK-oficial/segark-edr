"""The install plan (``release_rings.install_plan``, docs/features/release-rings.md "Um plano só"): the preview, the
install scripts, the Windows MSI, the provisioning document and the update catalog answer with the same release for a
host, with one ring as with many; a ring that offers nothing says why instead of borrowing the selection; a new ring
starts from a release that is already approved for it; and the release list tells apart what is selected, what a ring
offers and what hosts report running."""

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import release_rings
from openedr.db import session_scope
from openedr.models import AgentRelease, AuditEvent, Device
from tests.conftest import auth, enroll, make_enrollment_token
from tests.release_helpers import last_audit_id, sha256_hex
from tests.test_installer import _link, _secret
from tests.test_release_rings import (
    agent_updates_refresh,
    packages,
    post_status,
    release_id,
    rings,
    update_el,
)
from tests.test_release_rings import people as people
from tests.test_release_rings import single_ring as single_ring
from tests.test_release_sync import ci_release, sync
from tests.test_release_sync import gh as gh
from tests.test_updates_ed25519 import isolated as isolated
from tests.test_updates_ed25519 import upd as upd
from tests.test_windows_agent import WIN, _upload_msi, _windows_release
from tests.windows_helpers import make_msi


@pytest.fixture
def empty_fleet() -> Iterator[None]:
    """No active host on the platform while the test runs (devices are platform-wide for the rings and other tests
    leave theirs behind): they are parked as ``revoked`` and put back afterwards."""
    with session_scope() as db:
        parked = list(db.execute(select(Device.id).where(Device.state == "active")).scalars())
        db.execute(update(Device).where(Device.id.in_(parked)).values(state="revoked"))
    yield
    with session_scope() as db:
        db.execute(update(Device).where(Device.id.in_(parked)).values(state="active"))


def _release(version: str, arch: str = "x86_64") -> AgentRelease:
    with session_scope() as db:
        row = db.execute(
            select(AgentRelease).where(AgentRelease.version == version, AgentRelease.arch == arch)
        ).scalar_one()
        db.expunge(row)
        return row


def _plan(tenant: uuid.UUID, group: str | None = None) -> dict[str, Any]:
    with session_scope() as db:
        return release_rings.install_plan(db, tenant, group).view()


def _versions(plan: dict[str, Any]) -> dict[str, str | None]:
    return {t["target"]: (t["release"]["version"] if t["release"] else t["reason"]) for t in plan["targets"]}


def _pin(api, people, ring: str, version: str, arch: str = "x86_64") -> None:
    r = api.put(
        f"/api/updates/rings/{ring}/{arch}/pin",
        json={"release_id": release_id(version, arch)},
        headers=auth(people["root"]),
    )
    assert r.status_code == 200, r.text


def _listed(api, token: str) -> dict[tuple[str, str], dict[str, Any]]:
    r = api.get("/api/agent-releases", headers=auth(token))
    assert r.status_code == 200, r.text
    return {(i["version"], i["arch"]): i for i in r.json()["items"]}


def _audits(action: str, since: int) -> list[AuditEvent]:
    with session_scope() as db:
        rows = list(
            db.execute(
                select(AuditEvent).where(AuditEvent.action == action, AuditEvent.id > since).order_by(AuditEvent.id)
            ).scalars()
        )
        db.expunge_all()
    return rows


# ----------------------------------------------------------------------------- one ring, pinned


def test_a_pinned_single_ring_installs_its_pin_everywhere_never_the_selection(api, gw, site, upd, people):
    """The reproduced divergence: with one ring pinned to 77.0.0 the catalog offered 77.0.0 while the install plan
    returned the selection, 77.1.0 (a host installed above its ring cannot be brought back by the updater)."""
    for v in ("77.0.0", "77.1.0"):
        upd.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
        sync(upd)
    admin, tenant = people["admin"], people["tenant"]
    _pin(api, people, "broad", "77.0.0")
    old, new = _release("77.0.0"), _release("77.1.0")
    assert packages("x86_64") == ["77.0.0"]  # what the ring's hosts are offered

    plan = _plan(tenant)
    assert (plan["ring"], plan["is_default"], plan["source"]) == ("broad", True, "default")
    assert _versions(plan)["x86_64"] == "77.0.0"
    assert next(t for t in plan["targets"] if t["target"] == "x86_64")["pinned"] is True

    status = api.get("/api/install/status", headers=auth(admin)).json()
    assert [(r["arch"], r["version"]) for r in status["releases"]] == [("x86_64", "77.0.0")]
    assert _versions(status["plan"])["x86_64"] == "77.0.0"

    preview = api.get("/api/install/preview", headers=auth(admin))
    assert preview.status_code == 200 and old.sha256 in preview.text and new.sha256 not in preview.text

    since = last_audit_id()
    link = _link(api, admin, make_enrollment_token(tenant))
    assert _versions(link["plan"])["x86_64"] == "77.0.0"
    script = gw.get(f"/install/{_secret(link)}.sh")
    assert script.status_code == 200 and old.sha256 in script.text and new.sha256 not in script.text
    # the audit keeps the resolved ring, version and digest of each use
    (download,) = _audits("install_link.download", since)
    assert download.detail["ring"] == "broad"
    assert download.detail["plan"]["x86_64"] == {"version": "77.0.0", "sha256": old.sha256}
    full = api.get(f"/api/install-links/{link['id']}/full-installer", headers=auth(admin))
    assert full.status_code == 200 and old.sha256.encode() in full.content and new.sha256.encode() not in full.content

    # the list never calls the selection "in use": 77.1.0 is selected and offered by no ring
    listed = _listed(api, admin)
    assert (listed[("77.1.0", "x86_64")]["selected"], listed[("77.1.0", "x86_64")]["rings"]) == (True, [])
    assert (listed[("77.0.0", "x86_64")]["selected"], listed[("77.0.0", "x86_64")]["rings"]) == (False, ["broad"])
    assert listed[("77.1.0", "x86_64")]["active"] is False and listed[("77.0.0", "x86_64")]["active"] is True

    # unpinned, the ring follows the selection again and so does everything else
    assert api.delete("/api/updates/rings/broad/x86_64/pin", headers=auth(people["root"])).status_code == 200
    assert packages("x86_64") == ["77.1.0"] and _versions(_plan(tenant))["x86_64"] == "77.1.0"


def test_a_pinned_ring_whose_release_is_gone_says_so_instead_of_installing_the_selection(api, gw, site, upd, people):
    for v in ("78.0.0", "78.1.0"):
        upd.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
        sync(upd)
    admin, tenant = people["admin"], people["tenant"]
    _pin(api, people, "broad", "78.0.0")
    link = _link(api, admin, make_enrollment_token(tenant))
    with session_scope() as db:  # the pinned row disappears (a prune of another source, a restored database)
        db.execute(
            update(release_rings.ReleaseRingState)
            .where(release_rings.ReleaseRingState.ring == "broad", release_rings.ReleaseRingState.arch == "x86_64")
            .values(release_id=None)
        )
    plan = _plan(tenant)
    assert _versions(plan)["x86_64"] == "pinned_missing"
    status = api.get("/api/install/status", headers=auth(admin)).json()
    assert status["releases"] == [] and status["ready"] is False
    assert "ring_pinned_missing" in {g["code"] for g in status["gaps"]}
    preview = api.get("/api/install/preview", headers=auth(admin))
    assert preview.status_code == 409 and "pinned_missing" in preview.json()["error"]["message"]
    since = last_audit_id()
    assert gw.get(f"/install/{_secret(link)}.sh").status_code == 503
    (denied,) = _audits("install_link.download", since)
    assert denied.outcome == "denied" and denied.detail["reason"] == "ring_offers_no_release"
    assert denied.detail["plan"]["x86_64"] == {"reason": "pinned_missing"}


# ----------------------------------------------------------------------------- groups and many rings


def test_the_plan_of_a_group_is_its_rings_for_the_script_the_preview_and_the_status(api, gw, site, upd, people):
    upd.add("v79.0.0", ci_release(site, "79.0.0", arches=("x86_64", "aarch64")))
    sync(upd)
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    body = {"name": "canary", "position": 0, "soak_hours": 0, "min_healthy_pct": 100, "auto_progress": False}
    assert api.post("/api/updates/rings", json=body, headers=auth(root)).status_code == 201
    r = api.put("/api/updates/rings/groups", json={"group": "lab", "ring": "canary"}, headers=auth(admin))
    assert r.status_code == 200, r.text
    host = enroll(gw, make_enrollment_token(tenant, group_name="lab"), hostname="lab-1")
    post_status(gw, host, update_el("79.0.0", ring="canary"))
    upd.add("v79.1.0", ci_release(site, "79.1.0", arches=("x86_64", "aarch64")))
    sync(upd)
    assert packages("x86_64", "canary") == ["79.1.0"] and packages("x86_64", "broad") == ["79.0.0"]

    lab, other = _plan(tenant, "lab"), _plan(tenant, "db")
    assert (lab["ring"], lab["is_default"], lab["source"]) == ("canary", False, "group")
    assert (other["ring"], other["is_default"], other["source"]) == ("broad", True, "default")
    assert _versions(lab) == {"aarch64": "79.1.0", "x86_64": "79.1.0", WIN: "no_release"}
    assert _versions(other) == {"aarch64": "79.0.0", "x86_64": "79.0.0", WIN: "no_release"}

    for group, version, gone in (("lab", "79.1.0", "79.0.0"), (None, "79.0.0", "79.1.0")):
        params = {"group": group} if group else {}
        status = api.get("/api/install/status", params=params, headers=auth(admin)).json()
        assert {r["version"] for r in status["releases"]} == {version}
        preview = api.get("/api/install/preview", params=params, headers=auth(admin)).text
        assert _release(version).sha256 in preview and _release(gone).sha256 not in preview
        assert ("/sus/agent/x86_64/canary/catalog.json" in preview) is (group == "lab")
    assert api.get("/api/install/status", params={"group": " "}, headers=auth(admin)).status_code == 400

    # a known device: its own ring wins over its group's (device > group > default)
    r = api.put(
        "/api/updates/rings/devices", json={"device_ids": [host["device_id"]], "ring": "broad"}, headers=auth(admin)
    )
    assert r.status_code == 200, r.text
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(host["device_id"]))
        plan = release_rings.install_plan(db, tenant, device=device)
        assert (plan.ring, plan.source, [r.version for r in plan.linux]) == ("broad", "device", ["79.0.0", "79.0.0"])


def test_a_linux_plan_never_carries_the_windows_release(api, gw, site, upd, people):
    """With several rings the plan used to list every target: the Linux full installer embedded the Windows payload
    and the install grant allowed it."""
    upd.add("v80.0.0", ci_release(site, "80.0.0", arches=("x86_64",)))
    sync(upd)
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    win = _windows_release(api, site, root, version="80.0.0")
    assert api.post("/api/updates/rings", json={"name": "canary", "position": 0}, headers=auth(root)).status_code == 201
    with session_scope() as db:
        plan = release_rings.install_plan(db, tenant)
        assert [r.arch for r in plan.linux] == ["x86_64"]
        assert plan.windows is not None and str(plan.windows.id) == win["id"]
    link = _link(api, admin, make_enrollment_token(tenant))
    script = gw.get(f"/install/{_secret(link)}.sh")
    assert script.status_code == 200 and win["sha256"] not in script.text
    full = api.get(f"/api/install-links/{link['id']}/full-installer", headers=auth(admin))
    assert full.status_code == 200 and win["sha256"].encode() not in full.content


def test_the_windows_msi_is_the_one_of_the_groups_ring(api, gw, site, upd, people):
    """The MSI download and the Windows command used the selection: a host of a pinned ring was installed with a
    newer MSI than the one its ring's catalog offers."""
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    old = _windows_release(api, site, root, version="81.0.0")
    old_msi = make_msi(4096)
    assert _upload_msi(api, root, old["id"], old_msi).status_code == 200
    new = _windows_release(api, site, root, version="81.1.0")
    new_msi = make_msi(8192)
    assert _upload_msi(api, root, new["id"], new_msi).status_code == 200
    assert api.get("/api/agent-releases/windows-msi", headers=auth(admin)).content == new_msi
    _pin(api, people, "broad", "81.0.0", WIN)

    since = last_audit_id()
    r = api.get("/api/agent-releases/windows-msi", headers=auth(admin))
    assert r.status_code == 200 and r.content == old_msi
    assert r.headers["x-checksum-sha256"] == sha256_hex(old_msi)
    assert r.headers["content-disposition"] == f'attachment; filename="OpenEDRAgent-81.0.0-{WIN}.msi"'
    (event,) = _audits("agent_release.msi_download", since)
    assert (event.detail["version"], event.detail["ring"]) == ("81.0.0", "broad")
    status = api.get("/api/install/status", headers=auth(admin)).json()["windows"]
    assert status["release"]["version"] == "81.0.0" and status["release"]["msi_sha256"] == sha256_hex(old_msi)
    link = _link(api, admin, make_enrollment_token(tenant))
    assert "OpenEDRAgent-81.0.0-" in str(link["windows"])
    assert _versions(link["plan"])[WIN] == "81.0.0"

    # another ring, another MSI: the group's
    assert api.post("/api/updates/rings", json={"name": "canary", "position": 0}, headers=auth(root)).status_code == 201
    r = api.put("/api/updates/rings/groups", json={"group": "lab", "ring": "canary"}, headers=auth(admin))
    assert r.status_code == 200, r.text
    lab = api.get("/api/agent-releases/windows-msi", params={"group": "lab"}, headers=auth(admin))
    assert lab.status_code == 200 and lab.content == new_msi
    assert api.get("/api/agent-releases/windows-msi", headers=auth(admin)).content == old_msi


# ----------------------------------------------------------------------------- a new ring's first release


def test_a_new_ring_starts_from_an_approved_release_never_from_the_candidate_under_test(
    api, gw, site, upd, people, empty_fleet
):
    upd.add("v82.0.0", ci_release(site, "82.0.0", arches=("x86_64",)))
    sync(upd)
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    body = {"name": "canary", "position": 0, "soak_hours": 48, "min_healthy_pct": 100, "auto_progress": True}
    assert api.post("/api/updates/rings", json=body, headers=auth(root)).status_code == 201
    token = make_enrollment_token(tenant)
    canary, broad = enroll(gw, token, hostname="c-1"), enroll(gw, token, hostname="b-1")
    r = api.put(
        "/api/updates/rings/devices", json={"device_ids": [canary["device_id"]], "ring": "canary"}, headers=auth(admin)
    )
    assert r.status_code == 200, r.text
    post_status(gw, canary, update_el("82.0.0", ring="canary"))
    post_status(gw, broad, update_el("82.0.0"))
    upd.add("v82.1.0", ci_release(site, "82.1.0", arches=("x86_64",)))
    sync(upd)
    assert packages("x86_64", "canary") == ["82.1.0"] and packages("x86_64", "broad") == ["82.0.0"]

    # a ring between the two: it adopts what the later ring already serves, not canary's soaking 82.1.0
    middle = {"name": "early", "position": 1, "soak_hours": 0, "min_healthy_pct": 0, "min_hosts": 0}
    assert api.post("/api/updates/rings", json=middle, headers=auth(root)).status_code == 201
    assert [i for i in rings(api, root)] == ["canary", "early", "broad"]
    assert packages("x86_64", "early") == ["82.0.0"]
    assert _versions(_plan(tenant))["x86_64"] == "82.0.0"

    # a ring after the last one has no later ring to adopt from: it waits for its predecessor's gate, and says so
    assert api.patch("/api/updates/rings/broad", json={"soak_hours": 0}, headers=auth(root)).status_code == 200
    last = {"name": "late", "soak_hours": 0, "min_healthy_pct": 100, "min_hosts": 1}
    assert api.post("/api/updates/rings", json=last, headers=auth(root)).status_code == 201
    r = api.put("/api/updates/rings/groups", json={"group": "vault", "ring": "late"}, headers=auth(admin))
    assert r.status_code == 200, r.text
    view = rings(api, root)["late"]["x86_64"]
    assert view["release"] is None and view["notes"] == ["awaiting_base", "awaiting_promotion"]
    assert packages("x86_64", "late") == []  # its hosts are offered nothing yet: they stay where they are
    assert _versions(_plan(tenant, "vault"))["x86_64"] == "awaiting_base"
    status = api.get("/api/install/status", params={"group": "vault"}, headers=auth(admin)).json()
    assert status["ready"] is False and "ring_awaiting_base" in {g["code"] for g in status["gaps"]}
    vault_token = make_enrollment_token(tenant, group_name="vault")
    refused = api.post(
        "/api/install-links",
        headers=auth(admin),
        json={"enrollment_token_id": _token_id(vault_token), "name": "vault"},
    )
    assert refused.status_code == 409 and "awaiting_base" in refused.json()["error"]["message"]
    # the administrator gives it its base (the gate of ``broad`` passed: 82.0.0 runs healthy there)
    moved = api.post("/api/updates/rings/late/x86_64/promote", json={}, headers=auth(root))
    assert moved.status_code == 200, moved.text
    assert packages("x86_64", "late") == ["82.0.0"] and _versions(_plan(tenant, "vault"))["x86_64"] == "82.0.0"
    assert (
        api.post(
            "/api/install-links", headers=auth(admin), json={"enrollment_token_id": _token_id(vault_token), "name": "v"}
        ).status_code
        == 201
    )


def test_an_auto_progress_predecessor_fills_a_new_ring_once_its_gate_passes(api, gw, site, upd, people, empty_fleet):
    upd.add("v83.0.0", ci_release(site, "83.0.0", arches=("x86_64",)))
    sync(upd)
    root, tenant = people["root"], people["tenant"]
    host = enroll(gw, make_enrollment_token(tenant), hostname="b-1", arch="x86_64")
    r = api.patch(
        "/api/updates/rings/broad",
        json={"auto_progress": True, "soak_hours": 0, "min_healthy_pct": 100, "min_hosts": 1},
        headers=auth(root),
    )
    assert r.status_code == 200, r.text
    assert api.post("/api/updates/rings", json={"name": "late"}, headers=auth(root)).status_code == 201
    view = rings(api, root)["late"]["x86_64"]  # the host has not reported 83.0.0 yet: the gate holds the new ring
    assert view["release"] is None and view["notes"] == ["awaiting_base", "gate_blocked"]
    assert view["gate"]["blockers"] == ["unhealthy"]
    post_status(gw, host, update_el("83.0.0"))
    agent_updates_refresh()
    assert packages("x86_64", "late") == ["83.0.0"]
    assert rings(api, root)["late"]["x86_64"]["notes"] == []


def test_with_no_host_installed_the_first_release_reaches_every_ring(api, gw, site, upd, people, empty_fleet):
    """Setting a platform up: nothing runs anywhere, so there is nothing to stage a release against."""
    root, tenant = people["root"], people["tenant"]
    body = {"name": "canary", "position": 0, "soak_hours": 48, "min_healthy_pct": 100}
    assert api.post("/api/updates/rings", json=body, headers=auth(root)).status_code == 201
    assert api.post("/api/updates/rings", json={"name": "late"}, headers=auth(root)).status_code == 201
    upd.add("v84.0.0", ci_release(site, "84.0.0", arches=("x86_64",)))
    sync(upd)
    for ring in ("canary", "broad", "late"):
        assert packages("x86_64", ring) == ["84.0.0"], ring
    assert _versions(_plan(tenant))["x86_64"] == "84.0.0"


# ----------------------------------------------------------------------------- selected, offered, installed


def test_the_release_list_tells_selected_offered_and_installed_apart(api, gw, site, upd, people, empty_fleet):
    for v in ("85.0.0", "85.1.0"):
        upd.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
        sync(upd)
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    token = make_enrollment_token(tenant)
    hosts = [enroll(gw, token, hostname=f"h-{i}", arch="x86_64") for i in range(3)]
    post_status(gw, hosts[0], update_el("85.1.0"))
    post_status(gw, hosts[1], update_el("85.0.0"))  # the third never reported a version
    listed = _listed(api, admin)
    new, old = listed[("85.1.0", "x86_64")], listed[("85.0.0", "x86_64")]
    assert (new["selected"], new["rings"]) == (True, ["broad"])
    assert (old["selected"], old["rings"]) == (False, [])
    assert {k: new["installed"][k] for k in ("hosts", "of", "reporting")} == {"hosts": 1, "of": 3, "reporting": 2}
    assert {k: old["installed"][k] for k in ("hosts", "of", "reporting")} == {"hosts": 1, "of": 3, "reporting": 2}
    assert new["installed"]["last_reported_at"] is not None
    # audit M2: a tenant administrator counts his own hosts; the platform administrator, every tenant's
    from tests.conftest import login, make_tenant, make_user

    other = make_tenant()
    _, name = make_user(other, "admin")
    other_admin = login(api, name)
    assert _listed(api, other_admin)[("85.1.0", "x86_64")]["installed"]["hosts"] == 0
    stranger = enroll(gw, make_enrollment_token(other), hostname="o-1")
    post_status(gw, stranger, update_el("85.1.0"))
    assert _listed(api, other_admin)[("85.1.0", "x86_64")]["installed"] == {
        "hosts": 1,
        "of": 1,
        "reporting": 1,
        "last_reported_at": _listed(api, other_admin)[("85.1.0", "x86_64")]["installed"]["last_reported_at"],
    }
    assert _listed(api, admin)[("85.1.0", "x86_64")]["installed"]["hosts"] == 1
    assert _listed(api, root)[("85.1.0", "x86_64")]["installed"]["hosts"] == 2


def _token_id(secret: str) -> str:
    from tests.test_installer import _token_id as token_id

    return token_id(secret)
