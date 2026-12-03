"""Release rings and controlled downgrade (Onda 4 round 2, agent contract §8.8 and §16,
docs/features/release-rings.md): per (arch, ring) catalogs, progression through the health gate, pins with a
short downgrade authorisation in the signed ``updating`` chunk, and compatibility with older agents."""

import json
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select, update

from openedr import agent_updates, release_rings
from openedr.db import session_scope
from openedr.install_script import build_site
from openedr.models import (
    AuditEvent,
    Device,
    DevicePolicy,
    PolicyChunk,
    ReleaseRing,
    ReleaseRingGroup,
    ReleaseRingState,
)
from openedr.policy import types as T
from openedr.policy.schemas import PolicyContentError
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import new_key
from tests.test_gateway_status import agent_status_xml
from tests.test_release_sync import ci_release, sync
from tests.test_release_sync import gh as gh
from tests.test_tls_maintenance import _code, _with_totp
from tests.test_updates_ed25519 import isolated as isolated
from tests.test_updates_ed25519 import sign_pending
from tests.test_updates_ed25519 import upd as upd

KINDS = "sensor_rules,feature_flags,antimalware,av_reputation,av_blocklist,updating"


@pytest.fixture(autouse=True)
def single_ring():
    """Rings are platform-wide: every test starts and ends with migration 0023's single ``broad`` ring."""

    def reset() -> None:
        with session_scope() as db:
            db.execute(update(Device).values(release_ring=None))
            db.execute(delete(ReleaseRingGroup))
            db.execute(delete(ReleaseRingState))
            db.execute(delete(ReleaseRing).where(ReleaseRing.name != "broad"))
            db.execute(
                update(ReleaseRing)
                .where(ReleaseRing.name == "broad")
                .values(
                    position=0, is_default=True, soak_hours=24, min_healthy_pct=95, min_hosts=1, auto_progress=False
                )
            )
        release_rings.clear_gate_cache()

    reset()
    yield
    reset()


@pytest.fixture
def people(api) -> dict[str, Any]:
    tenant = make_tenant()
    root_id, root = make_user(tenant, "admin", platform_admin=True)
    root2_id, root2 = make_user(tenant, "admin", platform_admin=True)
    _, admin = make_user(tenant, "admin")
    out = {"root": login(api, root), "root2": login(api, root2), "admin": login(api, admin), "tenant": tenant}
    for uid in (root_id, root2_id):  # after the login: TOTP for the step-up of downgrades and forced promotions
        _with_totp(uid)
    assert api.get("/api/policies", headers=auth(out["admin"])).status_code == 200  # base policies exist
    return out


REASON = "rollback of a bad build (ticket 99)"


def pin_downgrade(api, people, release: str, hours: int = 24, ring: str = "broad", arch: str = "x86_64") -> None:
    """Audit M1: one platform administrator asks (reason + fresh code), another approves (four eyes)."""
    body = {"release_id": release_id(release, arch), "downgrade_hours": hours, "reason": REASON, "mfa_code": _code()}
    r = api.put(f"/api/updates/rings/{ring}/{arch}/pin", json=body, headers=auth(people["root"]))
    assert r.status_code == 200, r.text
    ok = api.post(
        f"/api/updates/rings/{ring}/{arch}/downgrade/approve", json={"mfa_code": _code()}, headers=auth(people["root2"])
    )
    assert ok.status_code == 200, ok.text


def status_xml(device: dict[str, Any], update: str = "", kinds: str = KINDS) -> str:
    xml = agent_status_xml(device["device_id"], device["tenant_id"])
    xml = xml.replace(
        'chunkKinds="sensor_rules,telemetry_pack,isolation_exceptions,allowlists,feature_flags,'
        'data_collection,antimalware"',
        f'chunkKinds="{kinds}"',
    )
    return xml.replace("<datafeed ", update + "<datafeed ")


def post_status(gw, device: dict[str, Any], update: str = "", kinds: str = KINDS) -> None:
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=status_xml(device, update, kinds),
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def update_el(version: str, *, schema: str | None = "2", ring: str = "", result: str = "no_change") -> str:
    now = int(utc_now().timestamp())
    extra = f' ring="{ring}" updatingSchema="{schema}"' if schema is not None else ""
    return (
        f'<update agentVersion="{version}" pendingVersion="" contentSequence="0" content="" lastCheck="{now}" '
        f'lastResult="{result}" lastError="" lastErrorAt="0" lastSuccess="{now}" failStreak="0" '
        f'installFailStreak="0" productMode="auto" productDeferred="" updateNow=""{extra}/>'
    )


def chunk(device: dict[str, Any], kind: str = "updating") -> dict[str, Any] | None:
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == kind), None)
        return json.loads(db.get(PolicyChunk, ref["sha256"]).content) if ref else None


def packages(arch: str, ring: str | None = None) -> list[str]:
    with session_scope() as db:
        row = agent_updates.active_catalog(db, arch, ring)
        assert row is not None
        return [p["version"] for p in json.loads(bytes(row.body))["packages"] if p["kind"] == "agent_payload"]


def rings(api, token: str) -> dict[str, Any]:
    r = api.get("/api/updates/rings", headers=auth(token))
    assert r.status_code == 200, r.text
    return {i["name"]: {a["arch"]: a for a in i["arches"]} | {"_": i} for i in r.json()["items"]}


def release_id(version: str, arch: str = "x86_64") -> str:
    from openedr.models import AgentRelease

    with session_scope() as db:
        return str(
            db.execute(
                select(AgentRelease.id).where(AgentRelease.version == version, AgentRelease.arch == arch)
            ).scalar_one()
        )


def audits(action: str) -> list[AuditEvent]:
    with session_scope() as db:
        out = list(db.execute(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)).scalars())
        db.expunge_all()
    return out


# ----------------------------------------------------------------------------- one ring = as before


def test_a_single_ring_serves_the_same_catalog_at_both_urls(gw, site, upd):
    upd.add("v4.0.0", ci_release(site, "4.0.0", arches=("x86_64",)))
    sync(upd)
    sk, _ = new_key()
    sign_pending(sk)
    legacy = gw.get("/sus/agent/x86_64/catalog.json")
    ring = gw.get("/sus/agent/x86_64/broad/catalog.json")
    assert legacy.status_code == ring.status_code == 200
    assert (
        legacy.content == ring.content and legacy.headers["X-Content-Signature"] == ring.headers["X-Content-Signature"]
    )
    assert packages("x86_64") == packages("x86_64", "broad") == ["4.0.0"]
    for path in (
        "/sus/agent/x86_64/canary/catalog.json",
        "/sus/agent/x86_64/Broad/catalog.json",
        "/sus/agent/mips/broad/catalog.json",
    ):
        assert gw.get(path).status_code == 404, path


def test_policy_content_never_carries_a_ring_or_a_downgrade():
    base = {"updating": {"product": {"mode": "auto"}}}
    assert T.normalise_content("threat_protection", base)["updating"]["schema"] == 1
    for bad in (
        {"updating": {"schema": 2, "product": {"mode": "auto"}, "ring": "canary"}},
        {
            "updating": {
                "schema": 2,
                "product": {"mode": "auto"},
                "allow_downgrade_to": "1.0",
                "allow_downgrade_until": 9,
            }
        },
    ):
        with pytest.raises(PolicyContentError):
            T.normalise_content("threat_protection", bad)


# ----------------------------------------------------------------------------- progression


def test_rings_progress_through_the_health_gate(api, gw, site, upd, people):
    upd.add("v4.0.0", ci_release(site, "4.0.0", arches=("x86_64",)))
    sync(upd)
    root, admin = people["root"], people["admin"]
    body = {"name": "canary", "position": 0, "soak_hours": 0, "min_healthy_pct": 100, "auto_progress": False}
    assert api.post("/api/updates/rings", json=body, headers=auth(admin)).status_code == 403  # platform only
    created = api.post("/api/updates/rings", json=body, headers=auth(root))
    assert created.status_code == 201, created.text
    assert [i["name"] for i in created.json()["items"]] == ["canary", "broad"] and created.json()["default"] == "broad"
    token = make_enrollment_token(people["tenant"])
    canary, other = enroll(gw, token, hostname="c-1"), enroll(gw, token, hostname="b-1")
    r = api.put(
        "/api/updates/rings/devices", json={"device_ids": [canary["device_id"]], "ring": "canary"}, headers=auth(admin)
    )
    assert r.status_code == 200 and r.json()["updated"] == 1
    post_status(gw, canary, update_el("4.0.0", ring="canary"))
    post_status(gw, other, update_el("4.0.0"))
    # the schema-2 updating chunk carries each device's ring
    assert chunk(canary)["ring"] == "canary" and chunk(canary)["schema"] == 2
    assert chunk(other)["ring"] == "broad"

    # a new release enters the first ring only
    upd.add("v4.1.0", ci_release(site, "4.1.0", arches=("x86_64",)))
    sync(upd)
    assert packages("x86_64", "canary") == ["4.1.0"] and packages("x86_64", "broad") == ["4.0.0"]
    assert packages("x86_64") == ["4.0.0"]  # the ring-less URL is the default ring's
    view = rings(api, root)
    gate = view["broad"]["x86_64"]["gate"]
    assert gate["candidate"]["version"] == "4.1.0" and gate["blockers"] == ["unhealthy"] and gate["hosts"] == 1
    # audit M2: a tenant administrator sees the verdict, never the platform-wide host counts
    tenant_gate = rings(api, admin)["broad"]["x86_64"]["gate"]
    assert tenant_gate["blockers"] == ["unhealthy"] and tenant_gate["passed"] is False
    assert tenant_gate["hosts"] is None and tenant_gate["healthy"] is None and tenant_gate["rolled_back"] is None
    blocked = api.post("/api/updates/rings/broad/x86_64/promote", json={}, headers=auth(root))
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "gate_blocked"

    # the canary host runs it, healthy: the gate passes; manual progression (auto_progress off)
    post_status(gw, canary, update_el("4.1.0", ring="canary"))
    agent_updates_refresh()
    assert packages("x86_64", "broad") == ["4.0.0"]
    assert rings(api, admin)["broad"]["x86_64"]["notes"] == ["awaiting_promotion"]
    moved = api.post("/api/updates/rings/broad/x86_64/promote", json={}, headers=auth(root))
    assert moved.status_code == 200, moved.text
    assert packages("x86_64", "broad") == packages("x86_64") == ["4.1.0"]
    assert audits("release_ring.advance")[-1].detail["reason"] == "manual"

    # automatic progression: on when the gate passes ...
    assert api.patch("/api/updates/rings/canary", json={"auto_progress": True}, headers=auth(root)).status_code == 200
    upd.add("v4.2.0", ci_release(site, "4.2.0", arches=("x86_64",)))
    sync(upd)
    assert packages("x86_64", "canary") == ["4.2.0"] and packages("x86_64", "broad") == ["4.1.0"]
    # ... but a rolled-back install in the ring freezes it with no one acting
    post_status(gw, canary, update_el("4.1.0", ring="canary", result="failed:promote_rolled_back"))
    agent_updates_refresh()
    assert packages("x86_64", "broad") == ["4.1.0"]
    assert "rolled_back" in rings(api, admin)["broad"]["x86_64"]["gate"]["blockers"]
    post_status(gw, canary, update_el("4.2.0", ring="canary"))
    agent_updates_refresh()
    assert packages("x86_64", "broad") == ["4.2.0"]
    assert audits("release_ring.advance")[-1].detail["reason"] == "progression"


def agent_updates_refresh() -> list[str]:
    release_rings.clear_gate_cache()  # the hosts just reported: count afresh (the cache is audit M4's window)
    with session_scope() as db:
        return agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="test")


def test_soak_time_holds_the_next_ring_and_force_is_audited(api, gw, site, upd, people):
    upd.add("v5.0.0", ci_release(site, "5.0.0", arches=("x86_64",)))
    sync(upd)
    body = {
        "name": "early",
        "position": 0,
        "soak_hours": 48,
        "min_healthy_pct": 0,
        "min_hosts": 0,
        "auto_progress": True,
    }
    assert api.post("/api/updates/rings", json=body, headers=auth(people["root"])).status_code == 201
    upd.add("v5.1.0", ci_release(site, "5.1.0", arches=("x86_64",)))
    sync(upd)
    view = rings(api, people["admin"])
    assert view["broad"]["x86_64"]["gate"]["blockers"] == ["soaking"]
    assert "empty_ring" in view["broad"]["x86_64"]["notes"]
    with session_scope() as db:  # two days later
        db.execute(
            update(ReleaseRingState)
            .where(ReleaseRingState.ring == "early")
            .values(since=utc_now() - timedelta(hours=49))
        )
    agent_updates_refresh()
    assert packages("x86_64", "broad") == ["5.1.0"]
    upd.add("v5.2.0", ci_release(site, "5.2.0", arches=("x86_64",)))
    sync(upd)
    url = "/api/updates/rings/broad/x86_64/promote"
    root = auth(people["root"])
    # audit M1: forcing needs a reason and a fresh second factor
    assert api.post(url, json={"force": True}, headers=root).status_code == 400
    assert api.post(url, json={"force": True, "reason": REASON}, headers=root).status_code == 400
    bad = api.post(url, json={"force": True, "reason": REASON, "mfa_code": "000000"}, headers=root)
    assert (bad.status_code, bad.json()["error"]["code"]) == (403, "mfa_invalid")
    assert audits("release_ring.mfa")[-1].outcome == "failure"
    assert packages("x86_64", "broad") == ["5.1.0"]
    forced = api.post(url, json={"force": True, "reason": REASON, "mfa_code": _code()}, headers=root)
    assert forced.status_code == 200 and packages("x86_64", "broad") == ["5.2.0"]
    last = audits("release_ring.advance")[-1]
    assert last.detail["reason"] == "manual_forced" and last.detail["gate"]["blockers"] == ["soaking"]
    assert last.detail["forced"] is True and last.detail["operator_reason"] == REASON


# ----------------------------------------------------------------------------- downgrade


def test_a_pinned_downgrade_reaches_only_agents_that_understand_it(api, gw, site, upd, people):
    upd.add("v6.0.0", ci_release(site, "6.0.0", arches=("x86_64",)))
    sync(upd)
    upd.add("v6.1.0", ci_release(site, "6.1.0", arches=("x86_64",)))
    sync(upd)
    token = make_enrollment_token(people["tenant"])
    new, old = enroll(gw, token, hostname="new"), enroll(gw, token, hostname="old")
    post_status(gw, new, update_el("6.1.0"))
    post_status(gw, old, update_el("6.1.0", schema=None))  # an agent before §16: no updatingSchema
    schedule = {
        "schema": 1,
        "product": {"mode": "auto", "days": ["sun", "mon", "tue", "wed", "thu", "fri", "sat"], "time": "03:00"},
    }
    assert chunk(old) == schedule  # exactly what it always got
    assert chunk(new) == {**schedule, "schema": 2, "ring": "broad"}

    root = people["root"]
    url = "/api/updates/rings/broad/x86_64/pin"
    pin = {"release_id": release_id("6.0.0"), "downgrade_hours": 24, "reason": REASON, "mfa_code": _code()}
    assert api.put(url, json=pin, headers=auth(people["admin"])).status_code == 403
    too_long = api.put(url, json={**pin, "downgrade_hours": 100}, headers=auth(root))
    assert too_long.status_code in (400, 422)
    # audit M1: a downgrade needs a reason and a fresh second factor ...
    assert api.put(url, json={**pin, "reason": None}, headers=auth(root)).status_code == 400
    assert api.put(url, json={**pin, "mfa_code": None}, headers=auth(root)).status_code == 400
    bad = api.put(url, json={**pin, "mfa_code": "000000"}, headers=auth(root))
    assert (bad.status_code, bad.json()["error"]["code"]) == (403, "mfa_invalid")
    r = api.put(url, json=pin, headers=auth(root))
    assert r.status_code == 200, r.text
    assert packages("x86_64") == ["6.0.0"]
    # ... and a second administrator: until then nothing reaches the agents
    assert "allow_downgrade_to" not in chunk(new)
    pending = rings(api, people["admin"])["broad"]["x86_64"]
    assert pending["downgrade_until"] is None and pending["downgrade_request"]["hours"] == 24
    assert pending["downgrade_request"]["reason"] == REASON
    approve = "/api/updates/rings/broad/x86_64/downgrade/approve"
    selfie = api.post(approve, json={"mfa_code": _code(1)}, headers=auth(root))
    assert (selfie.status_code, selfie.json()["error"]["code"]) == (403, "four_eyes")
    assert api.post(approve, json={"mfa_code": _code()}, headers=auth(people["admin"])).status_code == 403
    ok = api.post(approve, json={"mfa_code": _code()}, headers=auth(people["root2"]))
    assert ok.status_code == 200, ok.text
    assert audits("release_ring.downgrade_approve")[-1].detail["requested_by"]
    got = chunk(new)
    until = got.pop("allow_downgrade_until")
    assert got == {**schedule, "schema": 2, "ring": "broad", "allow_downgrade_to": "6.0.0"}
    assert 23 * 3600 < until - int(utc_now().timestamp()) <= 24 * 3600
    assert chunk(old) == schedule, "an older agent never receives ring or downgrade keys"
    view = rings(api, people["admin"])["broad"]["x86_64"]
    assert view["pinned"] is True and view["downgrade_until"] is not None
    # a newer release does not move a pinned ring
    upd.add("v6.2.0", ci_release(site, "6.2.0", arches=("x86_64",)))
    sync(upd)
    assert packages("x86_64") == ["6.0.0"]
    # an expired authorisation drops out of the chunk at the next refresh
    with session_scope() as db:
        db.execute(update(ReleaseRingState).values(downgrade_until=utc_now() - timedelta(seconds=1)))
    agent_updates_refresh()
    assert "allow_downgrade_to" not in chunk(new) and packages("x86_64") == ["6.0.0"]
    # unpinned: the first ring follows the selection again
    assert api.delete("/api/updates/rings/broad/x86_64/pin", headers=auth(root)).status_code == 200
    assert packages("x86_64") == ["6.2.0"]
    assert [e.action for e in audits("release_ring.pin")][-1:] == ["release_ring.pin"]


def test_status_stores_the_reported_ring_and_recompiles_when_the_agent_gains_schema_2(api, gw, site, upd, people):
    upd.add("v7.0.0", ci_release(site, "7.0.0", arches=("x86_64",)))
    sync(upd)
    device = enroll(gw, make_enrollment_token(people["tenant"]))
    post_status(gw, device, update_el("7.0.0", schema=None))
    assert chunk(device)["schema"] == 1
    post_status(gw, device, update_el("7.0.0", ring="broad"))  # the agent was updated to §16
    assert chunk(device)["schema"] == 2
    detail = api.get(f"/api/devices/{device['device_id']}", headers=auth(people["admin"])).json()["update"]
    assert (detail["ring"], detail["ring_source"], detail["reported_ring"]) == ("broad", "default", "broad")
    assert detail["state"] == "current" and detail["target_version"] == "7.0.0"


# ----------------------------------------------------------------------------- groups, installer, deletion


def test_groups_installer_and_deleting_a_ring(api, gw, site, upd, people):
    upd.add("v8.0.0", ci_release(site, "8.0.0", arches=("x86_64", "aarch64")))
    sync(upd)
    root, admin, tenant = people["root"], people["admin"], people["tenant"]
    assert api.post("/api/updates/rings", json={"name": "pilot", "position": 0}, headers=auth(root)).status_code == 201
    r = api.put("/api/updates/rings/groups", json={"group": "web", "ring": "pilot"}, headers=auth(admin))
    assert r.status_code == 200 and r.json()["groups"] == [{"group": "web", "ring": "pilot"}]
    web = enroll(gw, make_enrollment_token(tenant, group_name="web"), hostname="web-1")
    post_status(gw, web, update_el("8.0.0", ring="pilot"))
    assert chunk(web)["ring"] == "pilot"
    # the install script of a link of that group follows the pilot ring; other groups the ring-less URL
    s = build_site(get_settings())
    with session_scope() as db:
        plan = release_rings.install_plan(db, tenant, "web")
        assert plan.url_ring == "pilot" and [r.arch for r in plan.linux] == ["aarch64", "x86_64"]
        assert release_rings.install_plan(db, tenant, "db").url_ring is None
    assert s.updater_for("x86_64", "pilot")["sus_url"].endswith("/sus/agent/x86_64/pilot/catalog.json")
    assert s.updater_for("x86_64")["sus_url"].endswith("/sus/agent/x86_64/catalog.json")
    # the default ring cannot go; deleting another moves its devices back to the default
    assert api.delete("/api/updates/rings/broad", headers=auth(root)).status_code == 409
    assert api.delete("/api/updates/rings/pilot", headers=auth(root)).status_code == 200
    assert chunk(web)["ring"] == "broad"
    with session_scope() as db:
        scopes = set(
            db.execute(
                select(agent_updates.UpdateCatalog.scope).where(agent_updates.UpdateCatalog.active.is_(True))
            ).scalars()
        )
    assert not any(s.endswith(":pilot") for s in scopes)
    assert {"agent:x86_64:broad", "agent:aarch64:broad"} <= scopes
    # making another ring the default moves the ring-less URL to it
    assert api.post("/api/updates/rings", json={"name": "stable2"}, headers=auth(root)).status_code == 201
    assert api.patch("/api/updates/rings/stable2", json={"is_default": True}, headers=auth(root)).status_code == 200
    assert rings(api, admin)["stable2"]["_"]["is_default"] is True
    assert chunk(web)["ring"] == "stable2"


def test_withdrawing_a_pinned_downgrade_never_hands_the_authorisation_to_another_release(api, gw, site, upd, people):
    """A2: the downgrade was authorised for the pinned release; when it is withdrawn, the kill switch replaces it
    with the release below, but the authorisation does not follow (audited, chunks recompiled)."""
    for v in ("9.0.0", "9.1.0", "9.2.0"):
        upd.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
        sync(upd)
    device = enroll(gw, make_enrollment_token(people["tenant"]), hostname="dg")
    post_status(gw, device, update_el("9.2.0"))
    root = people["root"]
    pin_downgrade(api, people, "9.1.0")
    assert chunk(device)["allow_downgrade_to"] == "9.1.0"

    w = api.post(f"/api/agent-releases/{release_id('9.1.0')}/withdraw", headers=auth(root))
    assert w.status_code == 200, w.text
    agent_updates_refresh()
    assert packages("x86_64") == ["9.0.0"]  # the kill switch: the newest usable release below
    got = chunk(device)
    assert "allow_downgrade_to" not in got and "allow_downgrade_until" not in got
    with session_scope() as db:
        st = db.get(ReleaseRingState, ("broad", "x86_64"))
        assert st.pinned is True and st.downgrade_until is None
    view = rings(api, people["admin"])["broad"]["x86_64"]
    assert view["downgrade_until"] is None and view["release"]["version"] == "9.0.0"
    last = audits("release_ring.advance")[-1]
    assert last.detail["reason"] == "withdrawn" and last.detail["to"] == "9.0.0"
    assert last.detail["pinned"] is True and last.detail["downgrade_revoked"]


def test_a_downgrade_request_can_be_rejected_and_lapses_unapproved(api, gw, site, upd, people):
    """Audit M1: the request waits for a second administrator at most DOWNGRADE_REQUEST_TTL; either administrator
    can reject it, and an approved authorisation can be revoked without unpinning."""
    for v in ("10.0.0", "10.1.0"):
        upd.add(f"v{v}", ci_release(site, v, arches=("x86_64",)))
        sync(upd)
    root, root2 = auth(people["root"]), auth(people["root2"])
    body = {"release_id": release_id("10.0.0"), "downgrade_hours": 4, "reason": REASON, "mfa_code": _code()}
    assert api.put("/api/updates/rings/broad/x86_64/pin", json=body, headers=root).status_code == 200
    assert api.delete("/api/updates/rings/broad/x86_64/downgrade", headers=root2).status_code == 200
    assert audits("release_ring.downgrade_reject")
    view = rings(api, people["admin"])["broad"]["x86_64"]
    assert view["pinned"] is True and view["downgrade_request"] is None
    approve = "/api/updates/rings/broad/x86_64/downgrade/approve"
    assert api.post(approve, json={"mfa_code": _code()}, headers=root2).status_code == 404

    body["mfa_code"] = _code(1)
    assert api.put("/api/updates/rings/broad/x86_64/pin", json=body, headers=root).status_code == 200
    with session_scope() as db:  # a day later, nobody approved it
        db.execute(
            update(ReleaseRingState).values(downgrade_requested_at=utc_now() - release_rings.DOWNGRADE_REQUEST_TTL)
        )
    agent_updates_refresh()
    with session_scope() as db:
        st = db.get(ReleaseRingState, ("broad", "x86_64"))
        assert st.downgrade_requested_at is None and st.downgrade_until is None and st.pinned is True
    assert api.post(approve, json={"mfa_code": _code(1)}, headers=root2).status_code == 404


# ----------------------------------------------------------------------------- audit M2, M3, M4


def test_the_gate_needs_min_hosts_and_counts_only_hosts_that_follow_the_ring(api, gw, site, upd, people):
    """M2: an empty (or too small) ring never passes on time alone unless min_hosts is 0. M3: an agent before §16
    assigned to the ring still reads the default ring's catalog, so it does not count for the ring's gate."""
    upd.add("v11.0.0", ci_release(site, "11.0.0", arches=("x86_64",)))
    sync(upd)
    root, admin = people["root"], people["admin"]
    body = {"name": "canary", "position": 0, "soak_hours": 0, "min_healthy_pct": 100, "auto_progress": True}
    created = api.post("/api/updates/rings", json=body, headers=auth(root))
    assert created.status_code == 201 and created.json()["items"][0]["min_hosts"] == 1  # the default
    upd.add("v11.1.0", ci_release(site, "11.1.0", arches=("x86_64",)))
    sync(upd)
    gate = rings(api, root)["broad"]["x86_64"]["gate"]
    assert gate["blockers"] == ["too_few_hosts"] and gate["hosts"] == 0 and gate["min_hosts"] == 1
    assert packages("x86_64", "broad") == ["11.0.0"]

    # an agent before §16 assigned to canary: it reads the ring-less URL (the default ring's catalog)
    token = make_enrollment_token(people["tenant"])
    old = enroll(gw, token, hostname="old-canary")
    assert (
        api.put(
            "/api/updates/rings/devices", json={"device_ids": [old["device_id"]], "ring": "canary"}, headers=auth(admin)
        ).json()["updated"]
        == 1
    )
    post_status(gw, old, update_el("11.1.0", schema=None))
    agent_updates_refresh()
    assert rings(api, root)["broad"]["x86_64"]["gate"]["hosts"] == 0
    assert packages("x86_64", "broad") == ["11.0.0"]
    detail = api.get(f"/api/devices/{old['device_id']}", headers=auth(admin)).json()["update"]
    assert (detail["ring"], detail["effective_ring"]) == ("canary", "broad")
    view = rings(api, admin)
    assert view["canary"]["_"]["devices"] == 1 and view["canary"]["_"]["devices_following"] == 0

    # a §16 agent in canary follows it: the gate counts it and, healthy on the release, lets it through
    new = enroll(gw, token, hostname="new-canary")
    api.put(
        "/api/updates/rings/devices", json={"device_ids": [new["device_id"]], "ring": "canary"}, headers=auth(admin)
    )
    post_status(gw, new, update_el("11.1.0", ring="canary"))
    agent_updates_refresh()
    assert packages("x86_64", "broad") == ["11.1.0"]
    assert audits("release_ring.advance")[-1].detail["reason"] == "progression"
    assert rings(api, admin)["canary"]["_"]["devices_following"] == 1

    # min_hosts 0: an empty ring passes on time alone again (explicitly)
    assert api.patch("/api/updates/rings/canary", json={"min_hosts": 0}, headers=auth(root)).status_code == 200


def test_the_reconcile_counts_the_gate_in_sql_and_caches_it(api, gw, site, upd, people):
    """M4: the 15-second reconcile (refresh_catalogs) never loads the devices: the gate is one aggregate per
    (ring, arch, candidate), reused for GATE_CACHE_S."""
    from sqlalchemy import event

    from openedr.db import get_engine

    upd.add("v12.0.0", ci_release(site, "12.0.0", arches=("x86_64",)))
    sync(upd)
    body = {"name": "canary", "position": 0, "soak_hours": 48, "min_healthy_pct": 100, "auto_progress": True}
    assert api.post("/api/updates/rings", json=body, headers=auth(people["root"])).status_code == 201
    token = make_enrollment_token(people["tenant"])
    for i in range(5):
        d = enroll(gw, token, hostname=f"fleet-{i}")
        post_status(gw, d, update_el("12.0.0"))
    upd.add("v12.1.0", ci_release(site, "12.1.0", arches=("x86_64",)))
    sync(upd)

    statements: list[str] = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(" ".join(statement.split()).lower())

    def device_reads() -> list[str]:
        return [q for q in statements if " from device" in q or "join device " in q]

    engine = get_engine()
    event.listen(engine, "before_cursor_execute", record)
    try:
        agent_updates_refresh()  # cache cleared: one aggregate
        first = device_reads()
        assert first, "the gate was evaluated"
        for q in first:
            assert "count(" in q and "device.status_snapshot as" not in q, q
        statements.clear()
        with session_scope() as db:  # the next reconcile, inside the window: no device query at all
            agent_updates.refresh_catalogs(db, actor_type="system", actor_id="test", reason="reconcile")
        assert device_reads() == []
    finally:
        event.remove(engine, "before_cursor_execute", record)


def test_the_reported_manifest_hash_is_compared_with_the_published_releases(api, gw, site, upd, people):
    """Round 2 contract with the agent: ``<integrity manifestSha256>`` of a manifest no release of this platform has
    (for the device's architecture) makes the integrity check bad (``integrity_unknown_manifest``)."""
    from openedr import device_health
    from openedr.models import AgentRelease

    device = enroll(gw, make_enrollment_token(people["tenant"]), hostname="manifest")

    def report(sha: str) -> device_health.Check:
        now = int(utc_now().timestamp())
        xml = status_xml(device).replace(
            "</cs:computerStatus>",
            f'<integrity state="ok" checkedAt="{now}" deviations="0" manifestSha256="{sha}"/></cs:computerStatus>',
        )
        r = gw.post(
            f"/devices/{device['device_id']}/status",
            content=xml,
            headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
        )
        assert r.status_code == 200, r.text
        with session_scope() as db:
            return device_health.integrity_check(db.get(Device, uuid.UUID(device["device_id"])))

    # no release of the architecture yet: nothing to compare with, no verdict
    assert report("cd" * 32).codes == ["integrity_ok"]
    upd.add("v13.0.0", ci_release(site, "13.0.0", arches=("x86_64", "aarch64")))
    sync(upd)
    with session_scope() as db:
        published = {
            r.arch: r.manifest_sha256
            for r in db.execute(select(AgentRelease).where(AgentRelease.version == "13.0.0")).scalars()
        }
    assert report(published["x86_64"]).codes == ["integrity_ok"]
    bad = report("cd" * 32)
    assert (bad.state, bad.codes) == ("bad", ["integrity_unknown_manifest"])
    if published["aarch64"] != published["x86_64"]:  # another architecture's manifest is not this host's
        assert report(published["aarch64"]).codes == ["integrity_unknown_manifest"]
    assert report("CD" * 32).codes == ["integrity_ok"]  # malformed (uppercase): ignored, never a verdict


def test_ring_routes_accept_the_windows_msi_target(api, people):
    """Rings already resolve per target (TARGETS); the routes must not refuse windows-x86_64 before the domain."""
    root = auth(people["root"])
    bogus = {"release_id": str(uuid.uuid4())}
    r = api.put("/api/updates/rings/broad/windows-x86_64/pin", json=bogus, headers=root)
    assert r.status_code == 400 and "windows-x86_64" in r.text, r.text  # reached the domain rule
    r = api.put("/api/updates/rings/broad/sparc64/pin", json=bogus, headers=root)
    assert r.status_code == 400 and "needs the id" not in r.text, r.text  # refused by the route, not the domain
    r = api.post("/api/updates/rings/broad/windows-x86_64/promote", json={}, headers=root)
    assert r.status_code == 409 and "follows the release selection" in r.text, r.text
