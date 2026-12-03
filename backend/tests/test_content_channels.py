"""AV content by origin (K3, agent docs/contratos/canais-conteudo-av.md): slots and aliases, per-slot import, catalog
kinds older agents ignore, the content track index, the ``av_suppress`` kill-switch, content rings and the
auto-rollback (docs/features/content-rings.md)."""

import json
import secrets
import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, select, update

from openedr import agent_updates, av_content, content_rings, licensing, release_rings, release_sync
from openedr.db import session_scope
from openedr.models import (
    AgentRelease,
    Alert,
    AvContentPack,
    AvSuppression,
    ContentRingState,
    ContentRollbackRequest,
    Device,
    DeviceUpdateStatus,
    ReleaseRing,
)
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.release_helpers import make_savc, new_key
from tests.test_release_rings import chunk, post_status, update_el
from tests.test_release_sync import FakeIndex, ci_release, sync
from tests.test_release_sync import gh as gh
from tests.test_updates_ed25519 import active_packages, audits, content_only_release, packs, refresh
from tests.test_updates_ed25519 import isolated as isolated
from tests.test_updates_ed25519 import upd as upd

KINDS = "sensor_rules,feature_flags,antimalware,av_reputation,av_blocklist,av_suppress,updating"


@pytest.fixture(autouse=True)
def clean_content_state():
    """Platform-wide tables these tests touch: content ring states, kill-switch entries and the extra rings."""

    def reset() -> None:
        with session_scope() as db:
            db.execute(delete(ContentRollbackRequest))
            db.execute(delete(ContentRingState))
            db.execute(delete(AvSuppression))
            db.execute(delete(Alert).where(Alert.external_id.like("k3-%")))
            db.execute(update(Device).values(release_ring=None))
            db.execute(delete(ReleaseRing).where(ReleaseRing.name != "broad"))
            db.execute(update(ReleaseRing).where(ReleaseRing.name == "broad").values(position=0, is_default=True))
        content_rings.clear_gate_cache()
        release_rings.clear_gate_cache()
        content_rings.pack_rules.cache_clear()

    reset()
    yield
    reset()


def rules_pack(channel: str, sequence: int, rules: list[str]) -> bytes:
    body = "".join(f"rule {r} {{ condition: false }}\n" for r in rules).encode()
    return make_savc(channel=channel, sequence=sequence, content_files={"feeds/core.yar": body})


def entries(arch: str = "x86_64") -> dict[str, tuple[str, int]]:
    return {p["name"]: (p["kind"], p["sequence"]) for p in active_packages(arch) if p["kind"].startswith("av_content")}


# ----------------------------------------------------------------------------- slots and catalog kinds


def test_slots_aliases_families_and_catalog_kinds():
    assert av_content.slot("signatures") == av_content.slot("signatures-authored") == "signatures-authored"
    assert av_content.slot("hashes") == "hashes-authored" and av_content.slot("signatures-feeds") == "signatures-feeds"
    assert [av_content.family(c) for c in ("signatures-feeds", "hashes", "model-elf", "reputation")] == [
        "signatures",
        "hashes",
        "model",
        "reputation",
    ]
    assert av_content.slot_channels("signatures-authored") == ("signatures", "signatures-authored")
    assert av_content.status_name("signatures-authored") == "signatures"
    assert av_content.status_name("signatures-feeds") == "signatures-feeds"
    # legacy names stay av_content (every agent); K3 names go as a kind older agents ignore
    assert av_content.catalog_kind("signatures") == "av_content"
    assert {av_content.catalog_kind(c) for c in av_content.NEW_CHANNELS if c != "model-pe"} == {"av_content_v2"}
    # model-pe exige ABI 4: av_content_v3, que um agente ABI 3 ignora como tipo desconhecido
    assert av_content.catalog_kind("model-pe") == "av_content_v3"


def test_k3_packs_are_imported_per_slot_and_offered_with_the_kind_older_agents_ignore(upd, site):
    upd.add(
        "c1",
        content_only_release(
            site,
            "content-11",
            [
                ("av-content-signatures-10.savc", make_savc(channel="signatures", sequence=10)),
                ("av-content-signatures-authored-11.savc", make_savc(channel="signatures-authored", sequence=11)),
                # a feeds pack below the authored sequence: another slot, so not a rollback
                ("av-content-signatures-feeds-5.savc", make_savc(channel="signatures-feeds", sequence=5)),
                ("av-content-hashes-feeds-3.savc", make_savc(channel="hashes-feeds", sequence=3)),
            ],
        ),
    )
    out = sync(upd)
    assert out["outcome"] == "ok" and out["counts"]["content_imported"] == 4, out
    assert set(packs()) == {
        ("signatures", 10),
        ("signatures-authored", 11),
        ("signatures-feeds", 5),
        ("hashes-feeds", 3),
    }
    refresh()
    # one entry per SLOT: the authored slot offers its highest sequence, whatever its wire name
    assert entries() == {
        "av-content-signatures-authored": ("av_content_v2", 11),
        "av-content-signatures-feeds": ("av_content_v2", 5),
        "av-content-hashes-feeds": ("av_content_v2", 3),
    }
    # the same sequence again in the same slot under the other name, other bytes: equivocation, refused
    upd.add(
        "c2",
        content_only_release(
            site,
            "content-12",
            [("av-content-signatures-authored-10.savc", rules_pack("signatures-authored", 10, ["other"]))],
        ),
    )
    out = sync(upd)
    assert any("already registered" in r["reason"] for r in out["rejections"]), out


def test_legacy_packs_keep_the_legacy_kind_so_older_agents_still_get_them(upd, site):
    upd.add(
        "c1",
        content_only_release(
            site,
            "content-7",
            [
                ("av-content-signatures-7.savc", make_savc(channel="signatures", sequence=7)),
                ("av-content-signatures-feeds-9.savc", make_savc(channel="signatures-feeds", sequence=9)),
            ],
        ),
    )
    assert sync(upd)["counts"]["content_imported"] == 2
    refresh()
    assert entries() == {
        "av-content-signatures": ("av_content", 7),
        "av-content-signatures-feeds": ("av_content_v2", 9),
    }


def test_retention_is_per_slot(upd, site, monkeypatch):
    monkeypatch.setattr(get_settings(), "av_content_keep", 2)
    upd.add(
        "c1",
        content_only_release(
            site,
            "content-3",
            [
                ("av-content-signatures-1.savc", make_savc(channel="signatures", sequence=1)),
                ("av-content-signatures-authored-2.savc", make_savc(channel="signatures-authored", sequence=2)),
                ("av-content-signatures-authored-3.savc", make_savc(channel="signatures-authored", sequence=3)),
                ("av-content-signatures-feeds-1.savc", make_savc(channel="signatures-feeds", sequence=1)),
            ],
        ),
    )
    sync(upd)
    found = packs()
    # KEEP=2 per slot: the legacy-named sequence 1 shares the authored slot and was not even downloaded
    assert ("signatures", 1) not in found
    assert {("signatures-authored", 2), ("signatures-authored", 3), ("signatures-feeds", 1)} <= set(found)


def test_windows_gets_k3_channels_only_from_engine_abi_3():
    pack = AvContentPack(channel="signatures-feeds", sequence=1, sha256="0" * 64, size=1, min_engine=1)
    # no stored file: never offered to Windows, whatever the ABI (the header proves the format)
    for abi in (None, 2, 3):
        assert av_content.compatible(pack, "windows-x86_64", abi) is False
    assert av_content.compatible(pack, "x86_64") is True  # no stored file: the legacy Linux selection


# ----------------------------------------------------------------------------- content track index


def test_the_content_track_index_imports_only_content(site, gh, monkeypatch):
    # A distribution-server track: its bearer is the license stored in the console (the suite stores one), even with
    # OPENEDR_AGENT_RELEASE_INDEX_TOKEN set (ignored there).
    token = licensing.read_stored_token()
    assert token
    fake = FakeIndex(token)
    s = get_settings()
    monkeypatch.setattr(s, "agent_release_index_token", "test-only-" + secrets.token_hex(20))
    monkeypatch.setattr(s, "agent_release_content_index_url", f"https://{fake.HOST}/v1/content-beta/index.json")
    monkeypatch.setattr(s, "agent_release_require_timestamp", False)  # a dist track; this fake serves none
    feeds = make_savc(channel="signatures-feeds", sequence=21)
    good = fake.publish(
        f"https://{fake.HOST}/v1/r/content-21", content_only_release(site, "content-21", [("feeds.savc", feeds)])
    )
    # an agent release.json on the content track: its payloads are ignored, never imported
    agent = fake.publish(f"https://{fake.HOST}/v1/r/agent-9.9.9", ci_release(site, "9.9.9", arches=("x86_64",)))
    # a content release.json signed by an unknown key: refused
    foreign, _ = new_key()
    bad_files = content_only_release(site, "content-22", [("x.savc", make_savc(channel="hashes-feeds", sequence=22))])
    bad_files["release.json.sig"] = foreign.sign(bad_files["release.json"])
    bad = fake.publish(f"https://{fake.HOST}/v1/r/content-22", bad_files)
    fake.files[f"https://{fake.HOST}/v1/content-beta/index.json"] = json.dumps([good, agent, bad]).encode()

    def handler(request: httpx.Request) -> httpx.Response:
        return fake.handler(request) if request.url.host == fake.HOST else gh.handler(request)

    out = release_sync.run_once(transport=httpx.MockTransport(handler))
    assert out is not None and out["counts"]["content_imported"] == 1, out
    row = packs()[("signatures-feeds", 21)]
    assert row.source == "index" and row.source_ref == good
    with session_scope() as db:
        assert db.execute(select(AgentRelease).where(AgentRelease.version == "9.9.9")).first() is None
    assert any("does not verify" in r["reason"] for r in out["rejections"]), out["rejections"]
    # the license token went to the content index host only
    assert all(r.headers.get("authorization") == f"Bearer {token}" for r in fake.requests)


# ----------------------------------------------------------------------------- kill-switch


@pytest.fixture
def people(api) -> dict[str, Any]:
    tenant = make_tenant()
    _, root = make_user(tenant, "admin", platform_admin=True)
    _, admin = make_user(tenant, "admin")
    _, analyst = make_user(tenant, "analyst")
    out = {"root": login(api, root), "admin": login(api, admin), "analyst": login(api, analyst), "tenant": tenant}
    assert api.get("/api/policies", headers=auth(out["admin"])).status_code == 200  # base policies exist
    return out


def test_the_kill_switch_reaches_only_agents_that_announce_it(api, gw, people):
    token = make_enrollment_token(people["tenant"])
    capable, old = enroll(gw, token, hostname="k-1"), enroll(gw, token, hostname="k-2")
    post_status(gw, capable, kinds=KINDS)
    post_status(gw, old, kinds=KINDS.replace(",av_suppress", ""))
    # nothing suppressed yet: the capable agent still gets the (empty) chunk, the old one never
    assert chunk(capable, "av_suppress") == {"v": 1, "suppress_rules": [], "suppress_hashes": []}
    assert chunk(old, "av_suppress") is None

    url = "/api/content/suppressions"
    assert api.post(url, json={"kind": "rule", "value": "x"}, headers=auth(people["analyst"])).status_code == 403
    assert api.post(url, json={"kind": "rule", "value": "bad id!"}, headers=auth(people["admin"])).status_code == 400
    assert api.post(url, json={"kind": "hash", "value": "ab" * 10}, headers=auth(people["admin"])).status_code == 400
    glob = {"kind": "rule", "value": "SUSP_Global", "scope": "global"}
    assert api.post(url, json=glob, headers=auth(people["admin"])).status_code == 403  # platform-wide: root only
    r = api.post(
        url, json={"kind": "rule", "value": "feeds.core:SUSP_Noisy", "reason": "FP-1"}, headers=auth(people["admin"])
    )
    assert r.status_code == 201, r.text
    assert (
        api.post(
            url, json={"kind": "rule", "value": "feeds.core:SUSP_Noisy"}, headers=auth(people["admin"])
        ).status_code
        == 409
    )
    sha = "AB" * 32
    assert api.post(url, json={"kind": "hash", "value": sha}, headers=auth(people["admin"])).status_code == 201
    g = api.post(url, json=glob, headers=auth(people["root"]))
    assert g.status_code == 201 and g.json()["scope"] == "global"
    assert chunk(capable, "av_suppress") == {
        "v": 1,
        "suppress_rules": ["SUSP_Global", "feeds.core:SUSP_Noisy"],
        "suppress_hashes": [sha.lower()],
    }
    assert chunk(old, "av_suppress") is None
    assert audits("av_suppression.add")[-1].detail["scope"] == "global"

    # the platform-wide entry is listed to the platform administrator only (security review)
    listed = api.get(url, headers=auth(people["admin"])).json()["items"]
    assert {i["value"] for i in listed} == {"feeds.core:SUSP_Noisy", sha.lower()}
    listed = api.get(url, headers=auth(people["root"])).json()["items"]
    assert {i["value"] for i in listed} == {"SUSP_Global", "feeds.core:SUSP_Noisy", sha.lower()}
    gid = g.json()["id"]
    assert api.delete(f"{url}/{gid}", headers=auth(people["admin"])).status_code == 403
    assert api.delete(f"{url}/{gid}", headers=auth(people["root"])).status_code == 200
    assert chunk(capable, "av_suppress")["suppress_rules"] == ["feeds.core:SUSP_Noisy"]
    # another tenant never sees nor removes this tenant's entries
    other = make_tenant()
    _, other_admin = make_user(other, "admin")
    other_token = login(api, other_admin)
    assert api.get(url, headers=auth(other_token)).json()["items"] == []
    assert api.delete(f"{url}/{r.json()['id']}", headers=auth(other_token)).status_code == 404


# ----------------------------------------------------------------------------- rings and auto-rollback


def report(device: dict[str, Any], content: dict[str, int], *, error: str | None = None) -> None:
    with session_scope() as db:
        db.execute(delete(DeviceUpdateStatus).where(DeviceUpdateStatus.device_id == uuid.UUID(device["device_id"])))
        db.add(
            DeviceUpdateStatus(
                device_id=uuid.UUID(device["device_id"]),
                tenant_id=uuid.UUID(device["tenant_id"]),
                content=content,
                last_error=error,
                last_error_at=utc_now() if error else None,
            )
        )


def alert(device: dict[str, Any], rule_id: str) -> None:
    now = utc_now()
    with session_scope() as db:
        db.add(
            Alert(
                tenant_id=uuid.UUID(device["tenant_id"]),
                device_id=uuid.UUID(device["device_id"]),
                source="detection",
                external_id=f"k3-{uuid.uuid4().hex}",
                group_key="k3",
                severity="high",
                severity_rank=4,
                title="Malware",
                summary={"rule_id": rule_id, "threat_source": "rules"},
                event_id=uuid.uuid4().hex,
                observed_at=now,
                first_seen=now,
                last_seen=now,
            )
        )


def ring_pack(ring: str, slot: str) -> int | None:
    with session_scope() as db:
        st = db.get(ContentRingState, (ring, slot))
        pack = db.get(AvContentPack, st.pack_id) if st is not None and st.pack_id else None
        return pack.sequence if pack else None


def two_rings(api, gw, people, canary_devices: list[dict[str, Any]]) -> None:
    body = {"name": "internal", "position": 0, "soak_hours": 0, "min_healthy_pct": 0, "min_hosts": 1}
    assert api.post("/api/updates/rings", json=body, headers=auth(people["root"])).status_code == 201
    ids = [d["device_id"] for d in canary_devices]
    r = api.put(
        "/api/updates/rings/devices", json={"device_ids": ids, "ring": "internal"}, headers=auth(people["admin"])
    )
    assert r.status_code == 200
    # agents that follow their assigned ring (schema-2 updating): only those count in the ring's gate
    for d in canary_devices:
        post_status(gw, d, update_el("4.0.0", ring="internal"), kinds=KINDS)


def test_content_goes_ring_by_ring_through_the_gate(api, gw, site, upd, people, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "content_ring_soak_hours", 0)
    monkeypatch.setattr(s, "content_ring_max_detect_pct", 40.0)
    token = make_enrollment_token(people["tenant"])
    inner = [enroll(gw, token, hostname=f"i-{n}") for n in range(2)]
    outer = enroll(gw, token, hostname="o-1")
    for d in [*inner, outer]:
        post_status(gw, d, kinds=KINDS)
    two_rings(api, gw, people, inner)
    upd.add("c1", content_only_release(site, "content-1", [("f1.savc", rules_pack("signatures-feeds", 1, ["Old"]))]))
    sync(upd)
    # a new slot's first pack: the first ring follows it, the next ring waits for the gate (no host has it yet)
    assert ring_pack("internal", "signatures-feeds") == 1 and ring_pack("broad", "signatures-feeds") is None
    assert "av-content-signatures-feeds" in entries_ring("internal")
    assert "av-content-signatures-feeds" not in entries_ring("broad")
    view = api.get("/api/content/rings", headers=auth(people["root"])).json()
    gate = next(i for i in view["items"] if i["ring"] == "broad")["gate"]
    assert gate["blockers"] == ["too_few_hosts"] and gate["candidate"]["sequence"] == 1
    assert api.get("/api/content/rings", headers=auth(people["admin"])).status_code == 403

    # the internal hosts run it: the gate passes and the content moves on by itself
    for d in inner:
        report(d, {"signatures-feeds": 1})
    content_rings.clear_gate_cache()
    refresh()
    assert ring_pack("broad", "signatures-feeds") == 1
    assert audits("content_ring.move")[-1].detail["reason"] == "progression"

    # pack 2 brings a new rule that fires on half the internal hosts: above 40 %, held
    upd.add(
        "c2", content_only_release(site, "content-2", [("f2.savc", rules_pack("signatures-feeds", 2, ["Old", "New"]))])
    )
    sync(upd)
    for d in inner:
        report(d, {"signatures-feeds": 2})
    alert(inner[0], "feeds.core:New")
    alert(inner[0], "feeds.core:Old")  # not a NEW rule: never counts
    content_rings.clear_gate_cache()
    refresh()
    assert ring_pack("internal", "signatures-feeds") == 2 and ring_pack("broad", "signatures-feeds") == 1
    view = api.get("/api/content/rings", headers=auth(people["root"])).json()
    gate = next(i for i in view["items"] if i["ring"] == "broad")["gate"]
    assert gate["blockers"] == ["detection_rate"] and gate["worst_rule"] == "feeds.core:New"
    assert gate["detect_pct"] == 50.0
    # a manual promotion needs force while the gate is blocked; forced, it is audited
    url = "/api/content/rings/broad/signatures-feeds/promote"
    blocked = api.post(url, json={}, headers=auth(people["root"]))
    assert blocked.status_code == 409 and blocked.json()["error"]["code"] == "gate_blocked"
    assert api.post(url, json={"force": True}, headers=auth(people["root"])).status_code == 200
    assert ring_pack("broad", "signatures-feeds") == 2
    assert audits("content_ring.move")[-1].detail["reason"] == "forced"
    # step back: the ring goes to the pack below and stays pinned until released
    back = api.post("/api/content/rings/broad/signatures-feeds/step-back", headers=auth(people["root"]))
    assert back.status_code == 200 and ring_pack("broad", "signatures-feeds") == 1
    refresh()
    assert ring_pack("broad", "signatures-feeds") == 1  # pinned: progression leaves it alone
    assert entries_ring("broad")["av-content-signatures-feeds"][1] == 1
    assert api.post("/api/content/rings/broad/signatures-feeds/unpin", headers=auth(people["root"])).status_code == 200


def entries_ring(ring: str, arch: str = "x86_64") -> dict[str, tuple[str, int]]:
    with session_scope() as db:
        row = agent_updates.active_catalog(db, arch, ring)
        assert row is not None
        body = json.loads(bytes(row.body))["packages"]
    return {p["name"]: (p["kind"], p["sequence"]) for p in body if p["kind"].startswith("av_content")}


def test_a_content_refusal_in_the_ring_blocks_the_gate(api, gw, site, upd, people, monkeypatch):
    monkeypatch.setattr(get_settings(), "content_ring_soak_hours", 0)
    token = make_enrollment_token(people["tenant"])
    inner = enroll(gw, token, hostname="i-1")
    post_status(gw, inner, kinds=KINDS)
    two_rings(api, gw, people, [inner])
    upd.add("c1", content_only_release(site, "content-1", [("h.savc", make_savc(channel="hashes-feeds", sequence=4))]))
    sync(upd)
    report(inner, {"hashes-feeds": 4}, error="content_rejected")
    content_rings.clear_gate_cache()
    refresh()
    assert ring_pack("broad", "hashes-feeds") is None
    view = api.get("/api/content/rings", headers=auth(people["root"])).json()
    assert "content_rejected" in next(i for i in view["items"] if i["ring"] == "broad")["gate"]["blockers"]


@pytest.mark.parametrize(("firing", "rolled_back"), [(3, True), (1, False)])
def test_auto_rollback_pauses_and_a_platform_admin_confirms_the_withdrawal(
    api, gw, site, upd, people, monkeypatch, firing, rolled_back
):
    s = get_settings()
    monkeypatch.setattr(s, "content_rollback_pct", 20.0)
    monkeypatch.setattr(s, "content_rollback_min_devices", 2)
    token = make_enrollment_token(people["tenant"])
    hosts = [enroll(gw, token, hostname=f"h-{n}") for n in range(5)]
    for d in hosts:
        post_status(gw, d, kinds=KINDS)
    upd.add("c1", content_only_release(site, "content-1", [("f1.savc", rules_pack("signatures-feeds", 1, ["Old"]))]))
    sync(upd)
    upd.add(
        "c2", content_only_release(site, "content-2", [("f2.savc", rules_pack("signatures-feeds", 2, ["Old", "Bad"]))])
    )
    sync(upd)
    for d in hosts:
        report(d, {"signatures-feeds": 2})
    for d in hosts[:firing]:
        alert(d, "feeds.core:Bad")
    for d in hosts:
        alert(d, "feeds.core:Old")  # an old rule firing everywhere is not this pack's doing
    opened = release_sync.content_rollback_once()
    pack2 = packs()[("signatures-feeds", 2)]
    if not rolled_back:  # 1 of 5 = 20 %, not above it, and below the minimum of 2 devices
        assert opened == [] and pack2.withdrawn_at is None
        return
    # A1: the job pauses the track and asks; it withdraws and suppresses nothing by itself
    assert opened == [pack2.id] and pack2.withdrawn_at is None
    assert av_content.content_file(pack2.sha256).exists()
    with session_scope() as db:
        assert db.execute(select(AvSuppression)).scalars().all() == []
    event = audits("av_content.rollback_requested")[-1]
    # one tenant (a single-tenant installation: K = 1), weighed: at most floor(1 / 1) + 1 = 2 of its 3 hosts count
    assert event.detail["offending"] == {"feeds.core:Bad": {"devices": 3, "weighted": 2, "tenants": 1}}
    assert event.detail["hosts"] == 5
    assert release_sync.content_rollback_once() == []  # one request per pack
    view = api.get("/api/content/rollbacks", headers=auth(people["root"])).json()["items"]
    assert [(r["status"], r["pack"]["sequence"]) for r in view] == [("pending", 2)]
    url = f"/api/content/rollbacks/{view[0]['id']}/confirm"
    assert api.get("/api/content/rollbacks", headers=auth(people["admin"])).status_code == 403
    assert api.post(url, json={}, headers=auth(people["admin"])).status_code == 403
    r = api.post(url, json={"reason": "FP storm"}, headers=auth(people["root"]))
    assert r.status_code == 200 and r.json()["status"] == "confirmed", r.text
    assert packs()[("signatures-feeds", 2)].withdrawn_at is not None
    assert not av_content.content_file(pack2.sha256).exists()
    event = audits("av_content.auto_rollback")[-1]
    assert event.actor_type == "user" and event.detail["suppressed"] == ["feeds.core:Bad"]
    # the catalogs fall back to N-1 and every capable agent gets the rule suppressed
    assert entries()["av-content-signatures-feeds"] == ("av_content_v2", 1)
    assert chunk(hosts[0], "av_suppress")["suppress_rules"] == ["feeds.core:Bad"]
    with session_scope() as db:
        (row,) = db.execute(select(AvSuppression)).scalars().all()
        assert (row.tenant_id, row.source, row.pack_id) == (None, "auto_rollback", pack2.id)
    assert api.post(url, json={}, headers=auth(people["root"])).status_code == 409  # already decided
    # idempotent: nothing left to roll back
    assert release_sync.content_rollback_once() == []


def test_auto_rollback_leaves_old_packs_alone(gw, site, upd, people, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "content_rollback_min_devices", 1)
    token = make_enrollment_token(people["tenant"])
    host = enroll(gw, token, hostname="h-1")
    upd.add("c1", content_only_release(site, "content-1", [("f1.savc", rules_pack("signatures-feeds", 1, ["New"]))]))
    sync(upd)
    with session_scope() as db:
        db.execute(update(AvContentPack).values(imported_at=utc_now() - timedelta(days=30)))
    report(host, {"signatures-feeds": 1})
    alert(host, "feeds.core:New")
    assert release_sync.content_rollback_once() == []  # older than the max age: a real outbreak, not a new pack
