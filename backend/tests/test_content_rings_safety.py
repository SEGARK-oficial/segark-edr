"""Security review A1 and the kill-switch listing (docs/features/content-rings.md): the content rollback signal and
the ring gate count a new rule's detections only on hosts that run the pack, weighed per tenant with at least K
distinct tenants; the job pauses the slot's track and asks a platform administrator instead of acting
platform-wide; a tenant administrator lists only his tenant's kill-switch entries."""

import uuid
from typing import Any

from sqlalchemy import select

from openedr import content_rings, release_sync
from openedr.db import session_scope
from openedr.models import AvContentPack, ContentRollbackRequest
from openedr.settings import get_settings
from tests.conftest import auth, enroll, make_enrollment_token, make_tenant
from tests.test_content_channels import (
    KINDS,
    alert,
    entries_ring,
    report,
    ring_pack,
    rules_pack,
    two_rings,
)
from tests.test_content_channels import clean_content_state as clean_content_state
from tests.test_content_channels import people as people
from tests.test_release_rings import post_status
from tests.test_release_sync import gh as gh
from tests.test_release_sync import sync
from tests.test_updates_ed25519 import audits, content_only_release, packs, refresh
from tests.test_updates_ed25519 import isolated as isolated
from tests.test_updates_ed25519 import upd as upd

# ----------------------------------------------------------------------------- weighing (pure)


def test_weigh_needs_k_tenants_and_caps_each_one():
    a, b, c = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    # 100 hosts, 10 %: threshold 10; K = 3 caps each tenant at floor(10 / 3) + 1 = 4
    one = content_rings.weigh({a: 90}, hosts=100, pct=10.0, k=3)
    assert (one.devices, one.weighted, one.tenants, one.over) == (90, 4, 1, False)
    two = content_rings.weigh({a: 90, b: 90}, hosts=100, pct=10.0, k=3)
    assert (two.weighted, two.over) == (8, False)  # two tenants never reach it, however many hosts they claim
    three = content_rings.weigh({a: 90, b: 4, c: 4}, hosts=100, pct=10.0, k=3)
    assert (three.weighted, three.tenants, three.over) == (12, 3, True)
    thin = content_rings.weigh({a: 90, b: 1, c: 1}, hosts=100, pct=10.0, k=3)
    assert (thin.weighted, thin.over) == (6, False)  # a big tenant plus two token hosts is not enough
    # single-tenant installation (K = 1): the old rule, strictly above the threshold
    assert content_rings.weigh({a: 11}, hosts=100, pct=10.0, k=1).over is True
    assert content_rings.weigh({a: 10}, hosts=100, pct=10.0, k=1).over is False
    # the minimum of devices holds after weighing
    assert content_rings.weigh({a: 3}, hosts=5, pct=20.0, k=1, min_devices=3).over is True
    assert content_rings.weigh({a: 2}, hosts=5, pct=20.0, k=1, min_devices=3).over is False


def test_tenants_needed_is_k_or_every_running_tenant():
    s = get_settings()
    assert s.content_rollback_min_tenants == 3
    assert [content_rings.tenants_needed(n) for n in (0, 1, 2, 3, 9)] == [1, 1, 2, 3, 3]


# ----------------------------------------------------------------------------- the rollback signal


def two_packs(upd, site) -> AvContentPack:
    upd.add("c1", content_only_release(site, "content-1", [("f1.savc", rules_pack("signatures-feeds", 1, ["Old"]))]))
    sync(upd)
    upd.add(
        "c2", content_only_release(site, "content-2", [("f2.savc", rules_pack("signatures-feeds", 2, ["Old", "Bad"]))])
    )
    sync(upd)
    return packs()[("signatures-feeds", 2)]


def fleet(gw, tenant: uuid.UUID, n: int, prefix: str, sequence: int = 2) -> list[dict[str, Any]]:
    token = make_enrollment_token(tenant)
    out = [enroll(gw, token, hostname=f"{prefix}-{i}") for i in range(n)]
    for d in out:
        post_status(gw, d, kinds=KINDS)
        report(d, {"signatures-feeds": sequence})
    return out


def requests() -> list[ContentRollbackRequest]:
    with session_scope() as db:
        return list(db.execute(select(ContentRollbackRequest)).scalars())


def test_one_tenant_cannot_open_a_rollback_alone(gw, site, upd, people, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "content_rollback_pct", 20.0)
    monkeypatch.setattr(s, "content_rollback_min_devices", 2)
    pack2 = two_packs(upd, site)
    noisy = fleet(gw, people["tenant"], 6, "a")
    b, c, _d = (fleet(gw, make_tenant(), 2, f"t{n}") for n in range(3))
    # 12 hosts of 4 tenants run pack 2 (K = 3, threshold 2.4, cap 1): one tenant's 6 hosts weigh 1
    for host in noisy:
        alert(host, "feeds.core:Bad")
    assert release_sync.content_rollback_once() == [] and requests() == []
    # a second tenant joins: still 2 tenants, below K
    alert(b[0], "feeds.core:Bad")
    assert release_sync.content_rollback_once() == []
    # a third one: 3 tenants, weighted 3 > 2.4 and >= 2 devices
    alert(c[0], "feeds.core:Bad")
    assert release_sync.content_rollback_once() == [pack2.id]
    (req,) = requests()
    assert (req.status, req.hosts, req.tenants) == ("pending", 12, 4)
    assert req.offending == {"feeds.core:Bad": {"devices": 8, "weighted": 3, "tenants": 3}}
    assert packs()[("signatures-feeds", 2)].withdrawn_at is None  # nothing withdrawn by the job


def test_hosts_that_do_not_run_the_pack_do_not_count(gw, site, upd, people, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "content_rollback_pct", 20.0)
    monkeypatch.setattr(s, "content_rollback_min_devices", 2)
    pack2 = two_packs(upd, site)
    running = fleet(gw, people["tenant"], 2, "r")
    behind = fleet(gw, people["tenant"], 3, "b", sequence=1)
    # the hosts still on pack 1 cannot have detected a rule of pack 2: their claims are ignored
    for host in behind:
        alert(host, "feeds.core:Bad")
    alert(running[0], "feeds.core:Bad")
    with session_scope() as db:
        pack = db.get(AvContentPack, pack2.id)
        found = content_rings.detections(db, pack, frozenset({"Bad"}), pack.imported_at)
    assert found == {"feeds.core:Bad": {people["tenant"]: 1}}
    assert release_sync.content_rollback_once() == []  # 1 of the 2 hosts that run it, below 2 devices


# ----------------------------------------------------------------------------- the paused track and the decision


def open_request(pack_id: uuid.UUID) -> uuid.UUID:
    with session_scope() as db:
        pack = db.get(AvContentPack, pack_id)
        w = content_rings.Weighed(devices=3, weighted=3, tenants=3, over=True)
        row = content_rings.open_request(db, content_rings.RollbackDecision(pack, 10, 3, {"feeds.core:Bad": w}))
        return row.id


def test_a_pending_request_pauses_the_track_until_a_platform_admin_dismisses_it(
    api, gw, site, upd, people, monkeypatch
):
    s = get_settings()
    monkeypatch.setattr(s, "content_ring_soak_hours", 0)
    token = make_enrollment_token(people["tenant"])
    inner = enroll(gw, token, hostname="i-1")
    post_status(gw, inner, kinds=KINDS)
    two_rings(api, gw, people, [inner])
    pack2 = two_packs(upd, site)
    assert ring_pack("internal", "signatures-feeds") == 2
    report(inner, {"signatures-feeds": 2})  # the gate to broad would pass now
    req = open_request(pack2.id)
    content_rings.clear_gate_cache()
    refresh()
    assert ring_pack("broad", "signatures-feeds") is None  # paused: broad does not receive pack 2
    view = api.get("/api/content/rings", headers=auth(people["root"])).json()
    gate = next(i for i in view["items"] if i["ring"] == "broad" and i["slot"] == "signatures-feeds")["gate"]
    assert gate["blockers"] == ["rollback_pending"]
    assert [r["status"] for r in view["rollbacks"]] == ["pending"]
    # not even a forced promotion while the request is pending
    url = "/api/content/rings/broad/signatures-feeds/promote"
    r = api.post(url, json={"force": True}, headers=auth(people["root"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "rollback_pending"
    # a newer pack does not reach the first ring either
    upd.add(
        "c3",
        content_only_release(site, "content-3", [("f3.savc", rules_pack("signatures-feeds", 3, ["Old", "Bad"]))]),
    )
    sync(upd)
    assert ring_pack("internal", "signatures-feeds") == 2
    assert entries_ring("internal")["av-content-signatures-feeds"][1] == 2
    # the dismissal needs a reason and a platform administrator; then the track resumes
    dismiss = f"/api/content/rollbacks/{req}/dismiss"
    assert api.post(dismiss, json={"reason": "outbreak"}, headers=auth(people["admin"])).status_code == 403
    assert api.post(dismiss, json={}, headers=auth(people["root"])).status_code == 400
    r = api.post(dismiss, json={"reason": "real outbreak, rule is right"}, headers=auth(people["root"]))
    assert r.status_code == 200 and r.json()["status"] == "dismissed", r.text
    assert audits("av_content.rollback_dismissed")[-1].detail["reason"] == "real outbreak, rule is right"
    content_rings.clear_gate_cache()
    refresh()
    assert ring_pack("internal", "signatures-feeds") == 3
    assert packs()[("signatures-feeds", 2)].withdrawn_at is None
    # a decided request is never reopened for the same pack
    assert api.post(dismiss, json={"reason": "again"}, headers=auth(people["root"])).status_code == 409


# ----------------------------------------------------------------------------- kill-switch listing


def test_a_tenant_admin_lists_only_his_tenants_suppressions(api, people):
    url = "/api/content/suppressions"
    g = api.post(url, json={"kind": "rule", "value": "SUSP_Global", "scope": "global"}, headers=auth(people["root"]))
    assert g.status_code == 201, g.text
    t = api.post(url, json={"kind": "rule", "value": "SUSP_Mine"}, headers=auth(people["admin"]))
    assert t.status_code == 201, t.text
    mine = api.get(url, headers=auth(people["admin"])).json()["items"]
    assert [(i["value"], i["scope"]) for i in mine] == [("SUSP_Mine", "tenant")]
    everything = api.get(url, headers=auth(people["root"])).json()["items"]
    assert {(i["value"], i["scope"]) for i in everything} == {("SUSP_Mine", "tenant"), ("SUSP_Global", "global")}
    # and the global entry is still not his to remove
    assert api.delete(f"{url}/{g.json()['id']}", headers=auth(people["admin"])).status_code == 403
