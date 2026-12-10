"""File reputation (docs/features/reputation.md): the hash lists and their console API, four eyes for
allow entries, the av_reputation/av_blocklist chunks and the compiler, expiry."""

import json
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from openedr import reputation
from openedr.api import app as api_module
from openedr.db import session_scope
from openedr.models import AuditEvent, DevicePolicy, HashListEntry, PolicyChunk, User
from openedr.policy import compiler
from openedr.policy import types as T
from openedr.policy.schemas import PolicyContentError, normalise
from openedr.timeutil import iso, utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, report_status

W37_KINDS = ALL_KINDS + ",av_reputation,av_blocklist"
H1, H2, H3, H4 = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    a1_id, a1 = make_user(tenant, "admin")
    _, a2 = make_user(tenant, "admin")
    _, analyst = make_user(tenant, "analyst")
    _, responder = make_user(tenant, "responder")
    _, viewer = make_user(tenant, "viewer")
    a1_token = login(api, a1)
    api.get("/api/policies", headers=auth(a1_token))  # the tenant's base policies (as at tenant creation)
    web = enroll(gw, make_enrollment_token(tenant, group_name="web"), hostname="web-1")
    old = enroll(gw, make_enrollment_token(tenant, group_name="db"), hostname="old-1")
    report_status(gw, web, kinds=W37_KINDS)  # a W3.7 agent
    report_status(gw, old)  # agent 6d152ee: never gets the new kinds
    return {
        "tenant": tenant,
        "a1_id": a1_id,
        "a1": a1_token,
        "a2": login(api, a2),
        "analyst": login(api, analyst),
        "responder": login(api, responder),
        "viewer": login(api, viewer),
        "web": web,
        "old": old,
    }


def _add(api, token, sha, list_="block", status=201, **extra):
    body = {"sha256": sha, "list": list_, "comment": extra.pop("comment", "INC-1234"), **extra}
    r = api.post("/api/reputation/hashes", json=body, headers=auth(token))
    assert r.status_code == status, r.text
    return r.json()


def _chunk(device, kind):
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == kind), None)
        return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content)


def _blocked(device):
    chunk = _chunk(device, "av_blocklist")
    return None if chunk is None else [e["sha256"] for e in chunk["sha256_block"]]


def _audit(tenant, action):
    with session_scope() as db:
        return list(
            db.execute(select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == action)).scalars()
        )


def _old_enough(user_id):
    """Four eyes (R4-01): an account controls another until the latter owns its credentials for a day."""
    with session_scope() as db:
        u = db.get(User, user_id)
        u.password_changed_at = utc_now() - timedelta(days=2)
        u.created_at = utc_now() - timedelta(days=3)


# ------------------------------------------------------------------------------ chunk mirrors and types


@pytest.mark.parametrize(
    ("kind", "content"),
    [
        ("av_reputation", {"v": 1, "lookup": {"enabled": True}}),
        (
            "av_reputation",
            {"v": 1, "lookup": {"enabled": False, "timeout_ms": 1000, "max_lookups_per_sec": 1000, "cache_entries": 0}},
        ),
        ("av_blocklist", {"v": 1, "sha256_block": []}),
        (
            "av_blocklist",
            {"v": 1, "sha256_block": [{"sha256": H1, "name": "Mirai", "comment": "INC-1"}, {"sha256": H2}]},
        ),
    ],
)
def test_w37_chunks_the_agent_accepts(kind, content):
    assert normalise(kind, content) == content


@pytest.mark.parametrize(
    ("kind", "content", "reason"),
    [
        ("av_reputation", {"v": 1}, "lookup"),
        ("av_reputation", {"v": 2, "lookup": {"enabled": True}}, "v"),
        ("av_reputation", {"v": 1, "lookup": {"enabled": True, "timeout_ms": 999}}, "timeout_ms"),
        ("av_reputation", {"v": 1, "lookup": {"enabled": True, "timeout_ms": 10001}}, "timeout_ms"),
        ("av_reputation", {"v": 1, "lookup": {"enabled": True, "max_lookups_per_sec": 0}}, "max_lookups_per_sec"),
        ("av_reputation", {"v": 1, "lookup": {"enabled": True, "cache_entries": 100001}}, "cache_entries"),
        ("av_reputation", {"v": 1, "lookup": {"enabled": True, "url": "https://x"}}, "Extra inputs"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": H1.upper()}]}, "SHA-256"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": H1}, {"sha256": H1}]}, "duplicates"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": H1, "name": "x" * 129}]}, "name"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": H1, "name": "a\x07b"}]}, "control"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": H1, "comment": "c" * 257}]}, "comment"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": H1, "why": "x"}]}, "Extra inputs"),
        ("av_blocklist", {"v": 1, "sha256_block": [{"sha256": f"{i:064x}"} for i in range(10_001)]}, "10000"),
    ],
)
def test_w37_chunks_the_agent_would_refuse(kind, content, reason):
    with pytest.raises(PolicyContentError, match=reason):
        normalise(kind, content)


def test_reputation_section_is_on_by_default_and_has_a_form():
    rec = T.recommended("threat_protection")
    assert rec["reputation"] == {
        "v": 1,
        "lookup": {"enabled": True, "timeout_ms": 10_000, "max_lookups_per_sec": 50, "cache_entries": 10_000},
        # SEGARK Labs phase 2 (C10): the platform's own switch, never in the agent chunk (tests/test_intel_feed.py)
        "intel_prevention": True,
    }
    chunk = {k: v for k, v in rec["reputation"].items() if k != "intel_prevention"}
    # Onda 4 appends the agent update schedule (agent contract §11)
    assert T.TYPE_CHUNKS["threat_protection"] == (
        "feature_flags",
        "antimalware",
        "av_reputation",
        "updating",
        "self_protection",
        "windows_scan_exclusions",  # Windows agents only (their own chunk, out of the antimalware one)
        "ransomguard",  # agent contract ransomguard.md §1, only to agents that announce it
        "behavior",  # agent contract comportamental.md §1 (motor comportamental em sombra), likewise
    )
    section = next(s for s in T._sections()["threat_protection"] if s["id"] == "reputation")
    by_path = {tuple(f["path"]): f for f in section["fields"]}
    assert by_path[("reputation", "lookup", "enabled")]["advisory"] is True
    assert (
        by_path[("reputation", "lookup", "timeout_ms")]["min"],
        by_path[("reputation", "lookup", "timeout_ms")]["max"],
    ) == (1000, 10_000)
    assert by_path[("reputation", "lookup", "max_lookups_per_sec")]["max"] == 1000
    assert by_path[("reputation", "lookup", "cache_entries")]["max"] == 100_000
    content = T.normalise_content("threat_protection", {"reputation": {"lookup": {"enabled": False}}})
    assert content["reputation"]["lookup"] == {**rec["reputation"]["lookup"], "enabled": False}
    assert T.deviations("threat_protection", content) == 1  # "não recomendado"
    with pytest.raises(PolicyContentError, match="timeout_ms"):
        T.normalise_content("threat_protection", {"reputation": {"lookup": {"timeout_ms": 50}}})
    # a version stored before migration 0015 still produces the recommended chunk
    legacy = {k: v for k, v in rec.items() if k != "reputation"}
    assert T.chunks_for("threat_protection", legacy)["av_reputation"] == chunk
    assert T.chunks_for("threat_protection", rec)["av_reputation"] == chunk


def test_turning_the_lookup_off_needs_a_second_admin_when_the_tenant_requires_one(api, org):
    # the tenant requires a second administrator (optional since migration 0042)
    assert (
        api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["a1"])).status_code
        == 200
    )
    tp = next(
        p
        for p in api.get("/api/policies", params={"type": "threat_protection"}, headers=auth(org["a1"])).json()["items"]
        if p["is_base"]
    )
    body = {"content": {"reputation": {"lookup": {"enabled": False}}}, "note": "no cloud"}
    v = api.post(f"/api/policies/{tp['id']}/versions", json=body, headers=auth(org["a1"])).json()
    assert [c["path"] for c in v["risky_changes"]] == [["reputation", "lookup", "enabled"]]
    r = api.post(f"/api/policies/{tp['id']}/versions/{v['version']}/publish", headers=auth(org["a1"]))
    assert r.json()["approval_required"] is True
    assert _chunk(org["web"], "av_reputation")["lookup"]["enabled"] is True  # nothing changed yet
    r = api.post(f"/api/policies/{tp['id']}/versions/{v['version']}/approve", headers=auth(org["a2"]))
    assert r.status_code == 200, r.text
    assert _chunk(org["web"], "av_reputation")["lookup"]["enabled"] is False
    # the limits are not risky: they publish directly
    body = {"content": {"reputation": {"lookup": {"enabled": False, "timeout_ms": 2000}}}, "note": "fast"}
    v = api.post(f"/api/policies/{tp['id']}/versions", json=body, headers=auth(org["a1"])).json()
    r = api.post(f"/api/policies/{tp['id']}/versions/{v['version']}/publish", headers=auth(org["a1"]))
    assert r.json()["approval_required"] is False
    assert _chunk(org["web"], "av_reputation")["lookup"]["timeout_ms"] == 2000


# ------------------------------------------------------------------------------ console API: lists


def test_roles_read_and_write(api, org):
    assert api.get("/api/reputation/hashes", headers=auth(org["viewer"])).status_code == 403
    assert api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["viewer"])).status_code == 403
    assert api.get("/api/reputation/hashes", headers=auth(org["analyst"])).status_code == 200
    for token in ("analyst", "responder"):
        _add(api, org[token], H1, status=403)
    entry = _add(api, org["a1"], H1)
    for path in (f"/api/reputation/hashes/{entry['id']}/approve", f"/api/reputation/hashes/{entry['id']}/reject"):
        assert api.post(path, headers=auth(org["responder"])).status_code == 403
    assert api.delete(f"/api/reputation/hashes/{entry['id']}", headers=auth(org["analyst"])).status_code == 403
    r = api.patch(f"/api/reputation/hashes/{entry['id']}", json={"name": "x"}, headers=auth(org["analyst"]))
    assert r.status_code == 403


def test_block_is_immediate_audited_and_reaches_announcing_agents(api, org):
    assert _blocked(org["web"]) == []  # always sent to a W3.7 agent, empty when nothing is blocked
    entry = _add(api, org["a1"], H1.upper(), name="Linux/Mirai-R", expires_at=None)
    assert entry["sha256"] == H1 and entry["state"] == "active" and entry["effective"] is True
    assert entry["score"] == 0 and entry["band"] == "malware" and entry["approval_required"] is False
    assert entry["devices_changed"] >= 1 and entry["created_by"]["username"]
    assert _blocked(org["web"]) == [H1]
    assert _chunk(org["web"], "av_blocklist")["sha256_block"] == [{"sha256": H1, "name": "Linux/Mirai-R"}]
    assert _chunk(org["web"], "av_reputation") == {
        k: v for k, v in T.recommended("threat_protection")["reputation"].items() if k != T.INTEL_PREVENTION
    }
    assert _chunk(org["old"], "av_blocklist") is None and _chunk(org["old"], "av_reputation") is None
    # the default name is implied (contract §7.4): the 1 MiB budget goes to hashes; comments stay here
    _add(api, org["a1"], H2)
    assert {"sha256": H2} in _chunk(org["web"], "av_blocklist")["sha256_block"]
    [event] = [e for e in _audit(org["tenant"], "reputation.hash_add") if e.target_id == entry["id"]]
    assert event.detail["comment"] == "INC-1234" and event.detail["list"] == "block" and event.actor_type == "user"


def test_create_validation(api, org):
    h = auth(org["a1"])
    cases = [
        {"sha256": "xyz", "list": "block", "comment": "c"},
        {"sha256": H1, "list": "block", "comment": ""},
        {"sha256": H1, "list": "block"},
        {"sha256": H1, "list": "grey", "comment": "c"},
        {"sha256": H1, "list": "block", "comment": "c", "score": 20},
        {"sha256": H1, "list": "allow", "comment": "c", "score": 69},
        {"sha256": H1, "list": "block", "comment": "c", "expires_at": iso(utc_now() - timedelta(minutes=1))},
        {"sha256": H1, "list": "block", "comment": "c", "name": "a\x00b"},
        {"sha256": H1, "list": "block", "comment": "c", "extra": 1},
    ]
    for body in cases:
        r = api.post("/api/reputation/hashes", json=body, headers=h)
        assert r.status_code == 400, (body, r.text)
    ok = _add(api, org["a1"], H1, score=19, expires_at=iso(utc_now() + timedelta(days=1)))
    assert ok["score"] == 19 and ok["expires_at"]


@pytest.mark.usefixtures("second_approval_on")
def test_a_hash_is_never_in_both_lists(api, org):
    _add(api, org["a1"], H1)
    r = _add(api, org["a2"], H1, "allow", status=409)
    assert r["error"]["code"] == "conflict" and "block list" in r["error"]["message"]
    _add(api, org["a1"], H2, "allow")
    r = _add(api, org["a1"], H2, status=409)
    assert "allow list (waiting for approval)" in r["error"]["message"]
    with session_scope() as db:  # the database enforces it too
        db.add(HashListEntry(tenant_id=org["tenant"], sha256=H2, list="block", score=0, comment="x", state="active"))
        with pytest.raises(IntegrityError, match="uq_hash_list_entry_live"):
            db.flush()
        db.rollback()


def test_block_of_a_hash_an_exclusions_policy_allows_is_refused(api, org):
    # the tenant requires a second administrator (optional since migration 0042)
    assert (
        api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["a1"])).status_code
        == 200
    )
    base = next(
        p
        for p in api.get("/api/policies", params={"type": "exclusions"}, headers=auth(org["a1"])).json()["items"]
        if p["is_base"]
    )
    body = {"content": {"allowlists": {"sha256_allow": [H3]}}, "note": "vendor tool"}
    assert api.post(f"/api/policies/{base['id']}/versions", json=body, headers=auth(org["a1"])).status_code == 201
    assert api.post(f"/api/policies/{base['id']}/versions/2/publish", headers=auth(org["a1"])).status_code == 200
    # a version waiting for approval allows nothing yet
    pending = api.get("/api/reputation/verdict", params={"sha256": H3}, headers=auth(org["analyst"])).json()
    assert pending["policy_allow"] == []
    assert api.post(f"/api/policies/{base['id']}/versions/2/approve", headers=auth(org["a2"])).status_code == 200
    r = _add(api, org["a1"], H3, status=409)
    assert r["error"]["code"] == "allowed_by_policy" and base["name"] in r["error"]["message"]
    view = api.get("/api/reputation/verdict", params={"sha256": H3}, headers=auth(org["analyst"])).json()
    assert view["policy_allow"] == [{"id": base["id"], "name": base["name"]}]


def test_block_entries_a_device_allows_are_left_out_of_its_blocklist(api, gw, org):
    _add(api, org["a1"], H1)
    _add(api, org["a1"], H2)
    # an exclusions policy for the web group allows H1 (published after the block: the compiler subtracts)
    p = api.post("/api/policies", json={"name": "web allow", "type": "exclusions"}, headers=auth(org["a1"])).json()
    body = {"content": {"allowlists": {"sha256_allow": [H1]}}, "note": "web"}
    api.post(f"/api/policies/{p['id']}/versions", json=body, headers=auth(org["a1"]))
    assert api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=auth(org["a1"])).status_code == 200
    api.put(
        f"/api/policies/{p['id']}/targets",
        json={"targets": [{"type": "group", "value": "web"}]},
        headers=auth(org["a1"]),
    )
    assert _blocked(org["web"]) == [H2]
    allow = _chunk(org["web"], "allowlists")["sha256_allow"]
    assert H1 in allow and not set(allow) & set(_blocked(org["web"]))  # agentd refuses both (§7.4)
    view = api.get(f"/api/devices/{org['web']['device_id']}/effective-policies", headers=auth(org["viewer"])).json()
    assert view["blocklist"] == {
        "entries": 1,
        "excluded_by_allowlist": 1,
        "capped": 0,
        "from_intel_feed": 0,  # no SEGARK feed applied in this suite
        "intel_feed_excepted": 0,
        "intel_prevention": True,  # the recommended value of the base policy
    }


def test_blocklist_is_capped_keeping_the_newest(api, org, monkeypatch, caplog):
    monkeypatch.setattr(compiler, "MAX_BLOCKLIST_ENTRIES", 2)
    for sha in (H1, H2, H3):
        _add(api, org["a1"], sha)
    assert sorted(_blocked(org["web"])) == sorted([H2, H3])  # H1 is the oldest
    assert "av_blocklist over 2 entries" in caplog.text
    view = api.get(f"/api/devices/{org['web']['device_id']}/effective-policies", headers=auth(org["a1"])).json()
    assert view["blocklist"]["capped"] == 1
    # the 1 MiB budget is enforced too (long names)
    monkeypatch.setattr(compiler, "MAX_BLOCKLIST_ENTRIES", 10_000)
    monkeypatch.setattr(compiler, "AV_CHUNK_MAX_BYTES", 300)
    entries = tuple(compiler.BlockEntry(f"{i:064x}", "n" * 100, utc_now()) for i in range(5))
    chunk, stats = compiler.blocklist_chunk(compiler.Blocklist(entries, "x"), {})
    assert stats.entries == 1 and stats.capped == 4
    assert len(compiler.canonical_bytes(chunk)) <= 300


def test_allow_follows_the_tenant_second_approval(api, org):
    """Off by default: one administrator allows a hash, active at once and audited (as ``sha256_allow`` in an
    exclusions policy). On, it waits for an independent administrator; off again, any administrator releases it."""
    entry = _add(api, org["a1"], H1, "allow", score=90, name="backup-agent")
    assert entry["state"] == "active" and entry["approval_required"] is False and entry["effective"] is True
    on = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(org["a1"]))
    assert on.status_code == 200
    waiting = _add(api, org["a1"], H2, "allow")
    assert waiting["state"] == "pending_approval" and waiting["approval_required"] is True
    r = api.post(f"/api/reputation/hashes/{waiting['id']}/approve", headers=auth(org["a1"]))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    api.put("/api/policy-settings", json={"require_second_approval": False}, headers=auth(org["a1"]))
    r = api.post(f"/api/reputation/hashes/{waiting['id']}/approve", headers=auth(org["a1"]))
    assert r.status_code == 200 and r.json()["state"] == "active", r.text
    # a block entry never waited
    assert _add(api, org["a1"], H3, "block")["state"] == "active"


@pytest.mark.usefixtures("second_approval_on")
def test_allow_needs_an_independent_second_admin(api, org):
    entry = _add(api, org["a1"], H1, "allow", score=90, name="backup-agent")
    assert entry["state"] == "pending_approval" and entry["approval_required"] is True and entry["effective"] is False
    assert entry["devices_changed"] == 0
    approve = f"/api/reputation/hashes/{entry['id']}/approve"
    r = api.post(approve, headers=auth(org["a1"]))  # the author
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    # an account the author created and that has not owned its credentials for a day is not independent
    with session_scope() as db:
        puppet = User(
            tenant_id=org["tenant"],
            username=f"p-{uuid.uuid4().hex[:8]}",
            role="admin",
            password_hash=db.get(User, org["a1_id"]).password_hash,
            must_change_password=False,
            created_by=org["a1_id"],
            credential_issued_by=org["a1_id"],
            password_changed_at=utc_now(),
            created_at=utc_now() - timedelta(days=1),
        )
        db.add(puppet)
        db.flush()
        puppet_name = puppet.username
    r = api.post(approve, headers=auth(login(api, puppet_name)))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    r = api.post(approve, headers=auth(org["a2"]))
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "active" and r.json()["approved_by"]["username"] and r.json()["effective"] is True
    assert api.post(approve, headers=auth(org["a2"])).status_code == 409
    assert _audit(org["tenant"], "reputation.hash_approve")
    assert _blocked(org["web"]) == []  # an allow entry never travels in a chunk: only the lookup serves it


@pytest.mark.usefixtures("second_approval_on")
def test_a_pending_allow_whose_author_was_deleted_cannot_be_approved(api, org):
    entry = _add(api, org["a1"], H1, "allow")
    with session_scope() as db:  # the author's account was deleted: created_by is SET NULL
        db.get(HashListEntry, uuid.UUID(entry["id"])).created_by = None
    # Without an author nobody can be checked for independence: approving would let anyone (the author's
    # own other account included) activate it alone.
    for approver in ("a2", "a1"):
        r = api.post(f"/api/reputation/hashes/{entry['id']}/approve", headers=auth(org[approver]))
        assert r.status_code == 409 and r.json()["error"]["code"] == "author_unknown", r.text
    with session_scope() as db:
        assert db.get(HashListEntry, uuid.UUID(entry["id"])).state == "pending_approval"
    assert not _audit(org["tenant"], "reputation.hash_approve")
    # It can still be rejected (and the hash added again by someone who answers for it).
    r = api.post(f"/api/reputation/hashes/{entry['id']}/reject", json={"reason": "orphan"}, headers=auth(org["a2"]))
    assert r.status_code == 200 and r.json()["state"] == "rejected"
    _add(api, org["a2"], H1, "allow")


@pytest.mark.usefixtures("second_approval_on")
def test_reject_and_remove(api, org):
    entry = _add(api, org["a1"], H1, "allow")
    r = api.post(f"/api/reputation/hashes/{entry['id']}/reject", json={"reason": "not ours"}, headers=auth(org["a2"]))
    assert r.status_code == 200 and r.json()["state"] == "rejected" and r.json()["reject_reason"] == "not ours"
    assert api.post(f"/api/reputation/hashes/{entry['id']}/approve", headers=auth(org["a2"])).status_code == 409
    assert api.delete(f"/api/reputation/hashes/{entry['id']}", headers=auth(org["a1"])).status_code == 409
    # history does not hold the hash: it can be listed again
    block = _add(api, org["a1"], H1)
    assert _blocked(org["web"]) == [H1]
    r = api.delete(f"/api/reputation/hashes/{block['id']}", headers=auth(org["a2"]))
    assert r.status_code == 200 and r.json()["state"] == "removed" and r.json()["removed_by"]["username"]
    assert r.json()["devices_changed"] >= 1 and _blocked(org["web"]) == []  # the empty list reaches the agent
    assert api.delete(f"/api/reputation/hashes/{block['id']}", headers=auth(org["a2"])).status_code == 409
    assert _audit(org["tenant"], "reputation.hash_reject") and _audit(org["tenant"], "reputation.hash_remove")


@pytest.mark.usefixtures("second_approval_on")
def test_patch_rules(api, org):
    block = _add(api, org["a1"], H1)
    r = api.patch(
        f"/api/reputation/hashes/{block['id']}", json={"name": "Linux/Mirai-R", "score": 5}, headers=auth(org["a2"])
    )
    assert r.status_code == 200 and r.json()["name"] == "Linux/Mirai-R" and r.json()["devices_changed"] >= 1
    assert _chunk(org["web"], "av_blocklist")["sha256_block"] == [{"sha256": H1, "name": "Linux/Mirai-R"}]
    r = api.patch(f"/api/reputation/hashes/{block['id']}", json={"score": 50}, headers=auth(org["a2"]))
    assert r.status_code == 400
    [update] = _audit(org["tenant"], "reputation.hash_update")
    assert update.detail["changes"] == {"name": [None, "Linux/Mirai-R"], "score": [0, 5]}

    pending = _add(api, org["a1"], H2, "allow", expires_at=iso(utc_now() + timedelta(days=30)))
    r = api.patch(f"/api/reputation/hashes/{pending['id']}", json={"comment": "x"}, headers=auth(org["a2"]))
    assert r.status_code == 409  # only the author edits what the approver will approve
    r = api.patch(f"/api/reputation/hashes/{pending['id']}", json={"score": 80}, headers=auth(org["a1"]))
    assert r.status_code == 200 and r.json()["score"] == 80
    assert api.post(f"/api/reputation/hashes/{pending['id']}/approve", headers=auth(org["a2"])).status_code == 200
    # an approved allow entry: anything that widens it needs a new approval
    for body in ({"score": 100}, {"expires_at": None}, {"expires_at": iso(utc_now() + timedelta(days=60))}):
        r = api.patch(f"/api/reputation/hashes/{pending['id']}", json=body, headers=auth(org["a1"]))
        assert r.status_code == 409 and r.json()["error"]["code"] == "approval_required", body
    shorter = iso(utc_now() + timedelta(days=1))
    r = api.patch(
        f"/api/reputation/hashes/{pending['id']}",
        json={"expires_at": shorter, "comment": "ok"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 200 and r.json()["comment"] == "ok"


@pytest.mark.usefixtures("second_approval_on")
def test_list_filters_counts_and_paging(api, org):
    _add(api, org["a1"], H1, name="Mirai")
    _add(api, org["a1"], H2, comment="INC-77 webshell")
    allow = _add(api, org["a1"], H3, "allow")
    gone = _add(api, org["a1"], H4)
    api.delete(f"/api/reputation/hashes/{gone['id']}", headers=auth(org["a1"]))

    def items(**params):
        r = api.get("/api/reputation/hashes", params=params, headers=auth(org["analyst"]))
        assert r.status_code == 200, r.text
        return r.json()

    page = items()
    assert {i["sha256"] for i in page["items"]} == {H1, H2, H3}  # live entries by default
    assert page["counts"] == {"block": 2, "allow": 0, "pending": 1}
    assert [i["sha256"] for i in items(list="allow")["items"]] == [H3]
    assert [i["sha256"] for i in items(state="removed")["items"]] == [H4]
    assert len(items(state="")["items"]) == 4
    assert [i["sha256"] for i in items(q="mirai")["items"]] == [H1]
    assert [i["sha256"] for i in items(q="inc-77")["items"]] == [H2]
    assert [i["sha256"] for i in items(q=H3[:8])["items"]] == [H3]
    assert items(q=allow["sha256"][:10].upper())["items"][0]["state"] == "pending_approval"
    first = items(limit=2)
    assert len(first["items"]) == 2 and first["next_cursor"]
    rest = items(limit=2, cursor=first["next_cursor"])
    assert len(rest["items"]) == 1 and rest["next_cursor"] is None
    assert {i["id"] for i in first["items"]} | {i["id"] for i in rest["items"]} == {i["id"] for i in page["items"]}
    assert api.get("/api/reputation/hashes", params={"state": "x"}, headers=auth(org["analyst"])).status_code == 400


def test_entries_are_tenant_scoped(api, org):
    entry = _add(api, org["a1"], H1)
    other = make_tenant()
    _, admin = make_user(other, "admin")
    t = login(api, admin)
    assert api.get("/api/reputation/hashes", headers=auth(t)).json()["items"] == []
    assert api.patch(f"/api/reputation/hashes/{entry['id']}", json={"name": "x"}, headers=auth(t)).status_code == 404
    assert api.delete(f"/api/reputation/hashes/{entry['id']}", headers=auth(t)).status_code == 404
    v = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(t)).json()
    assert v["verdict"]["status"] == "unknown" and v["entries"] == []
    _add(api, t, H1, "allow")  # another tenant's lists are independent


def test_verdict_view(api, org):
    entry = _add(api, org["a1"], H1, name="Mirai")
    r = api.get("/api/reputation/verdict", params={"sha256": H1.upper()}, headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["enabled"] is True and v["band"] == "malware" and v["entry"]["id"] == entry["id"]
    assert v["verdict"] | {"ttl": 0} == {
        "sha256": H1,
        "status": "known",
        "score": 0,
        "name": "Mirai",
        "category": "malware",
        "suppression": "none",
        "ttl": 0,
        "source": "hash_list",
        "band": "malware",
        "first_seen": None,
        "last_seen": None,
        "prevalence": None,
    }
    assert v["alerts"] == [] and v["alert_total"] == 0 and v["policy_allow"] == []
    assert _audit(org["tenant"], "reputation.verdict_read")
    assert api.get("/api/reputation/verdict", params={"sha256": "zz"}, headers=auth(org["analyst"])).status_code == 400


@pytest.mark.usefixtures("second_approval_on")
def test_expired_entries_leave_the_lists(api, org):
    entry = _add(api, org["a1"], H1, expires_at=iso(utc_now() + timedelta(hours=1)))
    pending = _add(api, org["a1"], H2, "allow", expires_at=iso(utc_now() + timedelta(hours=1)))
    assert _blocked(org["web"]) == [H1]
    with session_scope() as db:
        for e in db.execute(select(HashListEntry).where(HashListEntry.tenant_id == org["tenant"])).scalars():
            e.expires_at = utc_now() - timedelta(seconds=1)
    # not swept yet: never effective, never approvable, and the hash can be listed again
    assert (
        api.post(f"/api/reputation/hashes/{pending['id']}/approve", headers=auth(org["a2"])).json()["error"]["code"]
        == "expired"
    )
    page = api.get("/api/reputation/hashes", headers=auth(org["analyst"])).json()
    assert all(i["expired"] and not i["effective"] for i in page["items"]) and page["counts"]["block"] == 0
    api_module._expire_once()  # the API's maintenance loop
    with session_scope() as db:
        states = {
            e.sha256: e.state
            for e in db.execute(select(HashListEntry).where(HashListEntry.tenant_id == org["tenant"])).scalars()
        }
    assert states == {H1: "removed", H2: "removed"}
    assert _blocked(org["web"]) == []
    events = _audit(org["tenant"], "reputation.hash_expire")
    assert {e.target_id for e in events} == {entry["id"], pending["id"]} and all(
        e.actor_type == "system" for e in events
    )
    _add(api, org["a1"], H1, "allow")


def test_an_unswept_expired_entry_does_not_hold_the_hash(api, org):
    entry = _add(api, org["a1"], H1, expires_at=iso(utc_now() + timedelta(hours=1)))
    assert _blocked(org["web"]) == [H1]
    with session_scope() as db:
        db.get(HashListEntry, uuid.UUID(entry["id"])).expires_at = utc_now() - timedelta(seconds=1)
    allow = _add(api, org["a1"], H1, "allow")
    with session_scope() as db:
        assert db.get(HashListEntry, uuid.UUID(entry["id"])).state == "removed"
    # The expired block entry left av_blocklist in the same transaction (the new entry is a pending allow,
    # which never recompiles on its own): devices must not keep blocking the hash until the sweep.
    assert _blocked(org["web"]) == [] and allow["devices_changed"] >= 1
    assert [e.target_id for e in _audit(org["tenant"], "reputation.hash_expire")] == [entry["id"]]


def test_score_bands():
    assert [reputation.band(s) for s in (-1, 0, 19, 20, 29, 30, 69, 70, 89, 90, 99, 100)] == [
        "unknown",
        "malware",
        "malware",
        "pua",
        "pua",
        "unclassified",
        "unclassified",
        "silent",
        "silent",
        "trusted",
        "trusted",
        "allowed",
    ]
