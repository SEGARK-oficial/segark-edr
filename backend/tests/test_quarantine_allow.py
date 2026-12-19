"""Quarentena › "Restaurar e permitir" (docs/features/quarentena.md): the SHA-256 of a quarantined file goes to the
Reputação allow list with a scope and to the signed ``allowlists.sha256_allow`` of the devices of that scope only;
same role and four eyes as the restore; audited; refused without a SHA-256; gone from the policy after its expiry."""

import json
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select

from openedr import reputation
from openedr.api import app as api_module
from openedr.db import session_scope
from openedr.models import Action, AuditEvent, Device, DevicePolicy, HashListEntry, PolicyChunk
from openedr.policy import compiler
from openedr.timeutil import iso, utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, report_status

KINDS = ALL_KINDS + ",av_reputation,av_blocklist"
SHA = "5e" * 32
OTHER = "6f" * 32


def _post(gw, device, items, batch_id=1):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    a1_id, a1 = make_user(tenant, "admin")
    _, a2 = make_user(tenant, "admin")
    _, responder = make_user(tenant, "responder")
    _, analyst = make_user(tenant, "analyst")
    a1_token = login(api, a1)
    api.get("/api/policies", headers=auth(a1_token))  # the tenant's base policies
    web1 = enroll(gw, make_enrollment_token(tenant, group_name="web"), hostname="web-1")
    web2 = enroll(gw, make_enrollment_token(tenant, group_name="web"), hostname="web-2")
    db1 = enroll(gw, make_enrollment_token(tenant, group_name="db"), hostname="db-1")
    for d in (web1, web2, db1):
        report_status(gw, d, kinds=KINDS)
    # web-1 quarantined a legitimate binary (false positive), and a script whose SHA-256 the agent did not report
    _post(
        gw,
        web1,
        [
            ar.av_event("ev-q1", "clean", sha256=SHA, path="/opt/app/legit-tool", quarantine_id="q-legit"),
            ar.av_event("ev-q2", "clean", sha256="", path="/opt/app/run.sh", quarantine_id="q-nohash"),
        ],
    )
    return {
        "tenant": tenant,
        "a1_id": a1_id,
        "a1": a1_token,
        "a2": login(api, a2),
        "responder": login(api, responder),
        "analyst": login(api, analyst),
        "web1": web1,
        "web2": web2,
        "db1": db1,
    }


def _allow(api, org, who="responder", qid="q-legit", status=201, device="web1", **body):
    payload = {"scope": "device", "reason": "falso positivo: ferramenta interna (INC-42)", **body}
    r = api.post(
        f"/api/devices/{org[device]['device_id']}/quarantine/{qid}/allow", json=payload, headers=auth(org[who])
    )
    assert r.status_code == status, r.text
    return r.json()


def _allowed(device):
    """The ``sha256_allow`` of the device's desired manifest (None without an allowlists chunk)."""
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == "allowlists"), None)
        return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content).get("sha256_allow", [])


def _audit(tenant, action):
    with session_scope() as db:
        return list(
            db.execute(select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == action)).scalars()
        )


def _inventory_item(api, org, qid="q-legit"):
    r = api.get(f"/api/devices/{org['web1']['device_id']}/quarantine", headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    return next(i for i in r.json()["items"] if i["quarantine_id"] == qid)


# ------------------------------------------------------------------------------ scope


def test_device_scope_reaches_only_that_device_and_sends_no_restore(api, org):
    entry = _allow(api, org)
    assert entry["state"] == "active" and entry["effective"] is True and entry["approval_required"] is False
    assert entry["list"] == "allow" and entry["score"] == 100 and entry["policy_allow"] is True
    assert entry["scope"] == "device" and entry["scope_target"] == org["web1"]["device_id"]
    assert entry["scope_hostname"] == "web-1" and entry["quarantine_id"] == "q-legit"
    assert entry["name"] == "legit-tool" and entry["comment"] == "falso positivo: ferramenta interna (INC-42)"
    assert entry["devices_changed"] >= 1
    assert SHA in _allowed(org["web1"])
    assert SHA not in _allowed(org["web2"]) and SHA not in _allowed(org["db1"])
    # The agent's vault rescan releases the file once the policy arrives: no QuarantineRestore races it.
    with session_scope() as db:
        assert db.execute(select(Action).where(Action.tenant_id == org["tenant"])).scalars().all() == []
    item = _inventory_item(api, org)
    assert item["allow"]["id"] == entry["id"] and item["allow"]["state"] == "active"
    assert _inventory_item(api, org, "q-nohash")["allow"] is None
    # the device's effective policy says it too
    eff = api.get(f"/api/devices/{org['web1']['device_id']}/effective-policies", headers=auth(org["analyst"])).json()
    assert eff["hash_allows"] == [SHA]
    other = api.get(f"/api/devices/{org['db1']['device_id']}/effective-policies", headers=auth(org["analyst"])).json()
    assert other["hash_allows"] == []


def test_group_scope_is_the_devices_static_group(api, org):
    entry = _allow(api, org, scope="group")
    assert entry["scope"] == "group" and entry["scope_target"] == "web"
    assert SHA in _allowed(org["web1"]) and SHA in _allowed(org["web2"])
    assert SHA not in _allowed(org["db1"])
    # the cloud lookup follows the same scope: clean for the group, no opinion elsewhere
    with session_scope() as db:
        tenant = org["tenant"]
        web2 = db.get(Device, uuid.UUID(org["web2"]["device_id"]))
        db1 = db.get(Device, uuid.UUID(org["db1"]["device_id"]))
        args = {"fleet": False, "fleet_min_devices": 2, "ttl": 60, "unknown_ttl": 60}
        assert reputation.verdicts(db, tenant, [SHA], device=web2, **args)[SHA].score == 100
        assert reputation.verdicts(db, tenant, [SHA], device=db1, **args)[SHA].status == "unknown"
        assert reputation.verdicts(db, tenant, [SHA], **args)[SHA].score == 100  # the console sees every entry


def test_tenant_scope_reaches_every_device_whatever_exclusions_policy_wins(api, org):
    entry = _allow(api, org, who="a1", scope="tenant")
    assert entry["scope"] == "tenant" and entry["scope_target"] is None
    for d in ("web1", "web2", "db1"):
        assert SHA in _allowed(org[d])


def test_with_hash_allows_keeps_the_policy_and_caps(monkeypatch):
    policy = uuid.uuid4()
    content = {"allowlists": {"v": 1, "sha256_allow": [OTHER], "path_allow": ["/srv"]}}
    resolved = {"exclusions": compiler.Resolved("exclusions", policy, "Exclusões", False, 3, content, ("all", ""))}
    merged = compiler.with_hash_allows(resolved, (SHA, OTHER))
    assert merged["exclusions"].content["allowlists"] == {"v": 1, "sha256_allow": [OTHER, SHA], "path_allow": ["/srv"]}
    assert content["allowlists"]["sha256_allow"] == [OTHER]  # the stored policy is never touched
    assert compiler.with_hash_allows(resolved, ()) is resolved
    assert compiler.with_hash_allows({}, (SHA,)) == {}
    monkeypatch.setattr(compiler, "ALLOWLIST_MAX", 1)
    assert compiler.with_hash_allows(resolved, (SHA,)) is resolved  # no room left: the policy's own hash stays


# ------------------------------------------------------------------------------ who, four eyes, audit


def test_role_is_the_restores(api, org):
    _allow(api, org, who="analyst", status=403)
    assert _allow(api, org, who="responder")["state"] == "active"


def test_the_whole_organization_needs_an_administrator(api, org):
    # A responder allows on the device or its group; the organization-wide allow is an administrator's, even with
    # the second administrator off.
    assert _allow(api, org, scope="tenant", status=403)["error"]["code"] == "forbidden"
    with session_scope() as db:
        assert db.execute(select(HashListEntry).where(HashListEntry.tenant_id == org["tenant"])).first() is None
    assert _allow(api, org, who="a1", scope="tenant")["state"] == "active"


@pytest.mark.usefixtures("second_approval_on")
def test_four_eyes_as_the_restore(api, org):
    entry = _allow(api, org, who="a1", scope="group")
    assert entry["state"] == "pending_approval" and entry["approval_required"] is True
    assert entry["devices_changed"] == 0 and SHA not in _allowed(org["web1"])
    assert _inventory_item(api, org)["allow"]["state"] == "pending_approval"
    approve = f"/api/reputation/hashes/{entry['id']}/approve"
    r = api.post(approve, headers=auth(org["responder"]))
    assert r.status_code == 403  # approving is an administrator's
    r = api.post(approve, headers=auth(org["a1"]))  # the author
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    r = api.post(approve, headers=auth(org["a2"]))
    assert r.status_code == 200 and r.json()["state"] == "active", r.text
    assert SHA in _allowed(org["web1"]) and SHA in _allowed(org["web2"]) and SHA not in _allowed(org["db1"])


def test_audit_has_the_hash_scope_expiry_and_quarantine_id(api, org):
    expires = utc_now() + timedelta(days=30)
    entry = _allow(api, org, scope="group", expires_at=iso(expires))
    [event] = _audit(org["tenant"], "quarantine.allow")
    assert event.target_type == "hash_list_entry" and event.target_id == entry["id"]
    d = event.detail
    assert d["sha256"] == SHA and d["scope"] == "group" and d["scope_target"] == "web"
    assert d["quarantine_id"] == "q-legit" and d["device"] == org["web1"]["device_id"]
    assert d["expires_at"] == entry["expires_at"] and d["expires_at"].startswith(expires.date().isoformat())
    assert d["comment"] == "falso positivo: ferramenta interna (INC-42)" and d["state"] == "active"


# ------------------------------------------------------------------------------ refusals


def test_refused_without_a_sha256_or_a_file_in_the_vault(api, org):
    r = _allow(api, org, qid="q-nohash", status=409)
    assert r["error"]["code"] == "no_sha256"
    assert _allow(api, org, qid="q-unknown", status=404)["error"]["code"] == "not_found"
    assert _allow(api, org, qid="q-legit", device="web2", status=404)["error"]["code"] == "not_found"
    with session_scope() as db:
        assert db.execute(select(HashListEntry).where(HashListEntry.tenant_id == org["tenant"])).first() is None


def test_refused_when_the_hash_is_already_in_a_list(api, org):
    _allow(api, org)
    assert _allow(api, org, who="a1", scope="tenant", status=409)["error"]["code"] == "already_allowed"


def test_refused_when_the_hash_is_blocked(api, org):
    body = {"sha256": SHA, "list": "block", "comment": "INC-1"}
    assert api.post("/api/reputation/hashes", json=body, headers=auth(org["a1"])).status_code == 201
    assert _allow(api, org, status=409)["error"]["code"] == "hash_blocked"


def test_refused_on_windows_and_without_allowlists(api, gw, org):
    report_status(gw, org["web1"], kinds="sensor_rules,telemetry_pack")  # an agent without the allowlists chunk
    assert _allow(api, org, status=409)["error"]["code"] == "allow_unsupported"
    report_status(gw, org["web1"], kinds=KINDS)
    with session_scope() as db:
        db.get(Device, uuid.UUID(org["web1"]["device_id"])).os = "windows"
    assert _allow(api, org, status=409)["error"]["code"] == "allow_unsupported"


def test_refused_while_a_restore_is_in_flight(api, org):
    action = {"app_id": "AV", "kind": "QuarantineRestore", "payload": {"quarantineId": "q-legit"}, "reason": "triage"}
    r = api.post(f"/api/devices/{org['web1']['device_id']}/actions", json=action, headers=auth(org["responder"]))
    assert r.status_code == 201, r.text
    assert _allow(api, org, status=409)["error"]["code"] == "invalid_state"


@pytest.mark.parametrize(
    "body",
    [
        {"scope": "everywhere", "reason": "falso positivo"},
        {"scope": "device", "reason": "no"},
        {"scope": "device", "reason": "x" * 257},
        {"scope": "device", "reason": "bad\x07reason"},
        {"scope": "device", "reason": "falso positivo", "expires_at": "2020-01-01T00:00:00Z"},
        {"scope": "device", "reason": "falso positivo", "score": 90},
    ],
)
def test_validation(api, org, body):
    r = api.post(
        f"/api/devices/{org['web1']['device_id']}/quarantine/q-legit/allow", json=body, headers=auth(org["responder"])
    )
    assert r.status_code == 400, r.text


# ------------------------------------------------------------------------------ expiry, undo, groups


def test_expired_allow_leaves_the_compiled_policy(api, org):
    entry = _allow(api, org, who="a1", scope="tenant", expires_at=iso(utc_now() + timedelta(hours=1)))
    assert SHA in _allowed(org["db1"])
    with session_scope() as db:
        db.get(HashListEntry, uuid.UUID(entry["id"])).expires_at = utc_now() - timedelta(seconds=1)
    api_module._expire_once()  # the API's maintenance loop
    for d in ("web1", "web2", "db1"):
        assert SHA not in _allowed(org[d])
    with session_scope() as db:
        assert db.get(HashListEntry, uuid.UUID(entry["id"])).state == "removed"
    assert [e.target_id for e in _audit(org["tenant"], "reputation.hash_expire")] == [entry["id"]]


def test_removing_the_entry_on_the_reputation_page_undoes_it(api, org):
    entry = _allow(api, org, scope="group")
    listed = api.get("/api/reputation/hashes", params={"list": "allow"}, headers=auth(org["analyst"])).json()["items"]
    assert [(i["id"], i["scope"], i["policy_allow"]) for i in listed] == [(entry["id"], "group", True)]
    r = api.delete(f"/api/reputation/hashes/{entry['id']}", headers=auth(org["a1"]))
    assert r.status_code == 200 and r.json()["devices_changed"] >= 2, r.text
    assert SHA not in _allowed(org["web1"]) and SHA not in _allowed(org["web2"])


def test_group_rename_carries_the_scope_and_delete_is_refused(api, org):
    entry = _allow(api, org, scope="group")
    groups = api.get("/api/device-groups", headers=auth(org["a1"])).json()["items"]
    web = next(g for g in groups if g["name"] == "web")
    r = api.patch(f"/api/device-groups/{web['id']}", json={"name": "web-prod"}, headers=auth(org["a1"]))
    assert r.status_code == 200, r.text
    with session_scope() as db:
        assert db.get(HashListEntry, uuid.UUID(entry["id"])).scope_target == "web-prod"
    r = api.delete(f"/api/device-groups/{web['id']}", headers=auth(org["a1"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "group_in_use"
