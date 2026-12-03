"""Response actions: no false "isolated", agent-driven state machine, approvals, expiry."""

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from openedr.actions import expire_due
from openedr.db import session_scope
from openedr.models import Action, AuditEvent, Device
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

ISOLATE = {"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "IR-42 containment"}
FAKE_ENVELOPE = {"version": 1, "note": "stand-in until the signer exists; the agent verifies the real one"}


@pytest.fixture
def ctx(api, gw):
    tenant = make_tenant()
    _, responder = make_user(tenant, "responder")
    _, admin = make_user(tenant, "admin")
    _, admin2 = make_user(tenant, "admin")
    device = enroll(gw, make_enrollment_token(tenant))
    return {
        "tenant": tenant,
        "device": device,
        "responder": login(api, responder),
        "admin": login(api, admin),
        "admin2": login(api, admin2),
    }


def _device(api, ctx):
    return api.get(f"/api/devices/{ctx['device']['device_id']}", headers=auth(ctx["admin"])).json()


def _sign(action_id: str) -> None:
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(action_id)).values(envelope=FAKE_ENVELOPE))


def _poll(gw, device, apps="ISOLATION;AV;CORE;LiveQuery"):
    return gw.get(
        f"/devices/{device['device_id']}/commands/applications/{apps}",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )


def _ack(gw, device, action_id, body):
    return gw.post(
        f"/devices/{device['device_id']}/commands/{action_id}/ack",
        json=body,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )


def test_actions_and_audit_name_the_people_not_only_their_ids(api, gw):
    tenant = make_tenant()
    requester_id, requester = make_user(tenant, "responder", username="rafael-resp")
    _, admin = make_user(tenant, "admin", username="ana-admin")
    device = enroll(gw, make_enrollment_token(tenant))
    created = api.post(
        f"/api/devices/{device['device_id']}/actions", json=ISOLATE, headers=auth(login(api, requester))
    ).json()
    as_admin = auth(login(api, admin))

    listed = api.get("/api/actions", headers=as_admin).json()["items"][0]
    assert (listed["requested_by"], listed["requested_by_name"]) == (str(requester_id), "rafael-resp")
    assert listed["approved_by"] is None and listed["approved_by_name"] is None
    detail = api.get(f"/api/actions/{created['id']}", headers=as_admin).json()
    assert detail["requested_by_name"] == "rafael-resp"

    events = api.get("/api/audit", params={"action": "action.create"}, headers=as_admin).json()["items"]
    assert events and (events[0]["actor_id"], events[0]["actor_name"]) == (str(requester_id), "rafael-resp")
    # Someone who is not a user of this tenant keeps only the id: no name crosses tenants.
    outsider = make_user(make_tenant(), "admin", username="operador-de-fora")[0]
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(created["id"])).values(requested_by=outsider))
    foreign = api.get(f"/api/actions/{created['id']}", headers=as_admin).json()
    assert foreign["requested_by"] == str(outsider) and foreign["requested_by_name"] is None


def test_isolation_is_pending_not_isolated_until_the_agent_confirms(api, gw, ctx):
    r = api.post(f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"]))
    assert r.status_code == 201 and r.json()["state"] == "queued" and r.json()["signed"] is False
    assert _device(api, ctx)["isolation_state"] == "isolation_pending"
    # Nothing is delivered without a signed envelope: the agent would refuse it.
    assert _poll(gw, ctx["device"]).json() == {"commands": []}
    action_id = r.json()["id"]
    _sign(action_id)
    commands = _poll(gw, ctx["device"]).json()["commands"]
    assert [c["id"] for c in commands] == [action_id] and commands[0]["app"] == "ISOLATION"
    assert api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()["state"] == "delivered"
    assert _device(api, ctx)["isolation_state"] == "isolation_pending"
    assert _ack(gw, ctx["device"], action_id, {}).status_code == 200
    assert api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()["state"] == "accepted"
    assert _device(api, ctx)["isolation_state"] == "isolation_pending"
    done = {"status": "succeeded", "code": 0, "summary": "nft table installed", "truncated": False}
    assert _ack(gw, ctx["device"], action_id, done).status_code == 200
    action = api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()
    assert action["state"] == "succeeded" and action["result"]["summary"] == "nft table installed"
    assert [e["to"] for e in action["events"]] == ["queued", "delivered", "accepted", "succeeded"]
    assert _device(api, ctx)["isolation_state"] == "isolated"


def test_failed_isolation_returns_to_the_last_confirmed_state(api, gw, ctx):
    action_id = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"])
    ).json()["id"]
    _sign(action_id)
    _poll(gw, ctx["device"])
    _ack(gw, ctx["device"], action_id, {"status": "failed", "code": 3, "summary": "no CAP_NET_ADMIN"})
    assert _device(api, ctx)["isolation_state"] == "not_isolated"


def test_expired_action_never_claims_success(api, gw, ctx):
    action_id = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"])
    ).json()["id"]
    with session_scope() as db:
        db.execute(
            update(Action).where(Action.id == uuid.UUID(action_id)).values(expires_at=utc_now() - timedelta(seconds=1))
        )
    with session_scope() as db:
        assert expire_due(db, ctx["tenant"]) >= 1
    assert api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()["state"] == "expired"
    assert _device(api, ctx)["isolation_state"] == "not_isolated"
    _sign(action_id)
    assert _poll(gw, ctx["device"]).json() == {"commands": []}


def test_acks_are_scoped_to_the_device_and_idempotent(api, gw, ctx):
    action_id = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"])
    ).json()["id"]
    _sign(action_id)
    _poll(gw, ctx["device"])
    other = enroll(gw, make_enrollment_token(ctx["tenant"]))
    assert _ack(gw, other, action_id, {"status": "succeeded"}).status_code == 410  # not its command
    assert _ack(gw, ctx["device"], str(uuid.uuid4()), {}).status_code == 410
    assert _ack(gw, ctx["device"], action_id, {"status": "succeeded", "code": 0}).status_code == 200
    assert _ack(gw, ctx["device"], action_id, {"status": "failed"}).status_code == 409
    assert _ack(gw, ctx["device"], action_id, {"status": "bogus"}).status_code == 400
    assert _device(api, ctx)["isolation_state"] == "isolated"


@pytest.mark.parametrize("accepted_first", [False, True])
def test_a_skipped_ack_with_code_125_is_a_cancellation_not_a_rejection(api, gw, ctx, accepted_first):
    """agentd acks an action it cancelled (a signed Cancel, or shutting down before running it) as ``skipped`` with
    exit code 125 (14_agent_daemon/actions.rs ``ack_summary``): CANCELLED, terminal, isolation rolled back."""
    action_id = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"])
    ).json()["id"]
    _sign(action_id)
    _poll(gw, ctx["device"])
    if accepted_first:
        assert _ack(gw, ctx["device"], action_id, {}).status_code == 200
    cancelled = {"status": "skipped", "code": 125, "summary": "cancelled: cancelled by signed Cancel"}
    assert _ack(gw, ctx["device"], action_id, cancelled).status_code == 200
    action = api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()
    assert action["state"] == "cancelled" and action["completed_at"]
    assert action["result"]["agent_status"] == "skipped" and action["result"]["code"] == 125
    assert action["events"][-1]["to"] == "cancelled" and action["events"][-1]["actor"].startswith("device:")
    assert _device(api, ctx)["isolation_state"] == "not_isolated"  # never confirmed: back to the last known state
    # Terminal: a late ack cannot reopen it, the feed result neither.
    assert _ack(gw, ctx["device"], action_id, {"status": "succeeded", "code": 0}).status_code == 409
    assert api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()["state"] == "cancelled"


@pytest.mark.parametrize(
    "body",
    [
        {"status": "skipped"},
        {"status": "skipped", "code": 126},
        {"status": "skipped", "code": "125"},
        {"status": "skipped", "code": True},
        {"status": "rejected", "code": 125},
    ],
)
def test_any_other_skipped_or_rejected_ack_stays_a_rejection(api, gw, ctx, body):
    action_id = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"])
    ).json()["id"]
    _sign(action_id)
    _poll(gw, ctx["device"])
    assert _ack(gw, ctx["device"], action_id, body).status_code == 200
    action = api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()
    assert action["state"] == "rejected"
    assert action["result"]["code"] == (body.get("code") if type(body.get("code")) is int else None)


def test_etag_lets_the_agent_skip_unchanged_polls(gw, ctx):
    r = _poll(gw, ctx["device"])
    etag = r.headers["ETag"]
    again = gw.get(
        f"/devices/{ctx['device']['device_id']}/commands/applications/ISOLATION",
        headers={"Authorization": f"Bearer {ctx['device']['session_bearer']}", "If-None-Match": etag},
    )
    assert again.status_code == 304


def test_payloads_mirror_the_agent_schema(api, ctx):
    url = f"/api/devices/{ctx['device']['device_id']}/actions"
    bad = [
        {**ISOLATE, "payload": {"enabled": True, "extra": 1}},
        {**ISOLATE, "payload": {}},
        {"app_id": "ISOLATION", "kind": "isolate", "payload": {"enabled": True}, "reason": "legacy kind"},
        {"app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["rm -rf /"]}, "reason": "nope"},
        {"app_id": "AV", "kind": "ScanNow", "payload": {"paths": ["relative/path"]}, "reason": "scan"},
        {"app_id": "AV", "kind": "ThreatClear", "payload": {}, "reason": "clear"},
    ]
    for body in bad:
        assert api.post(url, json=body, headers=auth(ctx["admin"])).status_code == 400, body


@pytest.mark.usefixtures("second_approval_on")
def test_four_eyes_for_sensitive_actions(api, ctx):
    url = f"/api/devices/{ctx['device']['device_id']}/actions"
    body = {"app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["collect_triage"]}, "reason": "triage"}
    created = api.post(url, json=body, headers=auth(ctx["admin"])).json()
    assert created["state"] == "requested"
    assert api.post(f"/api/actions/{created['id']}/approve", headers=auth(ctx["admin"])).status_code == 403
    r = api.post(f"/api/actions/{created['id']}/approve", headers=auth(ctx["admin2"]))
    assert r.status_code == 200 and r.json()["state"] == "queued" and r.json()["approved_by"]


def test_second_approval_follows_the_tenant_setting(api, ctx):
    """Off by default (market practice: the role decides); on, the sensitive kinds wait for an independent
    administrator; turned off again, what still waits is released by any administrator."""
    url = f"/api/devices/{ctx['device']['device_id']}/actions"
    body = {"app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["collect_triage"]}, "reason": "triage"}
    catalog = f"/api/response-actions?device_id={ctx['device']['device_id']}"

    def needs_approval() -> bool:
        items = api.get(catalog, headers=auth(ctx["admin"])).json()["items"]
        return next(i for i in items if (i["app_id"], i["kind"]) == ("AV", "QuarantineDelete"))["needs_approval"]

    # default: queued at once, nobody approves, the catalog says so
    assert needs_approval() is False
    created = api.post(url, json=body, headers=auth(ctx["responder"])).json()
    assert created["state"] == "queued" and not created.get("approved_by"), created
    for kind, qid in (("QuarantineRestore", "q-1"), ("QuarantineDelete", "q-2")):
        action = {"app_id": "AV", "kind": kind, "payload": {"quarantineId": qid}, "reason": "triage"}
        r = api.post(url, json=action, headers=auth(ctx["responder"]))
        assert r.status_code == 201 and r.json()["state"] == "queued", r.text

    # on: the sensitive kind waits; its requester cannot approve it, an independent administrator can
    on = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(ctx["admin"]))
    assert on.status_code == 200 and on.json()["require_second_approval"] is True
    assert needs_approval() is True
    waiting = api.post(url, json=body, headers=auth(ctx["admin"])).json()
    assert waiting["state"] == "requested"
    r = api.post(f"/api/actions/{waiting['id']}/approve", headers=auth(ctx["admin"]))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    assert api.post(f"/api/actions/{waiting['id']}/approve", headers=auth(ctx["admin2"])).json()["state"] == "queued"
    # the other kinds never wait
    iso = {"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "contain"}
    assert api.post(url, json=iso, headers=auth(ctx["responder"])).json()["state"] == "queued"

    # off again: one still waiting from before is released by any administrator, its requester included
    still = api.post(url, json=body, headers=auth(ctx["admin"])).json()
    assert still["state"] == "requested"
    api.put("/api/policy-settings", json={"require_second_approval": False}, headers=auth(ctx["admin"]))
    r = api.post(f"/api/actions/{still['id']}/approve", headers=auth(ctx["admin"]))
    assert r.status_code == 200 and r.json()["state"] == "queued", r.text


@pytest.mark.usefixtures("second_approval_on")
def test_an_action_whose_requester_was_deleted_cannot_be_approved_but_can_be_cancelled(api, ctx):
    url = f"/api/devices/{ctx['device']['device_id']}/actions"
    body = {"app_id": "CORE", "kind": "RunCommands", "payload": {"commands": ["collect_triage"]}, "reason": "triage"}
    created = api.post(url, json=body, headers=auth(ctx["admin"])).json()
    with session_scope() as db:  # the requester's account was deleted: requested_by is SET NULL
        db.execute(update(Action).where(Action.id == uuid.UUID(created["id"])).values(requested_by=None))
    for token in ("admin2", "admin"):
        r = api.post(f"/api/actions/{created['id']}/approve", headers=auth(ctx[token]))
        assert r.status_code == 409 and r.json()["error"]["code"] == "author_unknown", r.text
    r = api.post(f"/api/actions/{created['id']}/cancel", headers=auth(ctx["admin2"]))
    assert r.status_code == 200 and r.json()["state"] == "cancelled", r.text


def test_role_requirements_per_action(api, gw):
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    _, analyst = make_user(tenant, "analyst")
    device = enroll(gw, make_enrollment_token(tenant))
    url = f"/api/devices/{device['device_id']}/actions"
    assert api.post(url, json=ISOLATE, headers=auth(login(api, viewer))).status_code == 403
    assert api.post(url, json=ISOLATE, headers=auth(login(api, analyst))).status_code == 403
    live_query = {"app_id": "LiveQuery", "kind": "LiveQuery", "payload": {"sql": "select 1"}, "reason": "hunt"}
    assert api.post(url, json=live_query, headers=auth(login(api, analyst))).status_code == 201


def test_cancel_only_before_delivery(api, gw, ctx):
    url = f"/api/devices/{ctx['device']['device_id']}/actions"
    first = api.post(url, json=ISOLATE, headers=auth(ctx["responder"])).json()["id"]
    assert api.post(f"/api/actions/{first}/cancel", headers=auth(ctx["responder"])).json()["state"] == "cancelled"
    assert _device(api, ctx)["isolation_state"] == "not_isolated"
    second = api.post(url, json=ISOLATE, headers=auth(ctx["responder"])).json()["id"]
    _sign(second)
    _poll(gw, ctx["device"])
    assert api.post(f"/api/actions/{second}/cancel", headers=auth(ctx["responder"])).status_code == 409


def test_actions_on_inactive_devices_are_refused(api, ctx):
    with session_scope() as db:
        db.get(Device, uuid.UUID(ctx["device"]["device_id"])).state = "revoked"
    r = api.post(f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["admin"]))
    assert r.status_code == 409


def _result_row(action_id, status, **extra):
    """An ``action_result`` feed row exactly as 14_agent_daemon/sink.rs builds it."""
    columns = {
        "command_id": action_id,
        "action_id": action_id,
        "status": status,
        "reason": extra.get("reason", ""),
        "message": extra.get("message", ""),
        "started_at": "1760000000",
        "finished_at": "1760000005",
        "from_cache": "false",
        "data": extra.get("data", ""),
        "data_truncated": "false",
    }
    return {"query": "action_result", "timestamp": int(utc_now().timestamp()), "columns": columns}


def _feed(gw, device, items, batch_id):
    body, headers = feed_request(device, items, batch_id=batch_id)
    return gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)


def test_action_result_feed_closes_the_action(api, gw, ctx):
    """The agent's ack carries no result (crate 09); the outcome arrives on the ``action_result`` feed."""
    action_id = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=ISOLATE, headers=auth(ctx["responder"])
    ).json()["id"]
    _sign(action_id)
    _poll(gw, ctx["device"])
    assert _ack(gw, ctx["device"], action_id, {}).status_code == 200
    assert _device(api, ctx)["isolation_state"] == "isolation_pending"
    # Another device cannot close this action through its own feed.
    other = enroll(gw, make_enrollment_token(ctx["tenant"]))
    assert _feed(gw, other, [_result_row(action_id, "success")], 1).status_code == 202
    assert api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()["state"] == "accepted"
    row = _result_row(action_id, "success", message="nft table installed", data='{"rules":3}')
    assert _feed(gw, ctx["device"], [row], 1).status_code == 202
    action = api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()
    assert action["state"] == "succeeded"
    assert action["result"]["result_message"] == "nft table installed" and action["result"]["result_data_bytes"] == 11
    assert _device(api, ctx)["isolation_state"] == "isolated"


def test_action_result_maps_agent_statuses(api, gw, ctx):
    ids = []
    for _ in range(2):
        action_id = api.post(
            f"/api/devices/{ctx['device']['device_id']}/actions",
            json={"app_id": "LiveQuery", "kind": "LiveQuery", "payload": {"sql": "select 1"}, "reason": "hunt"},
            headers=auth(ctx["responder"]),
        ).json()["id"]
        _sign(action_id)
        ids.append(action_id)
    _poll(gw, ctx["device"])
    rows = [_result_row(ids[0], "timed_out"), _result_row(ids[1], "rejected", reason="bad_signature")]
    assert _feed(gw, ctx["device"], rows, 7).status_code == 202
    states = [api.get(f"/api/actions/{i}", headers=auth(ctx["admin"])).json() for i in ids]
    assert [s["state"] for s in states] == ["failed", "rejected"]
    assert states[1]["result"]["result_reason"] == "bad_signature"


UPDATE_NOW = {"app_id": "CORE", "kind": "UpdateNow", "payload": {}, "reason": "conteúdo atrasado"}


def test_update_now_takes_an_empty_payload_and_goes_through_the_core_app(api, gw, ctx):
    """Agent contract §11 (Onda 4): "Atualizar agora" = CORE/UpdateNow with ``{}``, responder role, no second
    operator; the agent reports success once its updater trigger is written."""
    url = f"/api/devices/{ctx['device']['device_id']}/actions"
    for bad in ({"scope": "all"}, {"force": True}):
        assert api.post(url, json={**UPDATE_NOW, "payload": bad}, headers=auth(ctx["admin"])).status_code == 400, bad
    tenant = ctx["tenant"]
    _, analyst = make_user(tenant, "analyst")
    assert api.post(url, json=UPDATE_NOW, headers=auth(login(api, analyst))).status_code == 403
    r = api.post(url, json=UPDATE_NOW, headers=auth(ctx["responder"]))
    assert r.status_code == 201 and r.json()["state"] == "queued", r.text
    action_id = r.json()["id"]
    _sign(action_id)
    commands = _poll(gw, ctx["device"]).json()["commands"]
    assert [(c["id"], c["app"]) for c in commands] == [(action_id, "CORE")]
    row = _result_row(action_id, "success", message="atualização pedida: gatilho gravado", data='{"accepted":true}')
    assert _feed(gw, ctx["device"], [row], 3).status_code == 202
    action = api.get(f"/api/actions/{action_id}", headers=auth(ctx["admin"])).json()
    assert action["state"] == "succeeded" and action["result"]["result_message"].startswith("atualização pedida")
    catalog = api.get("/api/response-actions", headers=auth(ctx["responder"])).json()
    entry = next(a for a in catalog["items"] if a["kind"] == "UpdateNow")
    assert (entry["app_id"], entry["min_role"], entry["needs_approval"], entry["available"]) == (
        "CORE",
        "responder",
        False,
        True,
    )


def test_update_now_in_bulk_is_one_audited_action_per_active_device(api, gw, ctx):
    other = enroll(gw, make_enrollment_token(ctx["tenant"]))
    ids = [ctx["device"]["device_id"], other["device_id"]]
    r = api.post("/api/devices/bulk-actions", json={**UPDATE_NOW, "device_ids": ids}, headers=auth(ctx["responder"]))
    assert r.status_code == 201 and len(r.json()["created"]) == 2, r.text
    bad = {**UPDATE_NOW, "payload": {"x": 1}, "device_ids": ids}
    assert api.post("/api/devices/bulk-actions", json=bad, headers=auth(ctx["responder"])).status_code == 400
    with session_scope() as db:
        kinds = {
            (a.app_id, a.kind, a.state)
            for a in db.execute(select(Action).where(Action.tenant_id == ctx["tenant"])).scalars()
        }
        event = db.execute(select(AuditEvent).where(AuditEvent.action == "action.bulk_create")).scalars().all()[-1]
    assert kinds == {("CORE", "UpdateNow", "queued")}
    assert event.detail["kind"] == "CORE/UpdateNow" and len(event.detail["actions"]) == 2
