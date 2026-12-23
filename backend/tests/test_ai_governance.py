"""Governança de IA na plataforma (agente segark-edr-agent PR #268, fases 2A e 2B).

* 2B: a contenção da instância de agente de IA (``openedr/ai_containment.py``): preparar com ``dryRun``, autorizar
  com quatro olhos sobre o mesmo alvo e plano, executar com ``expectExe`` e ``orderId``, recibo por processo
  (confirmado, parcial, falhou, expirado) e repetir para o que sobreviveu; capacidade do host; o endpoint genérico de
  ações não aceita o escopo.
* 2A: o inventário contínuo (``openedr/ai_inventory.py``): o estado dos ativos dobrado das mudanças reconciliadas no
  agente, a saúde das fontes (fonte incompleta nunca vira remoção) e a linha do tempo.

Dados fictícios (hosts, usuários e caminhos inventados para o teste).
"""

import json
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import behavior
from openedr.actions import kill_result_summary
from openedr.db import session_scope
from openedr.models import Action, AiContainmentOrder, AuditEvent, Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

INSTANCE = "1a2b3c4d:4242:90012"
DETECTION = "bhv-a1b2c3d4e5f60718"
ROOT_EXE = "/home/exemplo/.local/bin/agente-ficticio"
AI_POLICY = {"appControlPolicyVersions": "1", "behaviorRulesAbi": "3", "aiInstanceContainment": "1"}


def _snapshot(device_id: str, policy: dict[str, str] | None = None, os_name: str = "linux") -> None:
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(device_id))
            .values(status_snapshot={"policy": policy if policy is not None else AI_POLICY}, os=os_name)
        )


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _observation(event_id: str, detection_id: str = DETECTION, *, instance: str = INSTANCE, scope: str = "mark_origin"):
    ts = int(time.time())
    cols = {
        "event_id": event_id,
        "schema": "1",
        "kind": "behavior_observation",
        "threat_name": "OEDR-BHV-0422",
        "path": "/usr/bin/curl",
        "succeeded": "true",
        "result": "observed",
        "trigger": "behavioral",
        "event_ts": str(ts),
        "received_ts": str(ts),
        "sensor_boot_id": "b-1",
        "sensor_seq": event_id.rsplit("-", 1)[-1],
        "threat_source": "behavioral",
        "rule_id": "OEDR-BHV-0422",
        "rule_version": "1",
        "rule_title": "Agente de IA transfere dados para fora",
        "severity": "high",
        "confidence": "medium",
        "detection_id": detection_id,
        "mode": "shadow",
        "action": "observed",
        "blocked": "false",
        "behavior_scope": scope,
        "behavior_first_ts": "2026-12-20T12:00:00.100000000Z",
        "behavior_last_ts": "2026-12-20T12:00:00.500000000Z",
        "behavior_pack": "builtin:0123456789ab",
        "process_guid": "1a2b3c4d:4250:90100",
    }
    if instance:
        cols["behavior_ai_instance"] = instance
    return ar.item("av_events", cols, ts)


def _delivered(action_id: str) -> None:
    """The agent fetched the signed envelope (what the gateway records on delivery)."""
    with session_scope() as db:
        db.execute(
            update(Action).where(Action.id == uuid.UUID(action_id)).values(state="delivered", delivered_at=utc_now())
        )


def _result(action_id: str, status: str, data: dict[str, Any] | None, message: str = "") -> dict[str, Any]:
    _delivered(action_id)
    return ar.item(
        "action_result",
        {
            "command_id": action_id,
            "action_id": action_id,
            "status": status,
            "reason": "" if status == "success" else "failed",
            "message": message,
            "started_at": "1766232000",
            "finished_at": "1766232001",
            "from_cache": "false",
            "data": json.dumps(data) if data is not None else "",
            "data_truncated": "false",
        },
    )


def _plan_data(order_id: str, *, dry_run: bool = True, confirmed: tuple[bool, bool] | None = None) -> dict[str, Any]:
    procs = [
        {"pid": 4242, "ppid": 4100, "comm": "agente-ficticio", "startTime": 90012, "exe": ROOT_EXE, "killed": False},
        {"pid": 4250, "ppid": 4242, "comm": "curl", "startTime": 90100, "exe": "/usr/bin/curl", "killed": False},
    ]
    if confirmed is not None:
        for p, ok in zip(procs, confirmed, strict=True):
            p.update(killed=True, via="pidfd", confirmed=ok)
    data = {
        "dryRun": dry_run,
        "tree": True,
        "executed": not dry_run,
        "processes": procs,
        "scope": "ai_instance",
        "instance": INSTANCE,
        "app": {"name": "Agente fictício", "category": "ai_agent", "appId": "agente-ficticio"},
        "orderId": order_id,
    }
    if confirmed is not None:
        data["confirmed"] = sum(confirmed)
    return data


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-ficticia-01")
    _snapshot(device["device_id"])
    _post(gw, device, [_observation("b-1-1")], batch_id=1)
    return {
        "tenant": tenant,
        "device": device,
        "first": login(api, make_user(tenant, "responder")[1]),
        "second": login(api, make_user(tenant, "responder")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }


def _create(api, org, who: str = "first", detection: str = DETECTION):
    return api.post(
        "/api/ai/containments",
        json={"device_id": org["device"]["device_id"], "detection_id": detection, "reason": "IR-2026-001 exfiltração"},
        headers=auth(org[who]),
    )


def _action(action_id: str) -> Action:
    with session_scope() as db:
        a = db.get(Action, uuid.UUID(action_id))
        db.expunge(a)
        return a


# ----------------------------------------------------------------------------- payload


def test_the_generic_action_endpoint_refuses_the_ai_scope(api, org):
    url = f"/api/devices/{org['device']['device_id']}/actions"
    payload = {"pid": 4242, "startTime": 90012, "tree": True, "scope": "ai_instance", "instance": INSTANCE}
    r = api.post(
        url,
        json={"app_id": "CORE", "kind": "KillProcess", "payload": payload, "reason": "teste"},
        headers=auth(org["first"]),
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "use_ai_containment"
    # an instance that names another pid is refused before anything else
    bad = {**payload, "instance": "1a2b3c4d:9999:90012"}
    r = api.post(
        url,
        json={"app_id": "CORE", "kind": "KillProcess", "payload": bad, "reason": "teste"},
        headers=auth(org["first"]),
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_payload"


def test_kill_result_summary_is_typed_and_bounded():
    data = _plan_data("ordem-1", dry_run=False, confirmed=(True, False))
    data["processes"][1]["comm"] = "x\x07y"  # control character: dropped, never shown
    data["processes"].append("not an object")
    s = kill_result_summary(json.dumps(data))
    assert s is not None and s["scope"] == "ai_instance" and s["instance"] == INSTANCE and s["confirmed"] == 1
    assert [p["pid"] for p in s["processes"]] == [4242, 4250] and "comm" not in s["processes"][1]
    assert s["processes"][0]["confirmed"] is True and s["processes_total"] == 3
    assert kill_result_summary("{}") is None and kill_result_summary("não é json") is None


def test_the_observation_view_carries_the_instance():
    view = behavior.observation_view({"behavior_scope": "mark_origin", "behavior_ai_instance": INSTANCE})
    assert view["scope"] == "mark_origin" and view["ai_instance"] == INSTANCE
    assert behavior.observation_view({"behavior_ai_instance": "1a2b; DROP"})["ai_instance"] == ""


# ----------------------------------------------------------------------------- containment


def test_containment_end_to_end_with_four_eyes_receipt_and_retry(api, gw, org):
    device_id = org["device"]["device_id"]
    created = _create(api, org)
    assert created.status_code == 201, created.text
    order = created.json()
    assert order["state"] == "planning" and order["created"] is True
    plan_action = _action(order["plan"]["action"]["id"])
    assert plan_action.payload == {
        "pid": 4242,
        "startTime": 90012,
        "tree": True,
        "dryRun": True,
        "scope": "ai_instance",
        "instance": INSTANCE,
        "orderId": order["id"],
        "operator": plan_action.payload["operator"],
    }
    # the same request again returns the same order (idempotent)
    again = _create(api, org, who="second")
    assert again.status_code == 200 and again.json()["id"] == order["id"] and again.json()["created"] is False

    # the plan comes back: awaiting approval, with the root and the app
    _post(gw, org["device"], [_result(str(plan_action.id), "success", _plan_data(order["id"]))], batch_id=2)
    view = api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["analyst"])).json()
    assert view["state"] == "awaiting_approval" and view["plan"]["ready"] is True
    assert view["plan"]["app"]["category"] == "ai_agent" and [p["root"] for p in view["plan"]["processes"]] == [
        True,
        False,
    ]
    digest = view["plan"]["digest"]
    # the analyst reads it but only a responder other than the requester may approve
    assert (
        len(digest) == 64
        and view["permissions"]["approve"] is False
        and view["permissions"]["approve_blocker"] == "role"
    )
    mine = api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["first"])).json()["permissions"]
    assert (mine["approve"], mine["approve_blocker"]) == (False, "requester")
    theirs = api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["second"])).json()["permissions"]
    assert theirs["approve"] is True

    approve = f"/api/ai/containments/{order['id']}/approve"
    body = {"device_id": device_id, "instance": INSTANCE, "plan_digest": digest}
    # the requester cannot approve their own order
    r = api.post(approve, json=body, headers=auth(org["first"]))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    # another target or another plan is refused
    r = api.post(approve, json={**body, "instance": "1a2b3c4d:4243:90013"}, headers=auth(org["second"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "target_mismatch"
    r = api.post(approve, json={**body, "plan_digest": "0" * 64}, headers=auth(org["second"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "plan_changed"
    # an analyst cannot approve
    assert api.post(approve, json=body, headers=auth(org["analyst"])).status_code == 403
    r = api.post(approve, json=body, headers=auth(org["second"]))
    assert r.status_code == 200 and r.json()["state"] == "approved", r.text
    assert r.json()["approval"]["expect_exe"] == ROOT_EXE

    # execute (the requester may press it): the same order without dryRun, four eyes on the action itself
    r = api.post(f"/api/ai/containments/{order['id']}/execute", headers=auth(org["first"]))
    assert r.status_code == 200 and r.json()["state"] == "executing", r.text
    first_exec = _action(r.json()["execution"]["action"]["id"])
    assert "dryRun" not in first_exec.payload and first_exec.payload["expectExe"] == ROOT_EXE
    assert first_exec.payload["orderId"] == order["id"] and first_exec.payload["scope"] == "ai_instance"
    assert first_exec.approved_by is not None and first_exec.approved_by != first_exec.requested_by
    # a repeated click while it is pending returns the same action
    r = api.post(f"/api/ai/containments/{order['id']}/execute", headers=auth(org["second"]))
    assert r.json()["execution"]["action"]["id"] == str(first_exec.id) and r.json()["execution"]["attempts"] == 1

    # a survivor: partial, the receipt per process
    data = _plan_data(order["id"], dry_run=False, confirmed=(True, False))
    _post(gw, org["device"], [_result(str(first_exec.id), "failed", data, "2 de 2 sinalizados, 1 confirmado")], 3)
    view = api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["analyst"])).json()
    assert view["state"] == "partial"
    assert (view["receipt"]["confirmed"], view["receipt"]["survivors"]) == (1, 1)
    assert view["permissions"]["execute"] is False  # analyst

    # recover: repeat the order for what survived
    r = api.post(f"/api/ai/containments/{order['id']}/execute", headers=auth(org["second"]))
    assert r.status_code == 200 and r.json()["execution"]["attempts"] == 2
    retry = r.json()["execution"]["action"]["id"]
    assert retry != str(first_exec.id)
    data = _plan_data(order["id"], dry_run=False, confirmed=(True, True))
    _post(gw, org["device"], [_result(retry, "success", data)], 4)
    view = api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["analyst"])).json()
    assert view["state"] == "confirmed" and view["receipt"]["survivors"] == 0
    assert [h["dry_run"] for h in view["history"]] == [True, False, False]
    # an ended order: a new request for the instance makes a new order
    assert _create(api, org).status_code == 201
    with session_scope() as db:
        actions = [
            e.action
            for e in db.execute(
                select(AuditEvent).where(AuditEvent.target_id == order["id"]).order_by(AuditEvent.id)
            ).scalars()
        ]
    assert actions == [
        "ai_containment.prepare",
        "ai_containment.approve",
        "ai_containment.execute",
        "ai_containment.retry",
    ]


def _ready(api, gw, org, batch_id: int = 2) -> dict[str, Any]:
    order = _create(api, org).json()
    _post(gw, org["device"], [_result(order["plan"]["action"]["id"], "success", _plan_data(order["id"]))], batch_id)
    return api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["analyst"])).json()


def test_expired_plan_and_expired_approval_are_refused(api, gw, org):
    view = _ready(api, gw, org)
    body = {"device_id": org["device"]["device_id"], "instance": INSTANCE, "plan_digest": view["plan"]["digest"]}
    with session_scope() as db:
        db.execute(
            update(Action)
            .where(Action.id == uuid.UUID(view["plan"]["action"]["id"]))
            .values(completed_at=utc_now() - timedelta(minutes=20))
        )
    r = api.post(f"/api/ai/containments/{view['id']}/approve", json=body, headers=auth(org["second"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "plan_expired"

    view = _ready(api, gw, org, batch_id=3)  # the expired order ended: a new one
    body["plan_digest"] = view["plan"]["digest"]
    assert api.post(f"/api/ai/containments/{view['id']}/approve", json=body, headers=auth(org["second"])).is_success
    with session_scope() as db:
        db.execute(
            update(AiContainmentOrder)
            .where(AiContainmentOrder.id == uuid.UUID(view["id"]))
            .values(approval_expires_at=utc_now() - timedelta(seconds=1))
        )
    got = api.get(f"/api/ai/containments/{view['id']}", headers=auth(org["first"])).json()
    assert got["state"] == "approval_expired" and got["permissions"]["approve"] is False  # requester
    r = api.post(f"/api/ai/containments/{view['id']}/execute", headers=auth(org["first"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_state"
    # a second operator authorizes again, then it runs
    assert api.post(f"/api/ai/containments/{view['id']}/approve", json=body, headers=auth(org["second"])).is_success
    assert (
        api.post(f"/api/ai/containments/{view['id']}/execute", headers=auth(org["first"])).json()["state"]
        == "executing"
    )


def test_an_offline_host_stays_pending_then_the_order_expires(api, gw, org):
    view = _ready(api, gw, org)
    body = {"device_id": org["device"]["device_id"], "instance": INSTANCE, "plan_digest": view["plan"]["digest"]}
    api.post(f"/api/ai/containments/{view['id']}/approve", json=body, headers=auth(org["second"]))
    run = api.post(f"/api/ai/containments/{view['id']}/execute", headers=auth(org["first"])).json()
    assert run["state"] == "executing" and run["execution"]["action"]["delivered_at"] is None
    # nobody fetched it: the action expires, nothing was done on the host
    with session_scope() as db:
        db.execute(
            update(Action)
            .where(Action.id == uuid.UUID(run["execution"]["action"]["id"]))
            .values(state="expired", completed_at=utc_now())
        )
    got = api.get(f"/api/ai/containments/{view['id']}", headers=auth(org["second"])).json()
    assert got["state"] == "expired" and got["permissions"]["execute"] is True


def test_a_refused_plan_and_a_cancelled_order(api, gw, org):
    order = _create(api, org).json()
    # the agent refuses: the root is not an AI agent by the catalog
    msg = "recusado: o alvo não é instância de agente de IA (bash, categoria shell)"
    _post(gw, org["device"], [_result(order["plan"]["action"]["id"], "failed", None, msg)], batch_id=2)
    view = api.get(f"/api/ai/containments/{order['id']}", headers=auth(org["analyst"])).json()
    assert view["state"] == "plan_failed" and view["plan"]["action"]["result_message"] == msg
    assert view["permissions"]["approve"] is False and view["permissions"]["cancel"] is False
    # a new order, cancelled before the agent fetches its plan
    order = _create(api, org).json()
    r = api.post(f"/api/ai/containments/{order['id']}/cancel", headers=auth(org["second"]))
    assert r.status_code == 200 and r.json()["state"] == "cancelled"
    assert _action(order["plan"]["action"]["id"]).state == "cancelled"


def test_capability_detection_and_roles(api, gw, org):
    device_id = org["device"]["device_id"]
    assert _create(api, org, who="analyst").status_code == 403
    # a detection of another scope has no instance
    _post(gw, org["device"], [_observation("b-1-2", "bhv-00000000000000aa", instance="", scope="host")], batch_id=2)
    r = _create(api, org, detection="bhv-00000000000000aa")
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_ai_instance"
    # another host's detection is not this host's
    other = enroll(gw, make_enrollment_token(org["tenant"]), hostname="estacao-ficticia-02")
    _snapshot(other["device_id"])
    r = api.post(
        "/api/ai/containments",
        json={"device_id": other["device_id"], "detection_id": DETECTION, "reason": "teste"},
        headers=auth(org["first"]),
    )
    assert r.status_code == 404 and r.json()["error"]["code"] == "detection_not_found"
    # an agent that announces app control and the rules ABI but not the containment scope (f79eb1a)
    _snapshot(device_id, policy={"appControlPolicyVersions": "1", "behaviorRulesAbi": "3"})
    r = _create(api, org)
    assert r.status_code == 409 and r.json()["error"]["code"] == "ai_containment_agent_too_old"
    caps = api.get(f"/api/devices/{device_id}/ai", headers=auth(org["analyst"])).json()
    assert caps["containment"]["supported"] is False and caps["containment"]["code"] == "agent_too_old"
    # the announcement decides, not the OS: a Windows agent that says nothing is refused for that reason
    _snapshot(device_id, policy={}, os_name="windows")
    assert _create(api, org).json()["error"]["code"] == "ai_containment_agent_too_old"
    _snapshot(device_id)
    assert api.get(f"/api/devices/{device_id}/ai", headers=auth(org["analyst"])).json()["containment"]["supported"]
    # another tenant sees neither the order nor the device
    order = _create(api, org).json()
    stranger = login(api, make_user(make_tenant(), "responder")[1])
    assert api.get(f"/api/ai/containments/{order['id']}", headers=auth(stranger)).status_code == 404
    assert api.get("/api/ai/containments", headers=auth(stranger)).json()["total"] == 0


def test_instances_queue_shows_the_open_order(api, gw, org):
    items = api.get("/api/ai/instances?days=7", headers=auth(org["analyst"])).json()["items"]
    assert [(i["instance"], i["pid"], i["detections"], i["order"]) for i in items] == [(INSTANCE, 4242, 1, None)]
    assert items[0]["containment"]["supported"] is True
    # the queue says why a host cannot take the containment instead of offering a button that would fail
    device_id = items[0]["device_id"]
    _snapshot(device_id, policy={"appControlPolicyVersions": "1", "behaviorRulesAbi": "3"})
    items = api.get("/api/ai/instances?days=7", headers=auth(org["analyst"])).json()["items"]
    assert items[0]["containment"]["code"] == "agent_too_old"
    _snapshot(device_id)
    order = _create(api, org).json()
    items = api.get("/api/ai/instances?days=7", headers=auth(org["analyst"])).json()["items"]
    assert items[0]["order"] == {"id": order["id"], "state": "planning"}
    listed = api.get("/api/ai/containments", headers=auth(org["analyst"])).json()
    assert listed["total"] == 1 and listed["items"][0]["hostname"] == "estacao-ficticia-01"


# ----------------------------------------------------------------------------- inventory (2A)


def _change(change: str, asset_id: str, **extra: str) -> dict[str, str]:
    base = {
        "scan_id": "s1",
        "change": change,
        "asset_id": asset_id,
        "asset_type": "mcp_server",
        "client": "claude_code",
        "name": "github",
        "path": "/home/exemplo/.claude.json",
        "scope": "global",
        "uid": "1001",
        "user": "exemplo",
        "risk": "high",
        "fingerprint": "f" * 16,
        "previous_fingerprint": "",
        "first_seen": "1766232000",
        "last_seen": "1766232000",
        "source": "mcp:user:1001",
        "source_status": "complete",
        "_op": "snapshot",
    }
    return {**base, **extra}


def test_inventory_folds_changes_and_never_reads_an_incomplete_source_as_removal(api, gw, org):
    device = org["device"]
    now = int(time.time())
    t0, t1, t2 = now - 300, now - 200, now - 100
    _post(
        gw,
        device,
        [
            ar.item("inv_ai_asset_changes", _change("added", "mcp:claude_code:/home/exemplo/.claude.json:github"), t0),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "added",
                    "instr:/srv/projeto-x/AGENTS.md",
                    asset_type="instruction",
                    client="agents_md",
                    name="AGENTS.md",
                    path="/srv/projeto-x/AGENTS.md",
                    risk="medium",
                    source="instr:project:/srv/projeto-x",
                ),
                t0,
            ),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "added",
                    "model:/home/outro/.ollama/models/blobs/sha256-ab",
                    asset_type="model",
                    client="ollama",
                    name="llama:8b",
                    risk="none",
                    source="model:user:1002",
                    uid="1002",
                    user="outro",
                ),
                t0,
            ),
        ],
        batch_id=10,
    )
    _post(
        gw,
        device,
        [
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "changed",
                    "mcp:claude_code:/home/exemplo/.claude.json:github",
                    fingerprint="e" * 16,
                    previous_fingerprint="f" * 16,
                    _op="added",
                ),
                t1,
            ),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "removed",
                    "instr:/srv/projeto-x/AGENTS.md",
                    asset_type="instruction",
                    source="instr:project:/srv/projeto-x",
                    _op="added",
                ),
                t1,
            ),
            # the other user's home became unreadable (no root): the model stays, flagged
            ar.item(
                "inv_ai_inventory_health",
                {"source": "model:user:1002", "status": "unreadable", "parent": "users", "_op": "added"},
                t2,
            ),
        ],
        batch_id=11,
    )
    url = "/api/ai/assets"
    got = api.get(url, headers=auth(org["analyst"])).json()
    assert got["available"] is True
    by_id = {i["asset_id"]: i for i in got["items"]}
    assert set(by_id) == {
        "mcp:claude_code:/home/exemplo/.claude.json:github",
        "model:/home/outro/.ollama/models/blobs/sha256-ab",
    }
    mcp = by_id["mcp:claude_code:/home/exemplo/.claude.json:github"]
    assert (mcp["change"], mcp["fingerprint"], mcp["previous_fingerprint"], mcp["changes"]) == (
        "changed",
        "e" * 16,
        "f" * 16,
        2,
    )
    assert mcp["hostname"] == "estacao-ficticia-01" and mcp["source_incomplete"] is None
    model = by_id["model:/home/outro/.ollama/models/blobs/sha256-ab"]
    assert model["source_incomplete"]["status"] == "unreadable"
    # the tiles count what the filter opens
    assert got["counts"]["by_type"] == {"mcp_server": 1, "instruction": 0, "model": 1}
    assert got["counts"]["source_incomplete"] == 1 and got["counts"]["high_risk"] == 1
    only = api.get(url, params={"type": "model"}, headers=auth(org["analyst"])).json()
    assert [i["asset_id"] for i in only["items"]] == ["model:/home/outro/.ollama/models/blobs/sha256-ab"]
    removed = api.get(url, params={"removed": "true"}, headers=auth(org["analyst"])).json()
    assert [i["asset_id"] for i in removed["items"]] == ["instr:/srv/projeto-x/AGENTS.md"]
    # health: incomplete now; after a full snapshot without it, recovered
    health = api.get("/api/ai/health", headers=auth(org["analyst"])).json()["items"]
    assert [(h["source"], h["status"], h["parent"]) for h in health] == [("model:user:1002", "unreadable", "users")]
    _post(
        gw,
        device,
        [
            ar.item(
                "inv_ai_inventory_health",
                {"source": "projects", "status": "truncated", "parent": "", "_op": "snapshot"},
                now,
            )
        ],
        batch_id=12,
    )
    health = api.get("/api/ai/health", headers=auth(org["analyst"])).json()["items"]
    assert [(h["source"], h["status"]) for h in health] == [("projects", "truncated")]
    # the timeline, newest first, with the previous fingerprint
    changes = api.get("/api/ai/changes", params={"days": 1}, headers=auth(org["analyst"])).json()
    assert changes["total"] == 5 and changes["items"][0]["observed_at"] >= changes["items"][-1]["observed_at"]
    changed = [c for c in changes["items"] if c["change"] == "changed"]
    assert changed[0]["previous_fingerprint"] == "f" * 16 and changed[0]["hostname"] == "estacao-ficticia-01"
    # privacy: viewers do not read it; another tenant sees nothing
    viewer = login(api, make_user(org["tenant"], "viewer")[1])
    assert api.get(url, headers=auth(viewer)).status_code == 403
    stranger = login(api, make_user(make_tenant(), "analyst")[1])
    assert api.get(url, headers=auth(stranger)).json()["items"] == []
    assert api.get(url, params={"device_id": device["device_id"]}, headers=auth(stranger)).status_code == 404
