"""Governança ativa de IA na plataforma (fase 3A; ``openedr/ai_governance.py``; contrato do agente
``docs/contratos/governanca-ativa.md``, segark-edr-agent, branch ``feat/governanca-ia-3a``).

* Política v2: esquema estrito na API, ``rev`` nova a cada revisão, simulação pelo decisor do broker, e por host o que
  ele receberia (v2 a quem anuncia 2; a projeção v1 e a governança não aplicável aos demais).
* Caixa de aprovações: a pendência vem do registro ``exec_ai_tool_calls``; aprovar confere o vínculo, pede dois
  operadores independentes quando a regra pede quatro olhos e emite ``CORE/AiToolApproval`` com o payload do contrato;
  recusar basta um; vínculo divergente, pendência vencida e o endpoint genérico de ações são recusados; o recibo e a
  chamada que consumiu a aprovação aparecem no histórico.
* Trava: travar com um responder, liberar com dois; recibo com ``probe``; trava não aplicada é falha.
* Registro e cobertura: o último estado de cada chamada (inclusive ``unknown``) e as rotas mediadas/sem mediação.

Dados fictícios (hosts, usuários, servidores e ferramentas inventados para o teste).
"""

import json
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import ai_governance
from openedr import ai_governance_policy as gp
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import Action, AiToolApproval, AuditEvent, Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

INSTANCE = "1a2b3c4d:4242:99001"
SESSION = "ab" * 16
FULL = {
    "chunkKinds": "network_block,app_control",
    "appControlPolicyVersions": "1,2",
    "behaviorRulesAbi": "3",
    "aiInstanceContainment": "1",
    "aiGovernance": "1",
    "aiGovernanceChannels": "hook_claude_code,hook_codex,mcp_stdio",
    "aiGatewayLock": "1",
}
OLD = {"chunkKinds": "network_block,app_control", "appControlPolicyVersions": "1", "behaviorRulesAbi": "3"}
REV = "2026-12-21.1"


def _doc(rev: str = REV, mode: str = "enforce") -> dict[str, Any]:
    return {
        "v": 2,
        "rev": rev,
        "mode": "enforce",
        "defaults": {"ai_agent": "monitor"},
        "rules": [],
        "governance": {
            "mode": mode,
            "unknown": {"hook": "audit", "mcp_gateway": "deny"},
            "contingency": {"hook": {"low": "allow", "high": "deny"}, "mcp_gateway": {"low": "deny", "high": "deny"}},
            "hold_s": 110,
            "approval": {"ttl_s": 900, "four_eyes": False},
            "servers": [{"id": "github", "versions": ["1.4.2"], "trust_annotations": False}],
            "tools": [{"server": "github", "tool": "delete_branch", "action": "destructive", "resource_arg": "/repo"}],
            "rules": [
                {
                    "id": "g-leitura",
                    "decision": "allow",
                    "match": {"channel": "mcp_gateway", "server": "github", "action": "read", "resource": "acme/*"},
                },
                {
                    "id": "g-destrutiva",
                    "decision": "ask",
                    "match": {"server": "github", "action": "destructive"},
                    "approval": {"four_eyes": True, "ttl_s": 600},
                },
                {"id": "h-bash", "decision": "ask", "match": {"channel": "hook", "server": "builtin", "tool": "Bash"}},
            ],
        },
    }


def _snapshot(device_id: str, policy: dict[str, str]) -> None:
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(device_id))
            .values(status_snapshot={"policy": policy}, os="linux")
        )


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-ia-01")
    old = enroll(gw, make_enrollment_token(tenant), hostname="estacao-antiga-02")
    _snapshot(device["device_id"], FULL)
    _snapshot(old["device_id"], OLD)
    suffix = uuid.uuid4().hex[:6]
    ana, bruno = f"ana.silva.{suffix}", f"bruno.costa.{suffix}"
    return {
        "ana": ana,
        "bruno": bruno,
        "tenant": tenant,
        "device": device,
        "old": old,
        "admin": login(api, make_user(tenant, "admin")[1]),
        "first": login(api, make_user(tenant, "responder", username=ana)[1]),
        "second": login(api, make_user(tenant, "responder", username=bruno)[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "batch": iter(range(1, 1000)),
    }


def _save(api, org, doc: dict[str, Any] | None = None):
    return api.post("/api/ai/governance/policy", json={"document": doc or _doc()}, headers=auth(org["admin"]))


def _call_row(org, **over: Any) -> dict[str, str]:
    row = {
        "consumer": "pack",
        "seq": "1",
        "call_id": f"cal-{uuid.uuid4().hex[:12]}",
        "at": str(int(time.time())),
        "channel": "mcp_gateway",
        "client": "claude_code",
        "client_version": "",
        "session": SESSION,
        "instance": INSTANCE,
        "uid": "1000",
        "server": "github",
        "server_version": "1.4.2",
        "tool": "delete_branch",
        "tool_identity": "cd" * 32,
        "action": "destructive",
        "params_hash": "ef" * 32,
        "resource_hash": "01" * 32,
        "decision": "ask",
        "effective": "ask",
        "reason": "rule",
        "rule_id": "g-destrutiva",
        "policy_rev": REV,
        "pending_id": "pnd-0123456789abcdef01234567",
        "approval_id": "",
        "binding_hash": "",
        "forward_state": "pending",
        "result": "",
        "contingency": "0",
        "unknown_fields": "[]",
        "arg_keys": '["branch","repo"]',
        "committed": "1",
        "arg_bytes": "41",
        "latency_ms": "3",
    }
    row.update({k: str(v) for k, v in over.items()})
    if not row["binding_hash"] and row["pending_id"]:
        binding = ai_governance.binding_from_row(org["tenant"], {**row, "device_id": org["device"]["device_id"]})
        row["binding_hash"] = gp.binding_hash(binding)
    return row


def _calls(gw, org, rows: list[dict[str, str]], device: dict[str, Any] | None = None) -> None:
    now = int(time.time())
    _post(gw, device or org["device"], [ar.item("exec_ai_tool_calls", r, now) for r in rows], next(org["batch"]))


def _action(action_id: str) -> Action:
    with session_scope() as db:
        a = db.get(Action, uuid.UUID(action_id))
        db.expunge(a)
        return a


def _result(gw, org, action_id: str, data: dict[str, Any] | None, status: str = "success") -> None:
    with session_scope() as db:
        db.execute(
            update(Action).where(Action.id == uuid.UUID(action_id)).values(state="delivered", delivered_at=utc_now())
        )
    row = {
        "command_id": action_id,
        "action_id": action_id,
        "status": status,
        "reason": "" if status == "success" else "failed",
        "message": "",
        "started_at": "1766232000",
        "finished_at": "1766232001",
        "from_cache": "false",
        "data": json.dumps(data) if data is not None else "",
        "data_truncated": "false",
    }
    _post(gw, org["device"], [ar.item("action_result", row)], next(org["batch"]))


def _approve(api, org, who: str, pending: dict[str, Any], verdict: str = "approve", **over: Any):
    body = {
        "device_id": pending["device_id"],
        "pending_id": pending["pending_id"],
        "verdict": verdict,
        "binding_hash": pending["binding_hash"],
        **over,
    }
    return api.post("/api/ai/governance/approvals", json=body, headers=auth(org[who]))


def _inbox(api, org) -> list[dict[str, Any]]:
    got = api.get("/api/ai/governance/approvals/pending", headers=auth(org["analyst"])).json()
    assert got["available"] is True
    return got["items"]


# ----------------------------------------------------------------------------- política


def test_policy_is_validated_versioned_simulated_and_projected_per_host(api, org):
    bad = _doc()
    bad["governance"]["rules"][1]["approval"]["extra"] = 1
    r = api.post("/api/ai/governance/policy/validate", json={"document": bad}, headers=auth(org["analyst"]))
    assert r.json()["valid"] is False and r.json()["error"]["path"] == "governance.rules[1].approval.extra"
    ok = api.post("/api/ai/governance/policy/validate", json={"document": _doc()}, headers=auth(org["analyst"])).json()
    assert (
        ok["valid"]
        and ok["version"] == 2
        and ok["governance"] == {"mode": "enforce", "rules": 3, "servers": 1, "tools": 1}
    )
    # salvar é do administrador; o esquema estrito recusa a política inteira
    assert (
        api.post("/api/ai/governance/policy", json={"document": _doc()}, headers=auth(org["analyst"])).status_code
        == 403
    )
    r = api.post("/api/ai/governance/policy", json={"document": bad}, headers=auth(org["admin"]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_policy"
    saved = _save(api, org)
    assert saved.status_code == 201, saved.text
    assert saved.json()["governance"]["approval"] == {"ttl_s": 900, "four_eyes": False}
    assert "chunk_signing" not in saved.json()  # o envio assinado existe (test_ai_governance_delivery.py)
    # a mesma rev de novo: o broker vincula a aprovação à revisão, cada mudança precisa de outra
    again = _save(api, org)
    assert again.status_code == 409 and again.json()["error"]["code"] == "rev_exists"
    assert _save(api, org, _doc(rev="2026-12-21.2", mode="audit")).status_code == 201
    view = api.get("/api/ai/governance/policy", headers=auth(org["analyst"])).json()
    assert view["current"]["rev"] == "2026-12-21.2" and [v["rev"] for v in view["versions"]] == [
        "2026-12-21.2",
        REV,
    ]
    by_host = {d["hostname"]: d for d in view["delivery"]}
    new, old = by_host["estacao-ia-01"], by_host["estacao-antiga-02"]
    assert (new["delivers"], new["governance"]) == (2, "applies")
    assert new["announcement"] == {
        "app_control_versions": [1, 2],
        "ai_governance": 1,
        "channels": ["hook_claude_code", "hook_codex", "mcp_stdio"],
        "gateway_lock": 1,
        "risk": False,
    }
    assert (old["delivers"], old["governance"]) == (1, "not_applicable")

    # simulação com a política vigente (audit): a destrutiva seria retida
    call = {
        "channel": "mcp_gateway",
        "client": "claude_code",
        "server": "github",
        "tool": "delete_branch",
        "args": {"repo": "acme/api", "branch": "feature-x"},
        "server_version": "1.4.2",
        "instance": INSTANCE,
    }
    sim = api.post("/api/ai/governance/simulate", json={"call": call}, headers=auth(org["analyst"])).json()
    assert (sim["decision"], sim["effective"], sim["reason"], sim["rule_id"]) == (
        "ask",
        "would_ask",
        "rule",
        "g-destrutiva",
    )
    assert sim["rule"]["specificity"] == 6 and sim["normalized"]["arg_keys"] == ["branch", "repo"]
    assert "feature-x" not in json.dumps(sim)  # o resumo nunca traz argumento
    # com um documento em edição (enforce) e uma trava da instância
    sim = api.post(
        "/api/ai/governance/simulate",
        json={"document": _doc(rev="rascunho"), "call": call},
        headers=auth(org["analyst"]),
    ).json()
    assert sim["effective"] == "ask" and sim["approval"] == {"ttl_s": 600, "four_eyes": True}
    sim = api.post(
        "/api/ai/governance/simulate",
        json={"document": _doc(rev="rascunho"), "call": call, "locks": [{"scope": "ai_instance", "target": INSTANCE}]},
        headers=auth(org["analyst"]),
    ).json()
    assert (sim["decision"], sim["reason"], sim["forwards"]) == ("deny", "locked", False)
    sim = api.post(
        "/api/ai/governance/simulate",
        json={"document": _doc(rev="rascunho"), "call": {**call, "server_version": "1.5.0"}},
        headers=auth(org["analyst"]),
    ).json()
    assert sim["reason"] == "server_version_mismatch"


# ----------------------------------------------------------------------------- aprovações


def test_four_eyes_approval_end_to_end_with_receipt_and_consumption(api, gw, org):
    assert _save(api, org).status_code == 201
    _calls(gw, org, [_call_row(org)])
    [pending] = _inbox(api, org)
    assert pending["binding_matches"] is True and pending["requirements"]["four_eyes"] is True
    assert pending["requirements"]["ttl_s"] == 600 and pending["requirements"]["rule_known"] is True
    assert pending["summary"]["arg_keys"] == ["branch", "repo"] and pending["summary"]["arg_bytes"] == 41
    assert pending["binding"]["org"] == str(org["tenant"]) and pending["binding"]["serverVersion"] == "1.4.2"
    assert pending["hostname"] == "estacao-ia-01" and pending["awaiting_second"] is None
    # o analista lê mas não decide; outro vínculo é recusado
    assert _approve(api, org, "analyst", pending).status_code == 403
    r = _approve(api, org, "first", pending, binding_hash="00" * 32)
    assert r.status_code == 409 and r.json()["error"]["code"] == "binding_changed"
    # aprovar uma destrutiva pede justificativa, e uma de verdade
    assert pending["note_required"] is True
    for note in (None, "", "  ok  "):
        r = _approve(api, org, "first", pending, note=note)
        assert r.status_code == 422 and r.json()["error"]["code"] == "note_required"
    # primeira aprovação: espera o segundo operador, nada vai ao host
    first = _approve(api, org, "first", pending, note="limpeza combinada no CHG-1042")
    assert first.status_code == 200, first.text
    assert first.json()["state"] == "awaiting_second" and first.json()["action"] is None
    [held] = _inbox(api, org)
    assert held["awaiting_second"]["by"]["name"] == org["ana"]
    # o mesmo operador não confirma a própria aprovação
    r = _approve(api, org, "first", pending)
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    r = _approve(api, org, "second", pending)
    assert r.status_code == 422 and r.json()["error"]["code"] == "note_required"
    second = _approve(api, org, "second", pending, note="branch já integrado")
    assert second.status_code == 200, second.text
    view = second.json()
    assert view["state"] == "sending" and view["four_eyes"] is True
    action = _action(view["action"]["id"])
    p = action.payload
    assert (action.app_id, action.kind) == ("CORE", "AiToolApproval")
    assert set(p) == {
        "approvalId",
        "pendingId",
        "verdict",
        "binding",
        "bindingHash",
        "expiresAt",
        "fourEyes",
        "approvers",
        "operator",
    }
    assert p["verdict"] == "approve" and p["fourEyes"] is True and p["approvers"] == [org["ana"], org["bruno"]]
    assert p["bindingHash"] == gp.binding_hash(p["binding"]) == pending["binding_hash"]
    assert p["pendingId"] == pending["pending_id"] and p["approvalId"].startswith("apv-")
    assert 590 <= p["expiresAt"] - int(time.time()) <= 600
    # os dois operadores na linha da ação: o assinador exige quatro olhos com fourEyes
    assert action.requested_by != action.approved_by and action.approved_by is not None
    assert _inbox(api, org) == []
    # o host guardou a aprovação; depois a chamada idêntica a consumiu
    _result(
        gw,
        org,
        str(action.id),
        {"approvalId": p["approvalId"], "pendingId": p["pendingId"], "accepted": True, "pendingFound": True},
    )
    hist = api.get("/api/ai/governance/approvals", headers=auth(org["analyst"])).json()["items"]
    assert hist[0]["state"] == "stored" and hist[0]["action"]["receipt"]["accepted"] is True
    _calls(
        gw,
        org,
        [
            _call_row(
                org,
                pending_id="",
                approval_id=p["approvalId"],
                decision="ask",
                effective="allow",
                forward_state="forwarded",
                seq=2,
            )
        ],
    )
    hist = api.get("/api/ai/governance/approvals", headers=auth(org["analyst"])).json()["items"]
    assert hist[0]["state"] == "consumed" and hist[0]["consumed_call"]["approval_id"] == p["approvalId"]
    with session_scope() as db:
        trail = {
            e.action: e.detail.get("note")
            for e in db.execute(select(AuditEvent).where(AuditEvent.tenant_id == org["tenant"])).scalars()
            if e.action.startswith("ai_governance.approval")
        }
    assert trail == {
        "ai_governance.approval_first": "limpeza combinada no CHG-1042",
        "ai_governance.approval_issue": "branch já integrado",
    }
    assert hist[0]["first"]["by"]["name"] == org["ana"] and hist[0]["second"]["by"]["name"] == org["bruno"]
    # decidida uma vez só
    r = _approve(api, org, "second", pending)
    assert r.status_code in (404, 409)


def test_deny_needs_one_operator_and_bad_pendings_are_refused(api, gw, org):
    assert _save(api, org).status_code == 201
    pnd = "pnd-aaaaaaaaaaaaaaaaaaaaaaaa"
    _calls(gw, org, [_call_row(org, pending_id=pnd)])
    [pending] = _inbox(api, org)
    r = _approve(api, org, "first", pending, verdict="deny")
    assert r.status_code == 200 and r.json()["verdict"] == "deny" and r.json()["four_eyes"] is False
    p = _action(r.json()["action"]["id"]).payload
    assert (p["verdict"], p["fourEyes"], p["approvers"]) == ("deny", False, [org["ana"]])
    # vínculo que o broker gravou diferente do que a linha descreve: não se aprova
    _calls(gw, org, [_call_row(org, pending_id="pnd-bbbbbbbbbbbbbbbbbbbbbbbb", binding_hash="11" * 32)])
    [mismatch] = _inbox(api, org)
    assert mismatch["binding_matches"] is False
    r = _approve(api, org, "first", mismatch)
    assert r.status_code == 409 and r.json()["error"]["code"] == "binding_mismatch"
    # pendência mais velha que a validade da regra (600 s)
    old_at = int(time.time()) - 700
    _calls(gw, org, [_call_row(org, pending_id="pnd-cccccccccccccccccccccccc", at=old_at)])
    assert all(i["pending_id"] != "pnd-cccccccccccccccccccccccc" for i in _inbox(api, org))
    stale = {**mismatch, "pending_id": "pnd-cccccccccccccccccccccccc"}
    row = _call_row(org, pending_id="pnd-cccccccccccccccccccccccc")
    stale["binding_hash"] = row["binding_hash"]
    r = _approve(api, org, "first", stale)
    assert r.status_code == 409 and r.json()["error"]["code"] == "pending_expired"
    # revisão que a plataforma não conhece: dois operadores, por precaução
    _calls(gw, org, [_call_row(org, pending_id="pnd-dddddddddddddddddddddddd", policy_rev="outra-rev")])
    unknown = next(i for i in _inbox(api, org) if i["pending_id"] == "pnd-dddddddddddddddddddddddd")
    assert unknown["requirements"]["rule_known"] is False and unknown["requirements"]["four_eyes"] is True
    # a identidade da ferramenta mudou depois da retenção: o broker invalidou a pendência, que sai da caixa
    pnd_f = "pnd-ffffffffffffffffffffffff"
    _calls(gw, org, [_call_row(org, pending_id=pnd_f, server="docs", tool="publish", seq=10)])
    invalid = next(i for i in _inbox(api, org) if i["pending_id"] == pnd_f)
    _calls(
        gw,
        org,
        [
            _call_row(
                org,
                pending_id="",
                server="docs",
                tool="publish",
                seq=11,
                decision="deny",
                effective="invalidated",
                reason="tool_identity_changed",
                forward_state="invalidated",
            )
        ],
    )
    assert all(i["pending_id"] != pnd_f for i in _inbox(api, org))
    r = _approve(api, org, "first", invalid)
    assert r.status_code == 409 and r.json()["error"]["code"] == "pending_invalidated"
    calls = api.get("/api/ai/governance/calls?forward_state=invalidated", headers=auth(org["analyst"])).json()
    assert [c["reason"] for c in calls["items"]] == ["tool_identity_changed"]
    # pendência inexistente
    r = _approve(api, org, "first", {**unknown, "pending_id": "pnd-nao-existe"})
    assert r.status_code == 404
    # host que não anuncia a governança: nada é oferecido
    old_pending = {**unknown, "device_id": org["old"]["device_id"]}
    r = _approve(api, org, "first", old_pending)
    assert r.status_code == 409 and r.json()["error"]["code"] == "ai_approval_agent_too_old"


def test_rule_without_four_eyes_issues_with_one_operator_and_generic_endpoint_refuses(api, gw, org):
    assert _save(api, org).status_code == 201
    _calls(
        gw,
        org,
        [
            _call_row(
                org,
                pending_id="pnd-eeeeeeeeeeeeeeeeeeeeeeee",
                channel="hook",
                server="builtin",
                tool="Bash",
                rule_id="h-bash",
                action="execute",
                server_version="",
                tool_identity="",
                resource_hash="",
            )
        ],
    )
    [pending] = _inbox(api, org)
    assert pending["requirements"] == {"ttl_s": 900, "four_eyes": False, "rule_known": True, "note": None}
    assert pending["note_required"] is False
    assert pending["binding"]["toolIdentity"] is None and pending["binding"]["serverVersion"] is None
    r = _approve(api, org, "first", pending)
    assert r.status_code == 200 and r.json()["state"] == "sending"
    action = _action(r.json()["action"]["id"])
    assert action.payload["fourEyes"] is False and action.approved_by is None
    # o endpoint genérico de ações não emite os kinds da governança
    url = f"/api/devices/{org['device']['device_id']}/actions"
    for kind, payload in (
        ("AiToolApproval", action.payload),
        ("AiGatewayLock", {"lockId": "l", "op": "lock", "scope": "host"}),
    ):
        r = api.post(
            url,
            json={"app_id": "CORE", "kind": kind, "payload": payload, "reason": "teste"},
            headers=auth(org["first"]),
        )
        assert r.status_code == 400 and r.json()["error"]["code"] == "use_ai_governance"


# ----------------------------------------------------------------------------- trava


def test_lock_with_one_operator_unlock_with_two_and_receipt(api, gw, org):
    body = {
        "device_id": org["device"]["device_id"],
        "scope": "ai_instance",
        "target": INSTANCE,
        "order_id": "ord-2026-0042",
        "reason": "exfiltração suspeita",
    }
    assert api.post("/api/ai/governance/locks", json=body, headers=auth(org["analyst"])).status_code == 403
    r = api.post("/api/ai/governance/locks", json={**body, "target": "1a2b"}, headers=auth(org["first"]))
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_target"
    r = api.post(
        "/api/ai/governance/locks", json={**body, "device_id": org["old"]["device_id"]}, headers=auth(org["first"])
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "ai_lock_agent_too_old"
    created = api.post("/api/ai/governance/locks", json=body, headers=auth(org["first"]))
    assert created.status_code == 201, created.text
    lock = created.json()
    assert lock["state"] == "locking" and lock["lock_id"].startswith("lck-")
    action = _action(lock["lock_action"]["id"])
    assert action.payload == {
        "lockId": lock["lock_id"],
        "op": "lock",
        "scope": "ai_instance",
        "instance": INSTANCE,
        "orderId": "ord-2026-0042",
        "reason": "exfiltração suspeita",
        "operator": org["ana"],
    }
    assert action.approved_by is None
    # o mesmo pedido devolve a mesma trava
    again = api.post("/api/ai/governance/locks", json=body, headers=auth(org["second"]))
    assert again.status_code == 200 and again.json()["id"] == lock["id"]
    receipt = {
        "lockId": lock["lock_id"],
        "op": "lock",
        "scope": "ai_instance",
        "target": INSTANCE,
        "applied": True,
        "activeLocks": 1,
        "invalidatedApprovals": 2,
        "refusedPending": 1,
        "inFlightUnknown": ["cal-91c2"],
        "probe": {"decision": "deny", "reason": "locked", "forwarded": False},
        "at": 1766400000,
    }
    _result(gw, org, str(action.id), receipt)
    view = api.get(f"/api/ai/governance/locks/{lock['id']}", headers=auth(org["analyst"])).json()
    assert view["state"] == "active" and view["can_request_unlock"] is True
    rec = view["lock_action"]["receipt"]
    assert rec["probe"] == {"decision": "deny", "reason": "locked", "forwarded": False}
    assert (rec["invalidated_approvals"], rec["refused_pending"], rec["in_flight_unknown"]) == (2, 1, ["cal-91c2"])
    # liberar: um pede, outro confirma
    url = f"/api/ai/governance/locks/{lock['id']}"
    assert api.post(f"{url}/unlock-approve", headers=auth(org["second"])).json()["error"]["code"] == "invalid_state"
    req = api.post(f"{url}/unlock-request", json={"reason": "falso positivo confirmado"}, headers=auth(org["first"]))
    assert req.status_code == 200 and req.json()["state"] == "unlock_requested"
    r = api.post(f"{url}/unlock-approve", headers=auth(org["first"]))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    r = api.post(f"{url}/unlock-approve", headers=auth(org["second"]))
    assert r.status_code == 200 and r.json()["state"] == "unlocking"
    unlock = _action(r.json()["unlock"]["action"]["id"])
    assert unlock.payload["op"] == "unlock" and unlock.payload["lockId"] == lock["lock_id"]
    assert unlock.requested_by != unlock.approved_by and unlock.approved_by is not None
    _result(gw, org, str(unlock.id), {**receipt, "op": "unlock", "applied": True, "activeLocks": 0})
    assert api.get(url, headers=auth(org["analyst"])).json()["state"] == "released"
    # um host sem travas vivas aceita uma nova; a trava não aplicada é falha (nunca "aplicada")
    host = api.post(
        "/api/ai/governance/locks",
        json={"device_id": org["device"]["device_id"], "scope": "host", "reason": "contenção do host"},
        headers=auth(org["first"]),
    ).json()
    _result(gw, org, host["lock_action"]["id"], {"lockId": host["lock_id"], "op": "lock", "applied": False})
    assert (
        api.get(f"/api/ai/governance/locks/{host['id']}", headers=auth(org["analyst"])).json()["state"] == "lock_failed"
    )
    listed = api.get("/api/ai/governance/locks", headers=auth(org["analyst"])).json()
    assert listed["total"] == 2


# ----------------------------------------------------------------------------- registro e cobertura


def test_calls_show_the_last_state_including_unknown_and_coverage_never_counts_blocks(api, gw, org, monkeypatch):
    rows = [
        _call_row(
            org,
            call_id="cal-allow",
            pending_id="",
            decision="allow",
            effective="allow",
            forward_state="forwarded",
            seq=1,
        ),
        _call_row(
            org,
            call_id="cal-allow",
            pending_id="",
            decision="allow",
            effective="allow",
            forward_state="unknown",
            result="unknown",
            seq=2,
        ),
        _call_row(
            org,
            call_id="cal-deny",
            pending_id="",
            decision="deny",
            effective="deny",
            reason="unknown_default",
            forward_state="refused",
            rule_id="",
            seq=3,
        ),
        _call_row(
            org,
            call_id="cal-audit",
            pending_id="",
            decision="deny",
            effective="would_deny",
            forward_state="audited",
            seq=4,
            unknown_fields='["resource"]',  # vetor JSON, como o agente
        ),
        _call_row(
            org,
            call_id="cal-hook",
            pending_id="",
            channel="hook",
            decision="allow",
            effective="allow",
            forward_state="released",
            result="not_observed",
            seq=5,
            contingency="1",
        ),
    ]
    _calls(gw, org, rows)
    got = api.get("/api/ai/governance/calls", headers=auth(org["analyst"])).json()
    by_id = {c["call_id"]: c for c in got["items"]}
    assert set(by_id) == {"cal-allow", "cal-deny", "cal-audit", "cal-hook"}
    assert by_id["cal-allow"]["forward_state"] == "unknown" and by_id["cal-allow"]["states"] == ["forwarded", "unknown"]
    assert by_id["cal-audit"]["effective"] == "would_deny" and by_id["cal-audit"]["unknown_fields"] == ["resource"]
    assert by_id["cal-hook"]["contingency"] is True and by_id["cal-hook"]["result"] == "not_observed"
    assert got["counts"]["forward_state"]["unknown"] == 1 and by_id["cal-deny"]["hostname"] == "estacao-ia-01"
    only = api.get("/api/ai/governance/calls?effective=deny", headers=auth(org["analyst"])).json()
    assert [c["call_id"] for c in only["items"]] == ["cal-deny"]

    now = int(time.time())

    def mcp(name: str, client: str, path: str, route: str, server_id: str = "", observed: str = "0") -> dict[str, str]:
        return {
            "_op": "added",
            "kind": "mcp_server",
            "client": client,
            "name": name,
            "transport": "stdio",
            "scope": "user",
            "config_path": path,
            "uid": "1000",
            "user": "ana",
            "route": route,
            "server_id": server_id,
            "observed": observed,
        }

    cov = [
        mcp("github", "claude_code", "/home/ana/.claude.json", "mediated", "github", observed="1"),
        mcp("github", "codex", "/home/ana/.codex/config.toml", "unmediated"),
        mcp("docs", "claude_code", "/srv/x/.mcp.json", "mediated", "docs"),
        {
            "_op": "added",
            "kind": "client_hook",
            "client": "claude_code",
            "scope": "system",
            "route": "hook_managed",
            "observed": "0",
        },
        {
            "_op": "added",
            "kind": "client_hook",
            "client": "codex",
            "scope": "system",
            "route": "hook_absent",
            "observed": "0",
        },
        mcp("velho", "codex", "/home/ana/.codex/config.toml", "unmediated"),
    ]
    _post(gw, org["device"], [ar.item("inv_ai_governance_coverage", c, now) for c in cov], next(org["batch"]))
    gone = {**mcp("velho", "codex", "/home/ana/.codex/config.toml", "unmediated"), "_op": "removed"}
    _post(gw, org["device"], [ar.item("inv_ai_governance_coverage", gone, now + 1)], next(org["batch"]))
    got = api.get("/api/ai/governance/coverage", headers=auth(org["analyst"])).json()
    assert got["totals"] == {
        "mediated": 2,
        "unmediated": 1,
        "observed": 1,
        "hook_managed": 1,
        "hook_absent": 1,
        "bypass_mode": 0,
        "hook_removed": 0,
        "drift": 0,
    }
    github = [i for i in got["items"] if i["name"] == "github"]
    assert {(i["client"], i["route"], i["observed"]) for i in github} == {
        ("claude_code", "mediated", True),
        ("codex", "unmediated", False),
    }
    assert "blocked" not in json.dumps(got) and got["hosts"][0]["hostname"] == "estacao-ia-01"
    hosts = api.get("/api/ai/governance/hosts", headers=auth(org["analyst"])).json()["items"]
    caps = {h["hostname"]: (h["approval"]["supported"], h["lock"]["supported"]) for h in hosts}
    assert caps == {"estacao-ia-01": (True, True), "estacao-antiga-02": (False, False)}

    # data lake fora do ar: as leituras dizem available: false
    def down(*_a, **_k):
        raise ApiError(503, "datalake_unavailable", "x")

    monkeypatch.setattr(ai_governance, "_lake", down)
    for url in ("/api/ai/governance/calls", "/api/ai/governance/coverage", "/api/ai/governance/approvals/pending"):
        assert api.get(url, headers=auth(org["analyst"])).json()["available"] is False


def test_a_saturated_log_counts_every_call_it_stands_for(api, gw, org):
    """O registro cheio junta chamadas numa linha (``agregado:<n>``): a contagem de negadas soma n, sem pendência."""
    agg = {"server": "*", "tool": "*", "client": "-", "pending_id": "", "contingency": "1", "decision": "deny",
           "effective": "deny", "forward_state": "refused"}  # fmt: skip
    one = {**agg, "contingency": "0", "server": "github", "tool": "delete_branch", "client": "codex"}
    rows = [_call_row(org, seq=1, **{**agg, "result": "agregado:41"}), _call_row(org, seq=2, **one)]
    # fora da contingência o texto do resultado não multiplica nada
    rows.append(_call_row(org, seq=3, **{**one, "result": "agregado:9000"}))
    _calls(gw, org, rows)
    got = api.get("/api/ai/governance/calls", headers=auth(org["analyst"])).json()
    assert got["total"] == 3 and got["counts"]["effective"] == {"deny": 3}
    assert got["calls_by_effective"] == {"deny": 43}
    assert sorted(i["represents"] for i in got["items"]) == [1, 1, 41]
    assert _inbox(api, org) == []


def test_the_first_run_after_an_agent_restart_replaces_the_coverage(api, gw, org):
    """O pacote é diferencial, mas a primeira execução (instalação e todo reinício do agente) emite o estado inteiro com
    ``_op = snapshot``: ele é o estado, não um marcador."""

    def row(name: str, route: str, op: str) -> dict[str, str]:
        return {"_op": op, "kind": "mcp_server", "client": "codex", "name": name, "route": route, "uid": "1000"}

    def post(at: int, *rows: dict[str, str]) -> dict[str, Any]:
        _post(gw, org["device"], [ar.item("inv_ai_governance_coverage", c, at) for c in rows], next(org["batch"]))
        got = api.get("/api/ai/governance/coverage", headers=auth(org["analyst"])).json()
        return {i["name"]: i["route"] for i in got["items"]}

    now = int(time.time()) - 60
    assert post(now, row("github", "mediated", "snapshot"), row("docs", "unmediated", "snapshot")) == {
        "github": "mediated",
        "docs": "unmediated",
    }
    assert set(post(now + 10, row("jira", "unmediated", "added"))) == {"github", "docs", "jira"}
    # depois do reinício, o que não veio no estado inteiro não existe mais
    assert post(now + 20, row("docs", "mediated", "snapshot")) == {"docs": "mediated"}


def test_receipts_are_typed_and_bounded():
    s = gp.receipt_summary(
        "AiToolApproval",
        json.dumps(
            {
                "approvalId": "apv-1",
                "pendingId": "pnd-1",
                "accepted": False,
                "reason": "params_changed",
                "pendingFound": True,
            }
        ),
    )
    assert s == {
        "approval_id": "apv-1",
        "pending_id": "pnd-1",
        "accepted": False,
        "reason": "params_changed",
        "pending_found": True,
    }
    assert gp.receipt_summary("AiToolApproval", "{}") is None and gp.receipt_summary("AiToolApproval", "x") is None
    lock = gp.receipt_summary(
        "AiGatewayLock",
        json.dumps({"applied": True, "inFlightUnknown": ["a b", "cal-1"] * 40, "probe": "x", "activeLocks": -1}),
    )
    assert lock["in_flight_unknown"] == ["cal-1"] * 32 and lock["in_flight_unknown_total"] == 80
    assert lock["active_locks"] is None and lock["probe"]["decision"] is None
    assert gp.receipt_summary("KillProcess", "{}") is None


def test_the_approval_model_rejects_a_forged_binding():
    with session_scope() as db:
        assert db.execute(select(AiToolApproval).limit(0)).all() == []
    from openedr.actions import validate_payload

    binding = {k: None for k in gp.BINDING_KEYS} | {
        "org": "o",
        "device": "d",
        "channel": "hook",
        "client": "c",
        "server": "s",
        "tool": "t",
        "paramsHash": "ab" * 32,
    }
    good = {
        "approvalId": "apv-1",
        "pendingId": "pnd-1",
        "verdict": "approve",
        "binding": binding,
        "bindingHash": gp.binding_hash(binding),
        "expiresAt": int(time.time()) + 60,
        "fourEyes": False,
        "approvers": ["ana.silva"],
    }
    validate_payload("CORE", "AiToolApproval", good, internal=True)
    for bad in (
        {**good, "bindingHash": "00" * 32},
        {**good, "binding": {**binding, "extra": None}},
        {**good, "fourEyes": True},
        {**good, "approvers": ["a", "a"]},
        {**good, "approvers": []},
        {**good, "extra": 1},
    ):
        with pytest.raises(ApiError):
            validate_payload("CORE", "AiToolApproval", bad, internal=True)
    for bad in (
        {"lockId": "l", "op": "lock", "scope": "ai_instance"},
        {"lockId": "l", "op": "lock", "scope": "host", "session": SESSION},
        {"lockId": "l", "op": "lock", "scope": "ai_session", "session": "gw:1"},
        {"lockId": "l", "op": "lock", "scope": "host", "reason": "a\x07b"},
    ):
        with pytest.raises(ApiError):
            validate_payload("CORE", "AiGatewayLock", bad, internal=True)
    assert utc_now() - timedelta(seconds=1) < utc_now()


# ----------------------------------------------------------------------------- migração 0080


@pytest.fixture
def scratch():
    import os

    from sqlalchemy import create_engine, text

    from openedr.settings import get_settings
    from tests.conftest import _OWNER_URL

    base, name = _OWNER_URL.rsplit("/", 1)
    db_name = f"{name}_mig0080"
    admin = create_engine(_OWNER_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    previous = os.environ["OPENEDR_DATABASE_URL"]
    os.environ["OPENEDR_DATABASE_URL"] = f"{base}/{db_name}"
    get_settings.cache_clear()
    try:
        yield f"{base}/{db_name}"
    finally:
        os.environ["OPENEDR_DATABASE_URL"] = previous
        get_settings.cache_clear()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin.dispose()


def test_migration_0080_up_and_down(scratch):
    from alembic import command
    from sqlalchemy import create_engine, text

    from openedr.cli import _alembic

    tables = ("ai_governance_policy", "ai_tool_approval", "ai_gateway_lock")
    cfg = _alembic()
    command.upgrade(cfg, "0080")
    engine = create_engine(scratch)
    try:
        with engine.connect() as c:
            for table in tables:
                assert c.execute(text(f"SELECT to_regclass('{table}')")).scalar() == table
                grants = {
                    r[0]
                    for r in c.execute(
                        text(
                            "SELECT privilege_type FROM information_schema.role_table_grants "
                            "WHERE table_name=:t AND grantee='openedr_app'"
                        ),
                        {"t": table},
                    )
                }
                assert {"SELECT", "INSERT", "UPDATE"} <= grants, table
        command.downgrade(cfg, "0079")
        with engine.connect() as c:
            for table in tables:
                assert c.execute(text(f"SELECT to_regclass('{table}')")).scalar() is None
        command.upgrade(cfg, "0080")
    finally:
        engine.dispose()
