"""Resposta coordenada de IA (governança de IA, fase 3C): a ordem central e as camadas.

Contrato ``docs/features/resposta-coordenada-ia.md`` e plano do agente §12.1 (AI Kill Switch) e §14 (meta p95 ≤ 5 s
da ordem ao efeito confirmado). O caminho simulado: o recibo do agente pelo feed do gateway (como o agente real) e o
provedor de identidade simulado no nível HTTP (``ai_identity/simulated.py``). Tudo fictício.
"""

import json
import os
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import ai_response
from openedr.ai_identity import simulated
from openedr.db import session_scope
from openedr.models import (
    Action,
    AiConnector,
    AiContainmentOrder,
    AiGatewayLock,
    AiGrant,
    AiPrincipal,
    AiResponseLayer,
    AiResponseOrder,
    AuditEvent,
    Device,
)
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_governance import DETECTION, INSTANCE, ROOT_EXE, _observation, _plan_data

FULL = {
    "appControlPolicyVersions": "1,2",
    "behaviorRulesAbi": "3",
    "aiInstanceContainment": "1",
    "aiGovernance": "1",
    "aiGatewayLock": "1",
}
LATENCY_FILE = os.environ.get("OPENEDR_AI_RESPONSE_LATENCY_FILE")


# ============================================================================= unidades


def test_global_is_confirmed_only_with_every_required_layer():
    g = ai_response.global_state
    assert g(["confirmed", "confirmed", "confirmed"]) == "confirmed"
    assert g(["confirmed", "confirmed", "pending"]) == "partial"  # o host offline não vira confirmado
    assert g(["confirmed", "pending"]) == "partial"
    assert g(["pending", "pending"]) == "pending"
    assert g(["not_started", "pending"]) == "pending"
    assert g(["expired", "expired"]) == "expired"
    assert g(["failed", "expired"]) == "failed"
    assert g(["partial", "failed"]) == "partial"
    assert g([]) == "failed"


def test_residual_validity_and_what_stays_possible():
    from openedr.ai_identity import response as idr

    assert idr.residual_validity("disable_identity", cae=True) == "PT90M"  # desabilitar é evento de revogação
    assert idr.residual_validity("revoke_delegated_grant", cae=True) == "PT24H"  # CAE sem evento: até 24 h
    assert idr.residual_validity("remove_app_role_assignment", cae=False) == "PT90M"
    text = idr.still_possible("revoke_delegated_grant", "PT90M", ["Mail.Read"], ["Atendimento (fictício)"])
    assert "90 min" in text[0] and "Mail.Read" in text[1] and "Atendimento" in text[2]


def test_simulated_provider_accepts_writes_and_rereads_the_effect():
    import httpx

    now = utc_now()
    d = simulated.dataset(now)
    http = httpx.Client(transport=simulated.transport(d))
    token = {"Authorization": "Bearer token-simulado-sem-valor"}
    sp = f"https://graph.microsoft.com/v1.0/servicePrincipals/{simulated.SP_EXCESSIVE}"
    r = http.patch(sp, json={"accountEnabled": False}, headers=token)
    assert r.status_code == 204 and r.headers["request-id"].startswith("sim-")
    assert http.get(sp, headers=token).json()["accountEnabled"] is False
    # o efeito aceito volta da plataforma num conjunto novo; "lagged" não o mostra antes de um dia
    effect = {"op": "disable", "principal": simulated.SP_EXCESSIVE, "at": now.isoformat()}
    assert simulated.dataset(now, effects=[effect]).principals[simulated.SP_EXCESSIVE]["accountEnabled"] is False
    lagged = simulated.dataset(now, response_scenario="lagged", effects=[effect])
    assert lagged.principals[simulated.SP_EXCESSIVE]["accountEnabled"] is True
    forbidden = httpx.Client(transport=simulated.transport(simulated.dataset(now, response_scenario="forbidden")))
    assert forbidden.patch(sp, json={"accountEnabled": False}, headers=token).status_code == 403
    # o cliente de leitura continua só lendo
    from openedr.ai_identity import http as ph

    with pytest.raises(RuntimeError):
        ph.ProviderClient(http, None)._send("PATCH", sp)


# ============================================================================= plataforma


@pytest.fixture
def response_on(monkeypatch):
    monkeypatch.setenv("OPENEDR_AI_IDENTITY_RESPONSE_ENABLED", "true")
    get_settings.cache_clear()
    yield
    monkeypatch.delenv("OPENEDR_AI_IDENTITY_RESPONSE_ENABLED", raising=False)
    get_settings.cache_clear()


def _snapshot(device_id: str, policy: dict[str, str]) -> None:
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(device_id))
            .values(status_snapshot={"policy": policy}, os="linux")
        )


def _post(gw, org, items: list[dict[str, Any]], device: dict[str, Any] | None = None) -> None:
    device = device or org["device"]
    body, headers = feed_request(device, items, batch_id=next(org["batch"]))
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _connector(api, org, kind: str = "entra_id", **config: Any) -> dict[str, Any]:
    r = api.post(
        "/api/ai/connectors",
        json={
            "kind": kind,
            "name": f"{kind}-{uuid.uuid4().hex[:6]}",
            "mode": "simulated",
            "config": {**simulated.config(kind), **config},
        },
        headers=auth(org["admin"]),
    )
    assert r.status_code == 201, r.text
    s = api.post(f"/api/ai/connectors/{r.json()['id']}/sync", headers=auth(org["admin"]))
    assert s.status_code == 200, s.text
    return r.json()


def _principal_id(org, connector_id: str, external_id: str) -> str:
    with session_scope() as db:
        return str(
            db.execute(
                select(AiPrincipal.id).where(
                    AiPrincipal.connector_id == uuid.UUID(connector_id), AiPrincipal.external_id == external_id
                )
            ).scalar_one()
        )


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-ia-3c")
    _snapshot(device["device_id"], FULL)
    o: dict[str, Any] = {
        "tenant": tenant,
        "device": device,
        "batch": iter(range(1, 10_000)),
        "admin": login(api, make_user(tenant, "admin")[1]),
        "first": login(api, make_user(tenant, "responder")[1]),
        "second": login(api, make_user(tenant, "responder")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }
    _post(gw, o, [_observation("b-1-1")])
    entra = _connector(api, o)
    o["entra"] = entra["id"]
    o["sp"] = _principal_id(o, entra["id"], simulated.SP_EXCESSIVE)
    return o


def _body(org, *, order_id: str | None = None, gateway: Any = True, endpoint: bool = True, identity: Any = True):
    layers: dict[str, Any] = {"endpoint": endpoint}
    if gateway:
        layers["gateway"] = gateway if isinstance(gateway, dict) else {"scope": "ai_instance"}
    if identity:
        layers["identity"] = (
            identity if isinstance(identity, dict) else {"principal_id": org["sp"], "action": "disable_identity"}
        )
    body = {
        "order_id": order_id or ai_response.new_order_id(),
        "source": {"device_id": org["device"]["device_id"], "detection_id": DETECTION},
        "reason": "IR-2026-077 agente exfiltrando dados (fictício)",
        "layers": layers,
    }
    if not gateway and not endpoint:
        body["source"] = {"principal_id": org["sp"]}
    return body


def _prepare(api, org, body: dict[str, Any], who: str = "first"):
    return api.post("/api/ai/response-orders", json=body, headers=auth(org[who]))


def _get(api, org, oid: str, who: str = "analyst") -> dict[str, Any]:
    r = api.get(f"/api/ai/response-orders/{oid}", headers=auth(org[who]))
    assert r.status_code == 200, r.text
    return r.json()


def _layer(view: dict[str, Any], name: str) -> dict[str, Any]:
    return next(ly for ly in view["layers"] if ly["layer"] == name)


def _result(gw, org, action_id: str, status: str, data: dict[str, Any] | None, device=None) -> None:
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
    _post(gw, org, [ar.item("action_result", row)], device)


def _containment(view: dict[str, Any]) -> AiContainmentOrder:
    cid = _layer(view, "endpoint")["links"]["containment_id"]
    with session_scope() as db:
        c = db.get(AiContainmentOrder, uuid.UUID(cid))
        db.expunge(c)
        return c


def _plan(gw, org, view: dict[str, Any]) -> None:
    c = _containment(view)
    _result(gw, org, str(c.plan_action_id), "success", _plan_data(str(c.id)))


def _execute(api, org, oid: str, who: str = "first") -> dict[str, Any]:
    """Executa e relê: a camada de identidade corre depois da resposta (em paralelo às ações do agente)."""
    r = api.post(f"/api/ai/response-orders/{oid}/execute", headers=auth(org[who]))
    assert r.status_code == 200, r.text
    assert _layer_or_none(r.json(), "identity") is None or _layer(r.json(), "identity")["state"] in (
        "pending",
        "confirmed",
        "failed",
    )
    return _get(api, org, oid, who)


def _approve(api, org, oid: str, who: str = "second", **over: Any):
    view = _get(api, org, oid)
    body = {"revision": view["revision"], "digest": view["digest"], **over}
    return api.post(f"/api/ai/response-orders/{oid}/approve", json=body, headers=auth(org[who]))


def _ready(api, gw, org, **kw: Any) -> dict[str, Any]:
    r = _prepare(api, org, _body(org, **kw))
    assert r.status_code == 201, r.text
    view = r.json()
    if _layer_or_none(view, "endpoint"):
        _plan(gw, org, view)
    return _get(api, org, view["id"])


def _layer_or_none(view: dict[str, Any], name: str) -> dict[str, Any] | None:
    return next((ly for ly in view["layers"] if ly["layer"] == name and ly["required"]), None)


def _lock_receipt(lock_id: str, op: str = "lock", applied: bool = True, probe: dict | None = None) -> dict[str, Any]:
    return {
        "lockId": lock_id,
        "op": op,
        "scope": "ai_instance",
        "target": INSTANCE,
        "applied": applied,
        "activeLocks": 1 if op == "lock" else 0,
        "invalidatedApprovals": 1,
        "refusedPending": 0,
        "inFlightUnknown": ["cal-ficticia"],
        "probe": probe or {"decision": "deny", "reason": "locked", "forwarded": False},
        "at": int(time.time()),
    }


def _lock_of(view: dict[str, Any]) -> AiGatewayLock:
    lid = _layer(view, "gateway")["links"]["lock_id"]
    with session_scope() as db:
        lock = db.get(AiGatewayLock, uuid.UUID(lid))
        db.expunge(lock)
        return lock


def _action(action_id: uuid.UUID | str) -> Action:
    with session_scope() as db:
        a = db.get(Action, uuid.UUID(str(action_id)))
        db.expunge(a)
        return a


def _confirm_agent_layers(gw, org, view: dict[str, Any]) -> None:
    lock = _lock_of(view)
    _result(gw, org, str(lock.lock_action_id), "success", _lock_receipt(lock.lock_id))
    c = _containment(view)
    data = _plan_data(str(c.id), dry_run=False, confirmed=(True, True))
    _result(gw, org, str(c.exec_action_id), "success", data)


def _audit(order_pk: str) -> list[str]:
    with session_scope() as db:
        return [
            e.action
            for e in db.execute(
                select(AuditEvent).where(AuditEvent.target_id == order_pk).order_by(AuditEvent.id)
            ).scalars()
        ]


def test_three_layers_end_to_end_global_only_with_all_and_latency(api, gw, org, response_on):
    body = _body(org)
    created = _prepare(api, org, body)
    assert created.status_code == 201, created.text
    view = created.json()
    assert view["state"] == "preparing" and view["created"] is True and view["kind"] == "contain"
    assert view["required_layers"] == ["gateway", "endpoint", "identity"]
    assert view["order_id"] == body["order_id"] and view["sequence"] >= 1 and view["revision"] == 1
    gwl, idl = _layer(view, "gateway"), _layer(view, "identity")
    assert gwl["preview"]["scope"] == "ai_instance" and gwl["preview"]["target"] == INSTANCE
    assert idl["preview"]["principal"]["dedicated"] is True and idl["preview"]["residual_validity"] == "PT90M"
    assert view["evidence"]["detection"]["instance"] == INSTANCE and view["evidence"]["identity"]["principal"]
    assert any("terminal humano" in u["text"] for u in view["untouched"])
    # a repetição idêntica devolve a mesma ordem; mudar o conteúdo é recusado
    again = _prepare(api, org, body, who="second")
    assert again.status_code == 200 and again.json()["id"] == view["id"] and again.json()["created"] is False
    changed = _prepare(api, org, {**body, "reason": "outro motivo qualquer"})
    assert changed.status_code == 409 and changed.json()["error"]["code"] == "order_changed"
    # autorizar antes do plano do endpoint: ainda simulando
    r = api.post(
        f"/api/ai/response-orders/{view['id']}/approve",
        json={"revision": 1, "digest": "0" * 64},
        headers=auth(org["second"]),
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "layer_not_ready"
    _plan(gw, org, view)
    view = _get(api, org, view["id"])
    assert view["state"] == "awaiting_approval" and len(view["digest"]) == 64
    assert _layer(view, "endpoint")["preview"]["ready"] is True
    # quatro olhos: quem pediu não autoriza; o analista não autoriza; outro resumo ou outra revisão: recusa
    assert view["permissions"]["approve"] is False and view["permissions"]["approve_blocker"] == "role"
    r = _approve(api, org, view["id"], who="first")
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    assert _approve(api, org, view["id"], who="analyst").status_code == 403
    r = _approve(api, org, view["id"], digest="f" * 64)
    assert r.status_code == 409 and r.json()["error"]["code"] == "order_changed"
    r = _approve(api, org, view["id"], revision=2)
    assert r.status_code == 409 and r.json()["error"]["code"] == "order_changed"
    r = _approve(api, org, view["id"])
    assert r.status_code == 200 and r.json()["state"] == "approved", r.text
    approved = r.json()
    assert approved["approval"]["signature_valid"] is True
    # a contenção da 2B foi autorizada pelo mesmo aprovador (sem fluxo duplicado)
    c = _containment(approved)
    assert c.approved_by is not None and c.expect_exe == ROOT_EXE

    started = time.monotonic()
    r = api.post(f"/api/ai/response-orders/{view['id']}/execute", headers=auth(org["first"]))
    assert r.status_code == 200, r.text
    # a resposta sai antes da identidade: ela corre depois do commit, em paralelo às ações do agente
    assert _layer(r.json(), "identity")["state"] == "pending"
    view = _get(api, org, view["id"])
    # as três camadas saíram na mesma execução; a identidade já está confirmada pela releitura
    lock = _lock_of(view)
    lock_action = _action(lock.lock_action_id)
    assert lock_action.payload["orderId"] == view["order_id"] and lock_action.payload["instance"] == INSTANCE
    assert lock_action.approved_by is not None and lock_action.approved_by != lock_action.requested_by
    kill = _action(_containment(view).exec_action_id)
    assert "dryRun" not in kill.payload and kill.payload["expectExe"] == ROOT_EXE
    assert kill.approved_by == lock_action.approved_by
    ident = _layer(view, "identity")
    assert ident["state"] == "confirmed", ident
    assert ident["receipt"]["confirmed_by"] == "releitura: accountEnabled=false"
    assert ident["receipt"]["provider_request_id"].startswith("sim-")
    assert ident["receipt"]["residual_validity"] == "PT90M" and ident["receipt"]["still_possible"]
    # o global ainda não: gateway e endpoint sem recibo
    assert (_layer(view, "gateway")["state"], _layer(view, "endpoint")["state"]) == ("pending", "pending")
    assert view["state"] == "partial"
    # um clique repetido não executa de novo
    again = api.post(f"/api/ai/response-orders/{view['id']}/execute", headers=auth(org["second"]))
    assert again.status_code == 200 and _lock_of(again.json()).lock_action_id == lock.lock_action_id
    # o recibo do gateway (probe recusada antes do destino) e depois o do endpoint
    _result(gw, org, str(lock.lock_action_id), "success", _lock_receipt(lock.lock_id))
    view = _get(api, org, view["id"])
    assert _layer(view, "gateway")["state"] == "confirmed" and view["state"] == "partial"
    assert _layer(view, "gateway")["receipt"]["in_flight_unknown"] == ["cal-ficticia"]
    c = _containment(view)
    _result(gw, org, str(c.exec_action_id), "success", _plan_data(str(c.id), dry_run=False, confirmed=(True, True)))
    view = _get(api, org, view["id"])
    elapsed_ms = int((time.monotonic() - started) * 1000)
    assert view["state"] == "confirmed" and all(ly["state"] == "confirmed" for ly in view["layers"])
    # latência da ordem ao efeito confirmado no caminho simulado (meta p95 ≤ 5 s, §14)
    lat = {ly["layer"]: ly["latency_ms"] for ly in view["layers"]}
    assert all(v is not None and 0 <= v <= ai_response.TARGET_MS for v in lat.values()), lat
    assert view["latency"]["order_to_effect_ms"] == max(lat.values()) <= elapsed_ms + 1000
    m = api.get("/api/ai/response-orders/metrics", headers=auth(org["analyst"])).json()
    assert m["order_to_effect"]["n"] == 1 and m["order_to_effect"]["within_target"] is True
    assert m["layers"]["identity"]["n"] == 1 and m["layers"]["gateway"]["p95_ms"] == lat["gateway"]
    from openedr.metrics import REGISTRY

    assert REGISTRY.get_sample_value("openedr_ai_response_effect_seconds_count", {"layer": "gateway"}) >= 1
    if LATENCY_FILE:
        with open(LATENCY_FILE, "a") as fh:
            fh.write(json.dumps({"test": "three_layers", "layers_ms": lat, "wall_ms": elapsed_ms}) + "\n")
    assert _audit(view["id"]) == ["ai_response.prepare", "ai_response.approve", "ai_response.execute"]


def test_latency_over_twenty_simulated_orders_p95_within_target(api, gw, org, response_on):
    """20 ordens no caminho simulado (agente pelo feed, provedor simulado): p50/p95/p99 por camada e da ordem."""
    walls = []
    for i in range(20):
        _post(
            gw, org, [_observation(f"b-9-{100 + i}", detection_id=f"bhv-{i:016x}", instance=f"1a2b3c4d:{5000 + i}:1")]
        )
        body = _body(org, identity=False)
        body["source"]["detection_id"] = f"bhv-{i:016x}"
        view = _prepare(api, org, body).json()
        c = _containment(view)
        data = _plan_data(str(c.id))
        for p in data["processes"]:
            p["pid"] = 5000 + i if p["pid"] == 4242 else p["pid"]
            p["startTime"] = 1 if p["pid"] == 5000 + i else p["startTime"]
        data["instance"] = f"1a2b3c4d:{5000 + i}:1"
        _result(gw, org, str(c.plan_action_id), "success", data)
        assert _approve(api, org, view["id"]).status_code == 200
        t0 = time.monotonic()
        view = _execute(api, org, view["id"])
        lock = _lock_of(view)
        rec = _lock_receipt(lock.lock_id)
        rec["target"] = data["instance"]
        _result(gw, org, str(lock.lock_action_id), "success", rec)
        c = _containment(view)
        done = {**data, "dryRun": False, "executed": True, "confirmed": len(data["processes"])}
        done["processes"] = [{**p, "killed": True, "via": "pidfd", "confirmed": True} for p in data["processes"]]
        _result(gw, org, str(c.exec_action_id), "success", done)
        assert _get(api, org, view["id"])["state"] == "confirmed"
        walls.append(int((time.monotonic() - t0) * 1000))
    m = api.get("/api/ai/response-orders/metrics", headers=auth(org["analyst"])).json()
    assert m["order_to_effect"]["n"] == 20
    assert m["order_to_effect"]["p95_ms"] <= ai_response.TARGET_MS and m["order_to_effect"]["within_target"] is True
    if LATENCY_FILE:
        with open(LATENCY_FILE, "a") as fh:
            fh.write(json.dumps({"test": "twenty_orders", "metrics": m, "walls_ms": sorted(walls)}) + "\n")


def test_identity_accepted_is_not_confirmed_until_the_reread(api, gw, org, response_on):
    with session_scope() as db:
        conn = db.get(AiConnector, uuid.UUID(org["entra"]))
        conn.config = {**conn.config, "response_scenario": "lagged"}
    view = _ready(api, gw, org)
    assert _approve(api, org, view["id"]).status_code == 200
    view = _execute(api, org, view["id"])
    _confirm_agent_layers(gw, org, view)
    view = _get(api, org, view["id"], who="first")
    ident = _layer(view, "identity")
    # o provedor aceitou (204, request-id), mas a releitura não mostra o efeito: pendente, nunca confirmado
    assert ident["state"] == "pending" and ident["receipt"]["state"] == "accepted"
    assert ident["receipt"]["provider_request_id"] and ident["receipt"]["confirmed_by"] is None
    assert view["state"] == "partial" and view["permissions"]["reconcile"] is True
    r = api.post(f"/api/ai/response-orders/{view['id']}/reconcile", headers=auth(org["first"]))
    assert r.status_code == 200 and r.json()["reconciled"] == 0 and _layer(r.json(), "identity")["state"] == "pending"
    # o efeito aparece no provedor (a propagação terminou): a reconciliação confirma pela releitura
    with session_scope() as db:
        conn = db.get(AiConnector, uuid.UUID(org["entra"]))
        conn.config = {**conn.config, "response_scenario": "default"}
    r = api.post(f"/api/ai/response-orders/{view['id']}/reconcile", headers=auth(org["first"]))
    assert r.json()["reconciled"] == 1 and _layer(r.json(), "identity")["state"] == "confirmed"
    assert r.json()["state"] == "confirmed"
    # a próxima sincronização do conector enxerga a identidade desabilitada
    api.post(f"/api/ai/connectors/{org['entra']}/sync", headers=auth(org["admin"]))
    with session_scope() as db:
        assert db.get(AiPrincipal, uuid.UUID(org["sp"])).account_enabled is False


def test_offline_host_stays_pending_and_expiry_releases_nothing(api, gw, org, response_on):
    view = _ready(api, gw, org)
    assert _approve(api, org, view["id"]).status_code == 200
    view = _execute(api, org, view["id"])
    # o host não busca as ações: gateway e endpoint pendentes, identidade confirmada; o global é parcial
    assert (_layer(view, "gateway")["state"], _layer(view, "endpoint")["state"]) == ("pending", "pending")
    assert _layer(view, "identity")["state"] == "confirmed" and view["state"] == "partial"
    # a entrega vence sem chegar ao host: expirado (nada feito no host); a identidade continua suspensa
    from openedr.actions import expire_due

    with session_scope() as db:
        db.execute(
            update(Action)
            .where(Action.tenant_id == org["tenant"], Action.state == "queued")
            .values(expires_at=utc_now() - timedelta(seconds=1))
        )
        expire_due(db)
    view = _get(api, org, view["id"], who="first")
    assert (_layer(view, "gateway")["state"], _layer(view, "endpoint")["state"]) == ("expired", "expired")
    assert view["state"] == "partial" and _layer(view, "identity")["state"] == "confirmed"
    assert view["permissions"]["retry"] == {"gateway": True, "endpoint": True, "identity": False}
    # repetir a camada expirada enquanto a autorização vale
    r = api.post(f"/api/ai/response-orders/{view['id']}/layers/gateway/retry", headers=auth(org["first"]))
    assert r.status_code == 200 and _layer(r.json(), "gateway")["state"] == "pending", r.text
    assert _layer(r.json(), "gateway")["attempts"] == 2
    # a validade da ordem e a da autorização passam: nada é liberado, a restrição continua aplicada
    with session_scope() as db:
        db.execute(
            update(AiResponseOrder)
            .where(AiResponseOrder.id == uuid.UUID(view["id"]))
            .values(expires_at=utc_now() - timedelta(seconds=1))
        )
    view = _get(api, org, view["id"], who="first")
    assert view["state"] == "partial" and _layer(view, "identity")["state"] == "confirmed"
    with session_scope() as db:
        conn = db.get(AiConnector, uuid.UUID(org["entra"]))
        from openedr.ai_identity import response as idr

        seen = idr._observe(idr.client_for(db, conn, utc_now()), idr.Target("disable_identity", simulated.SP_EXCESSIVE))
    assert seen["enabled"] is False
    r = api.post(f"/api/ai/response-orders/{view['id']}/layers/endpoint/retry", headers=auth(org["first"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "order_changed"  # a linha mudou: não age


def test_release_needs_a_new_authorized_order_and_expiry_keeps_the_lock(api, gw, org, response_on):
    view = _ready(api, gw, org)
    assert _approve(api, org, view["id"]).status_code == 200
    view = _execute(api, org, view["id"])
    _confirm_agent_layers(gw, org, view)
    view = _get(api, org, view["id"], who="first")
    assert view["state"] == "confirmed" and view["permissions"]["release"] is True
    lock = _lock_of(view)
    # o pedido avulso da 3A não libera a trava de uma ordem central
    url = f"/api/ai/governance/locks/{lock.id}"
    r = api.post(f"{url}/unlock-request", json={"reason": "falso positivo"}, headers=auth(org["first"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "use_response_order"
    assert api.get(url, headers=auth(org["analyst"])).json()["can_request_unlock"] is False
    # a nova ordem de liberação: repetição idêntica devolve a mesma
    rel_body = {"order_id": ai_response.new_order_id(), "reason": "falso positivo confirmado (fictício)"}
    r = api.post(f"/api/ai/response-orders/{view['id']}/release", json=rel_body, headers=auth(org["first"]))
    assert r.status_code == 201, r.text
    rel = r.json()
    assert rel["kind"] == "release" and rel["releases"]["order_id"] == view["order_id"]
    assert sorted(rel["required_layers"]) == ["gateway", "identity"]
    assert any("não voltam" in u["text"] for u in rel["untouched"])
    again = api.post(f"/api/ai/response-orders/{view['id']}/release", json=rel_body, headers=auth(org["second"]))
    assert again.status_code == 200 and again.json()["id"] == rel["id"]
    other = {"order_id": ai_response.new_order_id(), "reason": "outra liberação"}
    r = api.post(f"/api/ai/response-orders/{view['id']}/release", json=other, headers=auth(org["first"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "release_in_progress"
    # sem autorização não executa; quem pediu não autoriza
    r = api.post(f"/api/ai/response-orders/{rel['id']}/execute", headers=auth(org["first"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_state"
    assert _approve(api, org, rel["id"], who="first").status_code == 403
    assert _approve(api, org, rel["id"]).status_code == 200
    rel = _execute(api, org, rel["id"])
    unlock = _action(_lock_of(rel).unlock_action_id)
    assert unlock.payload["op"] == "unlock" and unlock.payload["orderId"] == rel["order_id"]
    assert unlock.approved_by is not None and unlock.approved_by != unlock.requested_by
    assert _layer(rel, "identity")["state"] == "confirmed"
    assert _layer(rel, "identity")["receipt"]["confirmed_by"] == "releitura: accountEnabled=true"
    # a entrega do unlock vence sem chegar ao host: a trava continua aplicada
    from openedr.actions import expire_due

    with session_scope() as db:
        db.execute(update(Action).where(Action.id == unlock.id).values(expires_at=utc_now() - timedelta(seconds=1)))
        expire_due(db)
    rel = _get(api, org, rel["id"])
    assert _layer(rel, "gateway")["state"] == "expired" and rel["state"] == "partial"
    assert api.get(url, headers=auth(org["analyst"])).json()["state"] == "unlock_failed"  # ainda travada
    # repetir a liberação (autorização válida): agora chega e confirma
    r = api.post(f"/api/ai/response-orders/{rel['id']}/layers/gateway/retry", headers=auth(org["first"]))
    assert r.status_code == 200, r.text
    lock = _lock_of(r.json())
    _result(gw, org, str(lock.unlock_action_id), "success", _lock_receipt(lock.lock_id, op="unlock"))
    rel = _get(api, org, rel["id"])
    assert rel["state"] == "confirmed" and api.get(url, headers=auth(org["analyst"])).json()["state"] == "released"
    base = _get(api, org, view["id"])
    assert base["release_orders"][0]["state"] == "confirmed" and base["permissions"]["release"] is False


def test_refusals_other_tenant_expired_reused_target_and_tampering(api, gw, org, response_on):
    view = _ready(api, gw, org)
    # outra organização: não vê, não autoriza, não reusa o order_id
    other = make_tenant()
    stranger = login(api, make_user(other, "responder")[1])
    assert api.get(f"/api/ai/response-orders/{view['id']}", headers=auth(stranger)).status_code == 404
    body = {"revision": 1, "digest": view["digest"]}
    assert (
        api.post(f"/api/ai/response-orders/{view['id']}/approve", json=body, headers=auth(stranger)).status_code == 404
    )
    r = api.post("/api/ai/response-orders", json={**_body(org), "order_id": view["order_id"]}, headers=auth(stranger))
    assert r.status_code in (404, 409)  # o dispositivo também é de outra organização
    alien = {"order_id": view["order_id"], "source": {"principal_id": org["sp"]}, "reason": "teste de outro cliente"}
    alien["layers"] = {"identity": {"principal_id": org["sp"], "action": "disable_identity"}}
    r = api.post("/api/ai/response-orders", json=alien, headers=auth(stranger))
    assert r.status_code == 409 and r.json()["error"]["code"] == "order_id_conflict"
    alien["order_id"] = ai_response.new_order_id()
    r = api.post("/api/ai/response-orders", json=alien, headers=auth(stranger))
    assert r.status_code == 404 and r.json()["error"]["code"] == "identity_not_found"
    # o mesmo alvo sob outra ordem aberta
    r = _prepare(api, org, _body(org))
    assert r.status_code == 409 and r.json()["error"]["code"] == "target_in_use"
    # o host inteiro é escalada: plano de recuperação e um administrador
    r = _prepare(api, org, _body(org, gateway={"scope": "host"}, endpoint=False, identity=False))
    assert r.status_code == 400 and r.json()["error"]["code"] == "escalation_required"
    # a assinatura: uma linha alterada no banco depois da autorização não executa
    assert _approve(api, org, view["id"]).status_code == 200
    with session_scope() as db:
        db.execute(
            update(AiResponseOrder)
            .where(AiResponseOrder.id == uuid.UUID(view["id"]))
            .values(approved_by=uuid.UUID(_get(api, org, view["id"])["requested_by"]["id"]))
        )
    r = api.post(f"/api/ai/response-orders/{view['id']}/execute", headers=auth(org["first"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "order_signature_invalid"
    # cancelar antes de executar libera o alvo para uma nova ordem; a ordem vencida não é autorizada
    assert api.post(f"/api/ai/response-orders/{view['id']}/cancel", headers=auth(org["first"])).status_code == 200
    second = _ready(api, gw, org, identity=False, gateway=False)
    with session_scope() as db:
        db.execute(
            update(AiResponseOrder)
            .where(AiResponseOrder.id == uuid.UUID(second["id"]))
            .values(expires_at=utc_now() - timedelta(seconds=1))
        )
    assert _get(api, org, second["id"])["state"] == "order_expired"
    r = _approve(api, org, second["id"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "order_expired"


def test_escalation_to_the_whole_host_needs_an_administrator(api, gw, org, response_on):
    body = _body(org, gateway={"scope": "host"}, endpoint=False, identity=False)
    body["escalation"] = {"recovery_plan": "Liberar pela ordem de liberação após a coleta de evidências (fictício)."}
    r = _prepare(api, org, body)
    assert r.status_code == 201, r.text
    view = r.json()
    assert view["approval"]["needs_admin"] is True and _layer(view, "gateway")["target"]["target"] is None
    assert _get(api, org, view["id"], who="second")["permissions"]["approve_blocker"] == "escalation"
    r = _approve(api, org, view["id"])
    assert r.status_code == 403 and r.json()["error"]["code"] == "escalation_needs_admin"
    r = _approve(api, org, view["id"], who="admin")
    assert r.status_code == 200 and r.json()["state"] == "approved"


def test_shared_identity_shows_who_else_and_needs_acknowledgement(api, gw, org, response_on):
    cs = _connector(api, org, "copilot_studio")
    with session_scope() as db:
        from openedr.models import AiAgent

        support = db.execute(
            select(AiAgent).where(
                AiAgent.connector_id == uuid.UUID(cs["id"]), AiAgent.external_id == simulated.BOT_SUPPORT
            )
        ).scalar_one()
        agent_id = str(support.id)
    r = api.post(
        f"/api/ai/identities/agent/{agent_id}/run-as",
        json={"principal_id": org["sp"], "evidence": "appId conferido (fictício)"},
        headers=auth(org["first"]),
    )
    assert r.status_code == 200, r.text
    view = _ready(api, gw, org)
    assert [a["name"] for a in view["shared_impact"]] == ["Atendimento ao Cliente (fictício)"]
    assert any("Atendimento" in s for s in _layer(view, "identity")["preview"]["still_possible"])
    r = _approve(api, org, view["id"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "shared_impact_unacknowledged"
    assert _approve(api, org, view["id"], ack_shared_impact=True).status_code == 200
    # partir do agente: a identidade de execução confirmada é a de partida
    body = {
        "order_id": ai_response.new_order_id(),
        "source": {"agent_id": agent_id},
        "reason": "agente de atendimento comprometido (fictício)",
        "layers": {"identity": {"principal_id": org["sp"], "action": "disable_identity"}},
    }
    r = _prepare(api, org, body)
    assert r.status_code == 409 and r.json()["error"]["code"] == "target_in_use"


def test_one_layer_refused_at_execution_does_not_block_the_others(api, gw, org, response_on):
    view = _ready(api, gw, org)
    assert _approve(api, org, view["id"]).status_code == 200
    # entre autorizar e executar, o agente deixa de anunciar a trava: a revalidação recusa só o gateway
    _snapshot(org["device"]["device_id"], {**FULL, "aiGatewayLock": "0"})
    view = _execute(api, org, view["id"])
    gwl = _layer(view, "gateway")
    assert gwl["state"] == "failed" and gwl["error"]["code"] == "ai_lock_agent_too_old"
    assert _layer(view, "endpoint")["state"] == "pending" and _containment(view).exec_action_id is not None
    assert _layer(view, "identity")["state"] == "confirmed"
    assert view["state"] == "partial" and view["permissions"]["retry"]["gateway"] is True


def test_identity_reread_refuses_a_changed_target(api, gw, org, response_on, monkeypatch):
    """O alvo mudou no provedor depois da preparação (alguém o desabilitou): nada é escrito, ``target_changed``."""
    from openedr.ai_identity import response as idr

    original = idr.client_for

    def changed(db, conn, now, transport=None):
        d = simulated.dataset(now)
        d.principals[simulated.SP_EXCESSIVE]["accountEnabled"] = False
        org["dataset"] = d
        return original(db, conn, now, simulated.transport(d))

    view = _ready(api, gw, org, gateway=False, endpoint=False)
    assert _approve(api, org, view["id"]).status_code == 200
    monkeypatch.setattr(idr, "client_for", changed)
    view = _execute(api, org, view["id"])
    ident = _layer(view, "identity")
    assert ident["state"] == "failed" and ident["error"]["code"] == "target_changed"
    assert org["dataset"].writes == [] and view["state"] == "failed"


def test_identity_only_order_revokes_one_grant_and_removes_one_app_role(api, gw, org, response_on):
    with session_scope() as db:
        grants = {
            (g.kind, g.permission): str(g.id)
            for g in db.execute(
                select(AiGrant).where(
                    AiGrant.connector_id == uuid.UUID(org["entra"]),
                    AiGrant.subject_external_id == simulated.SP_EXCESSIVE,
                )
            ).scalars()
        }
    identity = {
        "principal_id": org["sp"],
        "action": "revoke_delegated_grant",
        "grant_id": grants[("delegated", "Files.Read")],
    }
    view = _ready(api, gw, org, gateway=False, endpoint=False, identity=identity)
    assert view["required_layers"] == ["identity"]
    assert any("Fora desta ordem" in u["text"] for u in view["untouched"])
    assert any("só a concessão escolhida" in u["text"] for u in view["untouched"])
    assert _approve(api, org, view["id"]).status_code == 200
    view = _execute(api, org, view["id"])
    assert view["state"] == "confirmed", _layer(view, "identity")
    assert _layer(view, "identity")["receipt"]["confirmed_by"] == "releitura: oauth2PermissionGrant ausente"
    # sem identidade suspensa, nada a liberar: concessão revogada não volta pela plataforma
    assert view["permissions"]["release"] is False
    role = {
        "principal_id": org["sp"],
        "action": "remove_app_role_assignment",
        "grant_id": grants[("app_role", "Mail.Send")],
    }
    view = _ready(api, gw, org, gateway=False, endpoint=False, identity=role)
    assert _layer(view, "identity")["preview"]["residual_validity"] == "PT24H"  # CAE sem evento de revogação
    assert _approve(api, org, view["id"]).status_code == 200
    view = _execute(api, org, view["id"])
    assert view["state"] == "confirmed"
    api.post(f"/api/ai/connectors/{org['entra']}/sync", headers=auth(org["admin"]))
    with session_scope() as db:
        left = {
            g.permission
            for g in db.execute(
                select(AiGrant).where(
                    AiGrant.connector_id == uuid.UUID(org["entra"]),
                    AiGrant.subject_external_id == simulated.SP_EXCESSIVE,
                    AiGrant.removed_at.is_(None),
                )
            ).scalars()
        }
    assert "Files.Read" not in left and "Mail.Send" not in left and "Mail.Read" in left


def test_without_the_option_the_identity_layer_stays_refused(api, gw, org):
    # sem a opção: a camada de identidade é "sem suporte" (e a credencial response continua recusada)
    r = _prepare(api, org, _body(org, gateway=False, endpoint=False))
    assert r.status_code == 409 and r.json()["error"]["code"] == "nothing_to_contain"
    r = _prepare(api, org, _body(org))
    assert r.status_code == 201
    ident = _layer(r.json(), "identity")
    assert ident["required"] is False and ident["unsupported"]["code"] == "response_not_enabled"
    assert r.json()["required_layers"] == ["gateway", "endpoint"]
    assert any(u["layer"] == "identity" and "Sem suporte" in u["text"] for u in r.json()["untouched"])


def test_live_provider_stays_off_even_with_the_option(api, gw, org, response_on):
    with session_scope() as db:
        conn = db.get(AiConnector, uuid.UUID(org["entra"]))
        conn.mode = "live"
    r = _prepare(api, org, _body(org, gateway=False, endpoint=False))
    assert r.status_code == 409 and r.json()["error"]["code"] == "nothing_to_contain"
    r = _prepare(api, org, _body(org))
    assert _layer(r.json(), "identity")["unsupported"]["code"] == "response_provider_unverified"


def test_cancel_before_execution_also_cancels_the_endpoint_order(api, gw, org, response_on):
    view = _ready(api, gw, org)
    r = api.post(f"/api/ai/response-orders/{view['id']}/cancel", headers=auth(org["first"]))
    assert r.status_code == 200 and r.json()["state"] == "cancelled"
    assert _containment(view).cancelled_at is not None
    assert api.post(f"/api/ai/response-orders/{view['id']}/cancel", headers=auth(org["first"])).status_code == 409
    listing = api.get("/api/ai/response-orders", headers=auth(org["analyst"])).json()
    assert listing["total"] == 1 and listing["automation"]["enabled"] is False


def test_targets_suggest_linked_identities_never_by_name(api, gw, org):
    r = api.get(
        "/api/ai/response-orders/targets",
        params={"device_id": org["device"]["device_id"]},
        headers=auth(org["analyst"]),
    )
    assert r.status_code == 200 and r.json()["items"] == []
    # a partir da identidade: ela mesma, com as concessões (para escolher qual revogar)
    r = api.get("/api/ai/response-orders/targets", params={"principal_id": org["sp"]}, headers=auth(org["analyst"]))
    (item,) = r.json()["items"]
    assert item["principal_id"] == org["sp"] and item["why"] == "a identidade escolhida"
    assert {"Files.Read", "Mail.Send"} <= {g["permission"] for g in item["grants"]}
    # de outra organização: nada
    stranger = login(api, make_user(make_tenant(), "analyst")[1])
    r = api.get("/api/ai/response-orders/targets", params={"principal_id": org["sp"]}, headers=auth(stranger))
    assert r.status_code == 200 and r.json()["items"] == []


# ----------------------------------------------------------------------------- migração 0082


@pytest.fixture
def scratch():
    from sqlalchemy import create_engine, text

    from tests.conftest import _OWNER_URL

    base, name = _OWNER_URL.rsplit("/", 1)
    db_name = f"{name}_mig0082"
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


def test_migration_0082_up_and_down(scratch):
    from alembic import command
    from sqlalchemy import create_engine, text

    from openedr.cli import _alembic

    cfg = _alembic()
    command.upgrade(cfg, "0082")  # fixa a revisão: as fases seguintes (0083, 0084, 0085) sobem a cabeça
    engine = create_engine(scratch)
    try:
        with engine.connect() as c:
            assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0082"
            for table in ("ai_response_order", "ai_response_layer"):
                assert c.execute(text(f"SELECT to_regclass('{table}')")).scalar() == table
        command.downgrade(cfg, "0081")
        with engine.connect() as c:
            assert c.execute(text("SELECT to_regclass('ai_response_order')")).scalar() is None
        command.upgrade(cfg, "0082")
    finally:
        engine.dispose()


def test_layer_rows_reference_the_existing_orders(api, gw, org, response_on):
    """A camada do endpoint aponta a ordem da 2B; a do gateway, a trava da 3A: nada duplicado."""
    view = _ready(api, gw, org)
    with session_scope() as db:
        rows = db.execute(select(AiResponseLayer).where(AiResponseLayer.order_pk == uuid.UUID(view["id"]))).scalars()
        by = {r.layer: r for r in rows}
        assert by["endpoint"].containment_order_id is not None and by["gateway"].gateway_lock_id is None
        n = db.execute(select(AiContainmentOrder).where(AiContainmentOrder.tenant_id == org["tenant"])).scalars()
        assert len(list(n)) == 1
