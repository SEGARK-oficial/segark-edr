"""Resposta coordenada da demo (governança de IA, fase 3C): ordens centrais pelo fluxo real da API, com dados
FICTÍCIOS (contrato ``docs/features/resposta-coordenada-ia.md``).

* ``confirmada``: instância ``coordenada`` em dev-ficticio-01, nas três camadas — trava do gateway (o agente simulado
  devolve o recibo com a chamada de teste recusada), contenção do endpoint (o recibo por processo) e a identidade
  "Copiloto de Atendimento (fictício)" suspensa no provedor simulado, confirmada pela releitura. A identidade é
  compartilhada com o agente de atendimento: o aprovador reconhece quem mais é interrompido;
* ``parcial``: instância ``rc-offline`` no notebook-ficticio-06 (host offline depois do plano): o gateway fica sem
  suporte (agente sem a trava), o endpoint fica pendente e a identidade "Robô de Conciliação (fictício)" é
  confirmada — o global é parcial, nunca confirmado;
* ``aguardando``: instância ``rc-aguardando`` em ml-ficticio-02, preparada e simulada, esperando o segundo operador.

Quem pede é a ana-ficticia; quem autoriza, o bruno-ficticio (quatro olhos). A camada de identidade só executa com
``OPENEDR_AI_IDENTITY_RESPONSE_ENABLED=true`` (o ``up.sh`` da demo liga) e conector simulado.
"""

import json
import os
import secrets
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from demo_lib import HOST_BY_NAME, INSTANCE_BY_KEY, AgentClient, private_write

REASONS = {
    "confirmada": "IR-FICT-0301: agente de IA exfiltrando planilhas pelo servidor MCP e pela identidade (fictício)",
    "parcial": "IR-FICT-0302: agente no notebook enviando dados para fora; o host saiu da rede (fictício)",
    "aguardando": "IR-FICT-0303: agente copiando o modelo treinado para um bucket externo (fictício)",
}


def _order_id() -> str:
    return "rco-" + secrets.token_hex(8)


def _wait(api: Any, oid: str, until: set[str], tries: int = 40) -> dict[str, Any]:
    view = api.get(f"/api/ai/response-orders/{oid}")
    for _ in range(tries):
        if view["state"] in until:
            break
        time.sleep(0.5)
        view = api.get(f"/api/ai/response-orders/{oid}")
    return view


def _principal(admin: Any, external_id: str) -> str:
    rows = {i["external_id"]: i for i in admin.get("/api/ai/identities", limit=200)["items"]}
    return rows[external_id]["id"]


def _answer(agent: AgentClient, device_id: str, inst_key: str, order_id: str) -> None:
    """Responde só as ações DESTA ordem (o plano e a execução da instância, a trava com o ``orderId``): as ordens da
    2B no mesmo host (a pendente do notebook offline) continuam como estão."""
    from fake_agent import answer, pending

    inst = INSTANCE_BY_KEY[inst_key]
    for action in pending([device_id]):
        payload = action["payload"]
        mine = payload.get("instance") == inst.instance and action["kind"] == "KillProcess"
        mine = mine or (action["kind"] == "AiGatewayLock" and payload.get("orderId") == order_id)
        if mine and (line := answer(agent, action, HOST_BY_NAME[inst.host])) is not None:
            print("  " + line)


def _make(
    key: str,
    inst_key: str,
    layers: dict[str, Any],
    apis: dict[str, Any],
    devices: dict[str, Any],
    agents: dict[str, AgentClient],
    *,
    execute: bool,
    answer_execution: bool,
) -> str:
    inst = INSTANCE_BY_KEY[inst_key]
    device_id = devices[inst.host]["device_id"]
    ana, bruno = apis["ana-ficticia"], apis["bruno-ficticio"]
    order = ana.post(
        "/api/ai/response-orders",
        {
            "order_id": _order_id(),
            "source": {"device_id": device_id, "detection_id": inst.detection_id()},
            "reason": REASONS[key],
            "layers": layers,
        },
    )
    _answer(agents[inst.host], device_id, inst_key, order["order_id"])  # o plano do endpoint (dryRun)
    view = _wait(ana, order["id"], {"awaiting_approval", "prepare_failed"})
    if view["state"] != "awaiting_approval" or not execute:
        return order["id"]
    bruno.post(
        f"/api/ai/response-orders/{order['id']}/approve",
        {"revision": view["revision"], "digest": view["digest"], "ack_shared_impact": bool(view["shared_impact"])},
    )
    ana.post(f"/api/ai/response-orders/{order['id']}/execute")
    if answer_execution:
        # a trava e a contenção (o agente simulado pode já ter respondido)
        _answer(agents[inst.host], device_id, inst_key, order["order_id"])
    return order["id"]


def seed(state: Path, devices: dict[str, Any], agents: dict[str, AgentClient]) -> None:
    from seed import Api, set_offline

    from openedr.ai_identity import simulated

    base = os.environ["OPENEDR_DEMO_API"]
    apis = {who: Api(base, state, who) for who in ("ana-ficticia", "bruno-ficticio")}
    admin = Api(base, state, "admin")
    excessive = _principal(admin, simulated.SP_EXCESSIVE)
    dormant = _principal(admin, simulated.SP_DORMANT)
    orphan = _principal(admin, simulated.SP_ORPHAN)
    orders = {
        "confirmada": _make(
            "confirmada",
            "coordenada",
            {
                "gateway": {"scope": "ai_instance"},
                "endpoint": True,
                "identity": {"principal_id": excessive, "action": "disable_identity"},
            },
            apis,
            devices,
            agents,
            execute=True,
            answer_execution=True,
        ),
        "parcial": _make(
            "parcial",
            "rc-offline",
            {
                "gateway": {"scope": "ai_instance"},
                "endpoint": True,
                "identity": {"principal_id": dormant, "action": "disable_identity"},
            },
            apis,
            devices,
            agents,
            execute=True,
            answer_execution=False,
        ),
    }
    grants = apis["ana-ficticia"].get("/api/ai/response-orders/targets", principal_id=orphan)["items"]
    role = next((g for t in grants for g in t["grants"] if g["kind"] == "app_role"), None)
    identity = (
        {"principal_id": orphan, "action": "remove_app_role_assignment", "grant_id": role["id"]}
        if role
        else {"principal_id": orphan, "action": "disable_identity"}
    )
    orders["aguardando"] = _make(
        "aguardando",
        "rc-aguardando",
        {"gateway": {"scope": "ai_instance"}, "endpoint": True, "identity": identity},
        apis,
        devices,
        agents,
        execute=False,
        answer_execution=False,
    )
    set_offline(devices["notebook-ficticio-06"]["device_id"])
    private_write(state / "response3c.json", json.dumps(orders, indent=2))
    for key, oid in orders.items():
        view = _wait(apis["ana-ficticia"], oid, {"confirmed"}, tries=20 if key == "confirmada" else 1)
        layers = ", ".join(f"{ly['layer']}={ly['state']}" for ly in view["layers"])
        print(f"  resposta coordenada {key:<10} #{view['sequence']} {oid}  {view['state']} ({layers})")


def refresh(state: Path) -> None:
    """A ordem "aguardando" vence sozinha (o plano do endpoint vale 15 min, a ordem 1 h): renova as duas datas."""
    from openedr import ai_containment
    from openedr.db import session_scope
    from openedr.models import AiContainmentOrder, AiResponseLayer, AiResponseOrder
    from openedr.timeutil import utc_now

    path = state / "response3c.json"
    if not path.is_file():
        return
    oid = json.loads(path.read_text()).get("aguardando")
    if not oid:
        return
    now = utc_now()
    with session_scope() as db:
        order = db.get(AiResponseOrder, uuid.UUID(oid))
        if order is None or order.approved_at is not None or order.cancelled_at is not None:
            print("demo: a ordem coordenada 'aguardando' já foi levada adiante; nada a renovar")
            return
        order.expires_at = now + timedelta(hours=1)
        for layer in db.query(AiResponseLayer).filter(AiResponseLayer.order_pk == order.id):
            if layer.containment_order_id:
                corder = db.get(AiContainmentOrder, layer.containment_order_id)
                plan, _execution = ai_containment.load_actions(db, corder)
                if plan is not None:
                    plan.completed_at = now - timedelta(minutes=1)
    print("demo: ordem coordenada 'aguardando' renovada (plano e validade)")
