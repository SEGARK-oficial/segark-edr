# ruff: noqa: S108 - fictitious paths: text the console shows, nothing is opened
"""Agente SIMULADO da demo local (scripts/demo): só para os hosts fictícios do tenant de demo.

O que ele faz, em laço:

* manda o status de cada host online a cada minuto (pelo gateway, ``POST /devices/{id}/status``), para a frota
  continuar online; o host ``notebook-ficticio-06`` fica calado de propósito (a ordem dele fica pendente);
* responde ``CORE/AiToolApproval`` e ``CORE/AiGatewayLock`` com o recibo do contrato da governança ativa (3A);
* pega as ações ``CORE/KillProcess`` com ``scope: ai_instance`` e as ``LiveQuery`` desses hosts e devolve um resultado
  plausível pelo MESMO caminho do agente real: a linha ``action_result`` no feed do gateway, que fecha a ação
  (``actions.apply_action_results``) e alimenta a ordem de contenção (``ai_containment.order_state``).

O atalho, e só ele: sem signer na demo, a ação nunca ganha envelope assinado e o gateway não a entrega. O agente
simulado marca a entrega direto no banco (a mesma transição ``queued -> delivered`` que o gateway grava,
``actions.transition``), como a suíte de testes faz. O código de produção não muda: nada aqui pula a assinatura de
uma plataforma real, e a guarda (``demo_lib.guard``) recusa qualquer banco que não seja o da demo.

As respostas seguem o contrato ``resposta-remota.md`` §2.1/§2.1.1: a simulação devolve o plano (processos, app e
categoria); a execução devolve o recibo por processo (``confirmed``). A instância "teimosa" deixa um processo vivo na
primeira execução (falha parcial com recibo) e cai na repetição, para mostrar a etapa 5.

    python scripts/demo/fake_agent.py --state scripts/demo/.state [--once]
"""

import argparse
import sys
import time
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from demo_lib import (
    HOST_BY_NAME,
    INSTANCE_BY_ID,
    AgentClient,
    Host,
    Instance,
    action_result,
    guard,
    kill_data,
    load_devices,
)

STATUS_EVERY_S = 60
POLICY_EVERY_S = 10  # o agente real busca a política no intervalo de checagem (6 h por padrão); a demo encurta


def policy_key(state: Path) -> tuple[bytes, str] | None:
    """A chave pública de política e o seu id, do assinador da demo (``signer.env``); ``None`` sem assinador. O agente
    real a tem fixada no chaveiro; aqui ela vem do mesmo segredo de demo que o assinador usa."""
    path = state / "signer.env"
    if not path.exists():
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    env = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
    seed = bytes.fromhex(env["OPENEDR_SIGNER_POLICY_KEY"])
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw(), env[
        "OPENEDR_SIGNER_POLICY_KEY_ID"
    ]


# ----------------------------------------------------------------------------- entrega (o atalho da demo)


def deliver(action_id: str, device_id: str) -> bool:
    """``queued -> delivered``, como o gateway grava ao entregar o envelope (aqui sem envelope: não há signer).
    False quando outro processo (o seed ou outro giro) já a entregou."""
    from sqlalchemy import select

    from openedr.actions import transition
    from openedr.db import session_scope
    from openedr.models import Action, ActionState

    with session_scope() as db:
        action = db.execute(
            select(Action).where(Action.id == uuid.UUID(action_id)).with_for_update(skip_locked=True)
        ).scalar_one_or_none()
        if action is None or action.state != ActionState.QUEUED.value:
            return False
        transition(db, action, ActionState.DELIVERED, actor=f"device:{device_id}")
        return True


def pending(device_ids: list[str]) -> list[dict[str, Any]]:
    """As ações na fila dos hosts simulados que este agente sabe responder."""
    from sqlalchemy import select

    from openedr.db import session_scope
    from openedr.models import Action, ActionState

    with session_scope() as db:
        rows = (
            db.execute(
                select(Action)
                .where(
                    Action.device_id.in_([uuid.UUID(d) for d in device_ids]),
                    Action.state == ActionState.QUEUED.value,
                )
                .order_by(Action.created_at)
            )
            .scalars()
            .all()
        )
        out = []
        for a in rows:
            ai_kill = (a.app_id, a.kind) == ("CORE", "KillProcess") and a.payload.get("scope") == "ai_instance"
            live = (a.app_id, a.kind) == ("LiveQuery", "LiveQuery")
            gov = (a.app_id, a.kind) in (("CORE", "AiToolApproval"), ("CORE", "AiGatewayLock"))
            if ai_kill or live or gov:
                out.append({"id": str(a.id), "device_id": str(a.device_id), "kind": a.kind, "payload": dict(a.payload)})
        return out


def _earlier_executions(order_id: str, action_id: str) -> int:
    """Quantas execuções (sem dryRun) da mesma ordem já voltaram do host."""
    from sqlalchemy import func, select

    from openedr.db import session_scope
    from openedr.models import Action

    with session_scope() as db:
        return int(
            db.execute(
                select(func.count())
                .select_from(Action)
                .where(
                    Action.kind == "KillProcess",
                    Action.payload["orderId"].astext == order_id,
                    Action.payload["dryRun"].astext.is_(None),
                    Action.id != uuid.UUID(action_id),
                    Action.state.in_(("succeeded", "failed")),
                )
            ).scalar_one()
        )


# ----------------------------------------------------------------------------- respostas


def kill_result(action: dict[str, Any]) -> dict[str, Any]:
    """O resultado de um ``KillProcess`` com ``scope: ai_instance`` (simulação ou execução)."""
    payload = action["payload"]
    order_id = str(payload.get("orderId", ""))
    inst: Instance | None = INSTANCE_BY_ID.get(str(payload.get("instance", "")))
    if inst is None:
        return action_result(
            action["id"], "failed", None, "recusado: a instância não existe mais neste host", "not_found"
        )
    if payload.get("dryRun") is True:
        if inst.refuse:
            return action_result(action["id"], "failed", None, inst.refuse, "refused")
        data = kill_data(inst, order_id, dry_run=True)
        return action_result(action["id"], "success", data, f"simulação: {len(inst.procs)} processos na instância")
    if payload.get("expectExe") and payload["expectExe"] != inst.root.exe:
        return action_result(action["id"], "failed", None, "recusado: a imagem da raiz mudou", "refused")
    survivors = 1 if inst.behaviour == "survivor" and _earlier_executions(order_id, action["id"]) == 0 else 0
    data = kill_data(inst, order_id, dry_run=False, survivors=survivors)
    total = len(inst.procs)
    if survivors:
        msg = f"{total} de {total} sinalizados, {total - survivors} confirmados"
        return action_result(action["id"], "failed", data, msg, "partial")
    return action_result(action["id"], "success", data, f"{total} de {total} processos confirmados")


EXEC_COLUMNS = (
    "name",
    "category",
    "risk",
    "ai",
    "path",
    "exec_count",
    "denied_count",
    "last_denied_by",
    "allowed_count",
    "started_recent",
    "start_source",
    "running",
    "last_seen",
)


def _executions(host: Host) -> list[list[str]]:
    home = f"/home/{host.user}"
    now = int(time.time())
    rows = [
        [
            "Claude Code",
            "ai_agent",
            "medium",
            "1",
            f"{home}/.local/bin/claude",
            "214",
            "0",
            "",
            "214",
            "198",
            "events",
            "2",
            str(now - 60),
        ],
        [
            "Codex CLI",
            "ai_agent",
            "medium",
            "1",
            f"{home}/.npm-global/bin/codex",
            "37",
            "0",
            "",
            "37",
            "35",
            "events",
            "0",
            str(now - 3600),
        ],
        [
            "Ollama",
            "ai_local_runtime",
            "low",
            "1",
            "/usr/local/bin/ollama",
            "12",
            "0",
            "",
            "12",
            "12",
            "events",
            "1",
            str(now - 7200),
        ],
        [
            "AnyDesk",
            "remote_access",
            "high",
            "0",
            "/usr/bin/anydesk",
            "4",
            "4",
            "denied_by_policy",
            "0",
            "0",
            "events",
            "0",
            str(now - 86400),
        ],
        [
            "minerador-ficticio",
            "crypto_miner",
            "high",
            "0",
            "/tmp/.cache/minerador-ficticio",
            "2",
            "2",
            "denied_by_scan",
            "0",
            "0",
            "events",
            "0",
            str(now - 5 * 86400),
        ],
        [
            "Visual Studio Code",
            "ide",
            "low",
            "0",
            "/usr/share/code/code",
            "61",
            "0",
            "",
            "61",
            "",
            "unavailable",
            "3",
            str(now - 300),
        ],
    ]
    return rows


def _scan(host: Host) -> tuple[list[str], list[list[str]]]:
    home = f"/home/{host.user}"
    cols = ["asset_type", "client", "name", "path", "user", "scope", "risk", "source", "source_status"]
    rows = [
        [
            "mcp_server",
            "claude_code",
            "github-ficticio",
            f"{home}/.claude.json",
            host.user,
            "global",
            "high",
            f"mcp:user:{host.uid}",
            "complete",
        ],
        [
            "mcp_server",
            "cursor",
            "banco-ficticio",
            f"{home}/.cursor/mcp.json",
            host.user,
            "global",
            "medium",
            f"mcp:user:{host.uid}",
            "complete",
        ],
        [
            "instruction",
            "claude_code",
            "CLAUDE.md",
            f"{home}/.claude/CLAUDE.md",
            host.user,
            "user",
            "none",
            f"instr:user:{host.uid}",
            "complete",
        ],
        [
            "model",
            "ollama",
            "modelo-ficticio:8b",
            f"{home}/.ollama/models/blobs/sha256-ficticio",
            host.user,
            "user",
            "none",
            f"model:user:{host.uid}",
            "complete",
        ],
    ]
    return cols, rows


def live_result(action: dict[str, Any], host: Host) -> dict[str, Any]:
    if host.responder != "connected":
        # o agentd sem o responder recusa a consulta (resposta-remota.md §2: Rejected{Unavailable})
        return action_result(action["id"], "rejected", None, "responder indisponível neste host", "unavailable")
    sql = str(action["payload"].get("sql", "")).lower()
    if "from app_executions" in sql:
        cols, rows = list(EXEC_COLUMNS), _executions(host)
    elif "from ai_assets" in sql:
        cols, rows = _scan(host)
    else:
        return action_result(
            action["id"], "failed", None, "demo: o agente simulado só responde app_executions e ai_assets", "invalid"
        )
    data = {
        "type": "sensor.response.liveQuery",
        "columns": [{"name": c, "type": "text"} for c in cols],
        "rows": rows,
        "queryMeta": {"rowCount": len(rows)},
    }
    return action_result(action["id"], "success", data, f"{len(rows)} linhas")


def answer(agent: AgentClient, action: dict[str, Any], host: Host) -> str | None:
    """Entrega e responde uma ação; devolve um resumo para o log (None: outro processo já a pegou)."""
    if not deliver(action["id"], action["device_id"]):
        return None
    if action["kind"] in ("AiToolApproval", "AiGatewayLock"):
        import governance3a

        data = governance3a.receipt(action["kind"], action["payload"])
        row = action_result(action["id"], "success", data, "recibo da governança ativa (demo)")
    else:
        row = kill_result(action) if action["kind"] == "KillProcess" else live_result(action, host)
    agent.post_items([row])
    c = row["columns"]
    return f"{host.name}: {action['kind']} {action['id'][:8]} -> {c['status']} ({c['message']})"


# ----------------------------------------------------------------------------- laço


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--once", action="store_true", help="uma passada só (status e fila) e sai")
    args = parser.parse_args()
    guard()
    import os

    gateway = os.environ["OPENEDR_DEMO_GATEWAY"]
    devices = load_devices(args.state)
    agents = {name: AgentClient(gateway, d) for name, d in devices.items()}
    online = {name: HOST_BY_NAME[name] for name in devices if not HOST_BY_NAME[name].offline}
    by_device = {devices[name]["device_id"]: name for name in online}
    last_status = 0.0
    last_policy = 0.0
    key = policy_key(args.state)
    print(f"agente simulado: {len(online)} hosts online ({', '.join(sorted(online))})", flush=True)
    while True:
        try:
            if key is not None and time.monotonic() - last_policy >= POLICY_EVERY_S:
                # Como o agente: baixa o manifesto assinado, confere a assinatura e o chunk, aplica e informa a revisão.
                for name, host in online.items():
                    line = agents[name].apply_policy(*key)
                    if line is not None:
                        print(f"{name}: {line}", flush=True)
                        agents[name].post_status(host)
                last_policy = time.monotonic()
            if time.monotonic() - last_status >= STATUS_EVERY_S:
                for name, host in online.items():
                    agents[name].post_status(host)
                last_status = time.monotonic()
            for action in pending(list(by_device)):
                name = by_device[action["device_id"]]
                line = answer(agents[name], action, online[name])
                if line is not None:
                    print(line, flush=True)
        except Exception as exc:  # noqa: BLE001 - a demo segue; o próximo giro tenta de novo
            print(f"agente simulado: erro, tento de novo: {type(exc).__name__}: {exc}", flush=True)
        if args.once:
            return 0
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
