"""Governança ativa de IA (fase 3A) na demo: DADOS FICTÍCIOS.

* a política v2 salva pela API (administrador de demo), com uma regra que retém as ações destrutivas do servidor
  MCP fictício pedindo dois aprovadores e outra para o Bash do gancho;
* o registro das chamadas (``exec_ai_tool_calls``) dos hosts que anunciam a governança: permitida, negada pelo padrão,
  “seria negada” em auditoria, encaminhada sem desfecho conhecido, liberada ao cliente e uma pendência ``ask`` viva
  para aprovar clicando (a cada ``refresh``, uma nova);
* a cobertura (``inv_ai_governance_coverage``): o mesmo servidor mediado num cliente e sem mediação no outro;
* os recibos que o agente simulado devolve a ``AiToolApproval`` e ``AiGatewayLock`` (contrato §6.2 e §12).

Nunca argumentos: só os nomes das chaves e hashes inventados.
"""

import hashlib
import secrets
import time
from typing import Any

from demo_lib import HOSTS, AgentClient, item

REV = "demo-3a.1"
SERVER = "repositorio-ficticio"
GOVERNED = tuple(h for h in HOSTS if h.governance)

POLICY = {
    "v": 2,
    "rev": REV,
    "mode": "enforce",
    "defaults": {"ai_agent": "monitor"},
    "rules": [],
    # investigação de conversas (scripts/demo/conversas.py): a redução por grupo é da plataforma (sai do chunk; o
    # dispositivo do grupo recebe o modo já reduzido)
    "conversation_capture_groups": [{"id": "servidores-metadados", "group": "servidores", "mode": "metadata"}],
    "governance": {
        "mode": "enforce",
        # a seção do agente (contrato do agente conversas-ia.md §4): conteúdo inteiro na organização e desligada para
        # um usuário; o agente só a recebe quando anuncia aiConversationCapture="1"
        "conversation_capture": {
            "mode": "full",
            "max_content_bytes": 65536,
            "sources": ["transcript", "hook", "gateway", "extension"],
            "exclusions": [{"id": "carla-desligada", "mode": "off", "users": ["carla-ficticia"]}],
        },
        "unknown": {"hook": "audit", "mcp_gateway": "deny"},
        "contingency": {"hook": {"low": "allow", "high": "deny"}, "mcp_gateway": {"low": "deny", "high": "deny"}},
        "hold_s": 110,
        "approval": {"ttl_s": 900, "four_eyes": False},
        "servers": [{"id": SERVER, "versions": ["1.4.2"], "trust_annotations": False}],
        "tools": [{"server": SERVER, "tool": "delete_branch", "action": "destructive", "resource_arg": "/repo"}],
        "rules": [
            {
                "id": "g-leitura",
                "decision": "allow",
                "match": {"channel": "mcp_gateway", "server": SERVER, "action": "read"},
                "label": "leitura no repositório fictício",
            },
            {
                "id": "g-destrutiva",
                "decision": "ask",
                "match": {"server": SERVER, "action": "destructive"},
                "approval": {"ttl_s": 3600, "four_eyes": True},
                "label": "ação destrutiva: dois aprovadores",
            },
            {
                "id": "h-bash",
                "decision": "audit",
                "match": {"channel": "hook", "server": "builtin", "tool": "Bash"},
                "label": "Bash do cliente: só registra",
            },
        ],
    },
}


def _h(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


def _row(host: Any, device_id: str, seq: int, at: int, **over: Any) -> dict[str, str]:
    session = _h("sessao", host.name)[:32]
    row = {
        "consumer": "pack",
        "seq": str(seq),
        "call_id": f"cal-{_h(host.name, str(seq))[:12]}",
        "at": str(at),
        "channel": "mcp_gateway",
        "client": "claude_code",
        "client_version": "2.1.0",
        "session": session,
        "instance": f"1a2b3c4d:{4000 + host.uid % 100}:90012",
        "uid": str(host.uid),
        "server": SERVER,
        "server_version": "1.4.2",
        "tool": "list_issues",
        "tool_identity": _h("identidade", "list_issues"),
        "action": "read",
        "params_hash": _h("params", host.name, str(seq)),
        "resource_hash": "",
        "decision": "allow",
        "effective": "allow",
        "reason": "rule",
        "rule_id": "g-leitura",
        "policy_rev": REV,
        "pending_id": "",
        "approval_id": "",
        "binding_hash": "",
        "forward_state": "completed",
        "result": "ok",
        "contingency": "0",
        "unknown_fields": "[]",
        "arg_keys": '["repo"]',
        "arg_bytes": "18",
        "latency_ms": "6",
        "committed": "1",
    }
    row.update({k: str(v) for k, v in over.items()})
    return row


def pending_row(host: Any, device: dict[str, Any], seq: int, at: int) -> dict[str, str]:
    """Uma chamada destrutiva retida (``ask``), com o ``binding_hash`` que o broker gravaria."""
    from openedr import ai_governance
    from openedr import ai_governance_policy as gp

    row = _row(
        host,
        device["device_id"],
        seq,
        at,
        tool="delete_branch",
        tool_identity=_h("identidade", "delete_branch"),
        action="destructive",
        resource_hash=_h("recurso", "acme/api"),
        decision="ask",
        effective="ask",
        rule_id="g-destrutiva",
        pending_id=f"pnd-{secrets.token_hex(12)}",
        forward_state="pending",
        result="",
        arg_keys='["branch","repo"]',
        arg_bytes="41",
    )
    binding = ai_governance.binding_from_row(device["tenant_id"], {**row, "device_id": device["device_id"]})
    row["binding_hash"] = gp.binding_hash(binding)
    return row


def calls(host: Any, device: dict[str, Any], now: int) -> list[dict[str, Any]]:
    d = device["device_id"]
    rows = [
        _row(host, d, 1, now - 3 * 3600, forward_state="forwarded", result=""),
        _row(host, d, 2, now - 3 * 3600 + 1),
        _row(
            host,
            d,
            3,
            now - 2 * 3600,
            tool="delete_repo",
            action="destructive",
            decision="deny",
            effective="deny",
            reason="unknown_default",
            rule_id="",
            server_version="",
            forward_state="refused",
            result="",
            unknown_fields='["server_version"]',
            arg_keys='["repo"]',
        ),
        _row(
            host,
            d,
            4,
            now - 90 * 60,
            channel="hook",
            server="builtin",
            server_version="",
            tool="Bash",
            tool_identity="",
            action="execute",
            decision="audit",
            effective="audit",
            rule_id="h-bash",
            forward_state="released",
            result="not_observed",
            arg_keys='["command","description"]',
            arg_bytes="64",
        ),
        _row(
            host,
            d,
            5,
            now - 60 * 60,
            tool="push_files",
            tool_identity=_h("identidade", "push_files"),
            action="write",
            decision="deny",
            effective="deny",
            reason="unknown_default",
            rule_id="",
            forward_state="refused",
            result="",
        ),
        _row(host, d, 6, now - 30 * 60, tool="search_code", forward_state="forwarded", result=""),
        _row(
            host,
            d,
            7,
            now - 30 * 60 + 30,
            tool="search_code",
            forward_state="unknown",
            result="unknown",
            latency_ms="30000",
        ),
        pending_row(host, device, 8, now - 5 * 60),
    ]
    # forwarded e o desfecho são a mesma chamada (mesma call_id, seq maior)
    rows[1]["call_id"] = rows[0]["call_id"]
    rows[6]["call_id"] = rows[5]["call_id"]
    return [item("exec_ai_tool_calls", r, int(r["at"])) for r in rows]


def coverage(host: Any, now: int) -> list[dict[str, Any]]:
    home = f"/home/{host.user}"

    def mcp(client: str, path: str, route: str, server_id: str = "", observed: str = "0") -> dict[str, str]:
        return {
            "_op": "added",
            "kind": "mcp_server",
            "client": client,
            "name": SERVER,
            "transport": "stdio",
            "scope": "user",
            "config_path": path,
            "uid": str(host.uid),
            "user": host.user,
            "route": route,
            "server_id": server_id,
            "observed": observed,
        }

    rows = [
        mcp("claude_code", f"{home}/.claude.json", "mediated", SERVER, "1"),
        mcp("codex", f"{home}/.codex/config.toml", "unmediated"),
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
    ]
    return [item("inv_ai_governance_coverage", r, now) for r in rows]


def seed(admin: Any, devices: dict[str, Any], agents: dict[str, AgentClient]) -> None:
    admin.post("/api/ai/governance/policy", {"document": POLICY, "comment": "política de demonstração (fictícia)"})
    now = int(time.time())
    for host in GOVERNED:
        agents[host.name].post_items(calls(host, devices[host.name], now) + coverage(host, now))
    print(f"demo: governança ativa (3A) em {len(GOVERNED)} hosts: política {REV}, chamadas, cobertura e uma pendência")


def refresh(devices: dict[str, Any], agents: dict[str, AgentClient]) -> None:
    """Uma pendência nova (a anterior pode ter sido decidida ou vencido)."""
    host = GOVERNED[0]
    now = int(time.time())
    seq = 1000 + now % 100000
    agents[host.name].post_items([item("exec_ai_tool_calls", pending_row(host, devices[host.name], seq, now), now)])
    print(f"demo: nova chamada retida em {host.name} para aprovar")


# ----------------------------------------------------------------------------- recibos do agente simulado


def receipt(kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    if kind == "AiToolApproval":
        return {
            "approvalId": payload["approvalId"],
            "pendingId": payload["pendingId"],
            "accepted": True,
            "pendingFound": True,
        }
    scope = payload.get("scope", "host")
    target = payload.get("instance") or payload.get("session") or None
    lock = payload.get("op") == "lock"
    return {
        "lockId": payload["lockId"],
        "op": payload.get("op"),
        "scope": scope,
        "target": target,
        "applied": True,
        "activeLocks": 1 if lock else 0,
        "invalidatedApprovals": 1 if lock else 0,
        "refusedPending": 1 if lock else 0,
        "inFlightUnknown": ["cal-ficticia-em-voo"] if lock else [],
        "probe": {
            "decision": "deny" if lock else "allow",
            "reason": "locked" if lock else "rule",
            "forwarded": not lock,
        },
        "at": int(time.time()),
    }
