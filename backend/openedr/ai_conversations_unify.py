"""Unificação por turno das fontes de uma sessão de IA (contrato do agente ``docs/contratos/conversas-ia.md`` §1 e §2).

O agente descreve a mesma conversa por mais de uma fonte: o transcript do cliente, o gancho (``hook``) e o gateway
MCP. Cada fonte tem o seu ``event_id`` (o ``source`` entra no hash), então a mesma pergunta, a mesma chamada e o mesmo
resultado chegam duas ou três vezes. Aqui eles viram **um item** com ``sources`` e os ``event_ids`` de origem
(preservados para a auditoria e a exportação).

Chaves de junção (as do contrato):

* chamada e resultado: ``session_id`` + ``tool_call_id`` (o ``tool_use_id`` do cliente, o mesmo no transcript e no
  gancho). O gancho que repete o mesmo ``tool_use_id`` com **outros argumentos** (o ``ToolSearch`` normalizado, §0.1)
  tem ``event_id`` próprio, filho do primeiro: entra no mesmo item, que fica com ``args_changed``. A repetição
  idêntica tem o mesmo ``event_id`` e já some na deduplicação do armazenamento;
* pergunta e resposta: ``session_id`` + ``role`` + ``content_sha256`` + janela curta (:data:`TEXT_WINDOW_MS`), no
  máximo um evento de cada fonte por item (a mesma pergunta repetida de propósito continua sendo dois itens);
* gateway: o evento do gateway mora na sessão do próprio gateway (``gw:<processo>``) e o ``tool_call_id`` dele é o id
  JSON-RPC. Ele se junta à chamada da mesma **instância** pelo servidor e nome da ferramenta, pelo hash dos argumentos
  e pelo horário (:func:`attach_gateway`); o resultado do gateway segue a chamada pelo ``parent_id``.

Prioridades: a decisão da governança vem do gancho e do gateway (a mais restritiva vale; empate, o gateway, que é o
último a decidir); argumentos, resposta e tokens vêm do transcript quando ele os tem (o que o modelo pediu e recebeu),
senão da outra fonte. ``SessionStart`` e ``SessionEnd`` viram marcos (:func:`unify` devolve ``milestones``), não turnos.

Tudo aqui é puro (sem banco): a leitura em ``openedr.ai_conversations`` monta os eventos e chama :func:`unify`.
"""

from datetime import datetime
from typing import Any

# Pergunta e resposta: o transcript e o gancho registram o mesmo texto com milissegundos de diferença (o instante é o
# do cliente nos dois). A janela só evita juntar a mesma frase repetida muito depois sem o par da outra fonte.
TEXT_WINDOW_MS = 60_000
# Gateway ↔ chamada da instância: o gateway recebe a chamada logo depois do gancho (milissegundos na bancada).
GATEWAY_WINDOW_MS = 10_000
GATEWAY_LOOSE_MS = 2_000  # sem o hash dos argumentos igual, só o nome e um horário bem próximo

MILESTONE_KINDS = ("session_start", "session_end")
CALL_ROLES = ("tool_call", "subagent")
SOURCE_ORDER = ("transcript", "hook", "gateway", "extension")
# quem fala primeiro em cada campo (o primeiro que tiver)
CONTENT_PRIORITY = {
    "tool_call": ("transcript", "hook", "gateway", "extension"),
    "subagent": ("transcript", "hook", "gateway", "extension"),
    "tool_result": ("transcript", "gateway", "hook", "extension"),
}
TEXT_PRIORITY = ("transcript", "hook", "gateway", "extension")
DECISION_PRIORITY = ("gateway", "hook", "transcript", "extension")
# a decisão mais restritiva vale para o item
DECISION_RANK = {"deny": 6, "would_deny": 5, "ask": 4, "would_ask": 3, "audit": 2, "allow": 1, "": 0}
CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1, "none": 0, "": 0}


def _ms(ts: str) -> int:
    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)


def _has_text(e: dict[str, Any]) -> bool:
    return e["content_state"] in ("shown", "restricted")


def _is_thinking(e: dict[str, Any]) -> bool:
    return e.get("content_kind") in ("thinking", "summary")


def is_milestone(e: dict[str, Any]) -> bool:
    return e["role"] == "system" and e.get("content_kind") in MILESTONE_KINDS


def _pick(members: list[dict[str, Any]], order: tuple[str, ...], test: Any = None) -> dict[str, Any] | None:
    ranked = sorted(
        members, key=lambda e: (order.index(e["source"]) if e["source"] in order else len(order), e["_ms"], e["seq"])
    )
    for e in ranked:
        if test is None or test(e):
            return e
    return None


def _merge_counts(members: list[dict[str, Any]], field: str) -> list[dict[str, Any]]:
    """Máscaras e detecções do item: o maior número por tipo entre as fontes (a mesma chave mascarada no transcript e
    no gancho é uma chave, não duas)."""
    out: dict[str, int] = {}
    for e in members:
        for r in e.get(field) or []:
            out[r["kind"]] = max(out.get(r["kind"], 0), int(r["count"]))
    return [{"kind": k, "count": n} for k, n in sorted(out.items())]


class _Item:
    __slots__ = ("key", "members", "role")

    def __init__(self, key: Any, role: str) -> None:
        self.key, self.role, self.members = key, role, []

    @property
    def sources(self) -> set[str]:
        return {e["source"] for e in self.members}

    @property
    def first_ms(self) -> int:
        return min(e["_ms"] for e in self.members)


def _text_match(items: list[_Item], e: dict[str, Any]) -> _Item | None:
    """O item de pergunta ou resposta de outra fonte com o mesmo hash, na janela: o mais próximo no tempo."""
    best, gap = None, TEXT_WINDOW_MS + 1
    for it in items:
        if it.role != e["role"] or e["source"] in it.sources:
            continue
        head = it.members[0]
        if head["content_sha256"] != e["content_sha256"] or _is_thinking(head) != _is_thinking(e):
            continue
        d = abs(head["_ms"] - e["_ms"])
        if d <= TEXT_WINDOW_MS and d < gap:
            best, gap = it, d
    return best


def _group(events: list[dict[str, Any]]) -> list[_Item]:
    items: list[_Item] = []
    by_key: dict[Any, _Item] = {}
    item_of: dict[str, _Item] = {}  # event_id de armazenamento -> item
    texts: list[_Item] = []
    for e in events:
        role, call_id = e["role"], e["tool_call_id"]
        # o gateway na própria sessão: o id JSON-RPC se repete entre conexões, a chamada da governança é única. O
        # gateway juntado à sessão do cliente (attach_gateway) já traz o tool_call_id do cliente.
        own_gw = e["source"] == "gateway" and "gateway_call_id" not in e
        key: Any = None
        if role in CALL_ROLES and call_id:
            key = ("gwcall", e.get("governance_call_id") or call_id) if own_gw else ("call", call_id)
        elif role == "tool_result" and call_id:
            key = ("gwresult", e.get("governance_call_id") or call_id) if own_gw else ("result", call_id)
        elif role == "tool_result" and e["parent_id"] in item_of and item_of[e["parent_id"]].role in CALL_ROLES:
            # gancho sem tool_call_id: o resultado segue a chamada pelo pai
            parent = item_of[e["parent_id"]]
            pk = parent.key
            key = ("result", pk[1]) if isinstance(pk, tuple) and pk[0] == "call" else ("result-of", id(parent))
        elif role in ("user", "assistant", "system") and e["content_sha256"]:
            hit = _text_match(texts, e)
            if hit is not None:
                hit.members.append(e)
                item_of[e["event_id"]] = hit
                continue
        if key is not None and key in by_key:
            it = by_key[key]
        else:
            it = _Item(key, role)
            items.append(it)
            if key is not None:
                by_key[key] = it
            elif role in ("user", "assistant", "system"):
                texts.append(it)
        it.members.append(e)
        item_of[e["event_id"]] = it
    return items


def _decision(members: list[dict[str, Any]]) -> tuple[str, str, str, list[dict[str, Any]]]:
    decisions = [
        {"source": e["source"], "decision": e["decision"], "state": e["decision_state"], "event_id": e["event_id"]}
        for e in sorted(members, key=lambda e: (SOURCE_ORDER.index(e["source"]), e["_ms"]))
        if e["decision"] or e["decision_state"]
    ]
    best = None
    for e in members:
        if not e["decision"]:
            continue
        rank = (DECISION_RANK.get(e["decision"], 0), -DECISION_PRIORITY.index(e["source"]), -e["_ms"])
        if best is None or rank > best[0]:
            best = (rank, e)
    if best is None:
        # o tool_result do gateway traz só o estado final (completed, failed…)
        state = next((d["state"] for d in decisions if d["state"]), "")
        return "", state, "", decisions
    e = best[1]
    return e["decision"], e["decision_state"], e["source"], decisions


def _build(it: _Item) -> dict[str, Any]:
    m = it.members
    role = it.role
    order = CONTENT_PRIORITY.get(role, TEXT_PRIORITY)
    body = _pick(m, order, _has_text) or _pick(m, order)
    assert body is not None
    usage = _pick(m, TEXT_PRIORITY, lambda e: bool(e["tokens"]))
    model = _pick(m, TEXT_PRIORITY, lambda e: bool(e["model"]))
    named = _pick(m, ("transcript", "hook", "gateway", "extension"), lambda e: bool(e["tool_name"]))
    decision, state, decision_source, decisions = _decision(m)
    calls = [e for e in m if e["role"] in CALL_ROLES and e["content_sha256"]]
    # o processo da chamada: o do gateway (o servidor MCP que executou) vale mais que o do cliente
    proc = _pick(m, ("gateway", "hook", "transcript", "extension"), lambda e: bool(e["process_guid"]))
    conf = max(m, key=lambda e: CONFIDENCE_RANK.get(e["correlation_confidence"], 0))
    item = {
        "id": body["event_id"],
        "event_ids": [e["event_id"] for e in sorted(m, key=lambda e: (SOURCE_ORDER.index(e["source"]), e["_ms"]))],
        "sources": [s for s in SOURCE_ORDER if s in it.sources],
        "role": role,
        "content_kind": body["content_kind"],
        "ts": min(m, key=lambda e: e["_ms"])["ts"],
        "seq": body["seq"],
        "turn_id": "",
        "parent_id": "",
        "result_id": "",
        "call_id": "",
        "tool_name": named["tool_name"] if named else "",
        "tool_call_id": next((e["tool_call_id"] for e in m if e["tool_call_id"] and e["source"] != "gateway"), "")
        or body["tool_call_id"],
        "mcp_server": next((e["mcp_server"] for e in m if e["mcp_server"]), ""),
        "tool_identity": next((e["tool_identity"] for e in m if e["tool_identity"]), ""),
        "decision": decision,
        "decision_state": state,
        "decision_source": decision_source,
        "decisions": decisions,
        "governance_call_ids": sorted({e["governance_call_id"] for e in m if e["governance_call_id"]}),
        "is_error": any(e["is_error"] for e in m),
        "agent_id": next((e["agent_id"] for e in m if e["agent_id"]), ""),
        "native_id": next((e["native_id"] for e in m if e["native_id"]), ""),
        "model": model["model"] if model else "",
        "tokens": usage["tokens"] if usage else None,
        "content_event_id": body["event_id"],
        "content_source": body["source"],
        "content_len_original": body["content_len_original"],
        "content_sha256": body["content_sha256"],
        "truncated": body["truncated"],
        "content_state": body["content_state"],
        "content": body["content"],
        "args_changed": len({e["content_sha256"] for e in calls}) > 1,
        "redactions": _merge_counts(m, "redactions"),
        "detections": _merge_counts(m, "detections"),
        "injection": _merge_counts(m, "injection"),
        "dropped_before": max(e["dropped_before"] for e in m),
        "late_mask": any(e["late_mask"] for e in m),
        "stream": body["stream"],
        "destructive": any(e["destructive"] for e in m),
        "process_guid": proc["process_guid"] if proc else "",
        "correlation_confidence": conf["correlation_confidence"],
        "correlation_reason": conf["correlation_reason"],
        "capture_policy_rev": body["capture_policy_rev"],
        "capture_mode": "full" if any(e["capture_mode"] == "full" for e in m) else body["capture_mode"],
    }
    return item


def unify(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Os itens unificados, os marcos e os turnos de uma sessão.

    ``events``: os eventos da leitura (``event_id`` de armazenamento, ``producer_event_id``, ``parent_id`` já em id de
    armazenamento, ``turn_id`` do produtor). Não muda os eventos."""
    evs = sorted(({**e, "_ms": _ms(e["ts"])} for e in events), key=lambda e: (e["_ms"], e["seq"], e["event_id"]))
    milestones = [
        {
            "kind": e["content_kind"],
            "ts": e["ts"],
            "event_id": e["event_id"],
            "source": e["source"],
            "content_state": e["content_state"],
            "content": e["content"],
        }
        for e in evs
        if is_milestone(e)
    ]
    groups = _group([e for e in evs if not is_milestone(e)])
    built = [(it, _build(it)) for it in groups]
    item_of = {e["event_id"]: item for it, item in built for e in it.members}
    by_producer = {e.get("producer_event_id"): item for it, item in built for e in it.members}
    # resultado ↔ chamada
    for it, item in built:
        if item["role"] != "tool_result":
            continue
        call = None
        for e in it.members:
            p = item_of.get(e["parent_id"])
            if p is not None and p["role"] in CALL_ROLES:
                call = p
                break
        if call is None and item["tool_call_id"]:
            call = next(
                (c for _, c in built if c["role"] in CALL_ROLES and c["tool_call_id"] == item["tool_call_id"]), None
            )
        if call is not None and not call["result_id"]:
            call["result_id"], item["call_id"] = item["id"], call["id"]
    # pai (no mesmo item, não) e turno
    for it, item in built:
        for e in sorted(it.members, key=lambda e: SOURCE_ORDER.index(e["source"])):
            p = item_of.get(e["parent_id"]) if e["parent_id"] else None
            if p is not None and p is not item:
                item["parent_id"] = p["id"]
                break
    # turno: a pergunta unificada que o turn_id de algum evento de origem aponta (cada fonte tem o seu); sem ela, a
    # última pergunta antes do item
    members = {id(item): it.members for it, item in built}
    items = sorted((item for _, item in built), key=lambda i: (_ms(i["ts"]), i["seq"], i["id"]))
    current, turns = "", 0
    for item in items:
        if item["role"] == "user":
            current = item["id"]
            turns += 1
            item["turn_id"] = current
            continue
        owner = next(
            (
                t["id"]
                for e in members[id(item)]
                if e.get("turn_id") and (t := by_producer.get(e["turn_id"])) is not None and t["role"] == "user"
            ),
            "",
        )
        item["turn_id"] = owner or current
    return {"items": items, "milestones": milestones, "turns": turns}


def _gateway_matches(item: dict[str, Any], g: dict[str, Any]) -> bool:
    name, server = item["tool_name"], item["mcp_server"]
    gname = g["tool_name"]
    if not gname:
        return False
    if name == gname or name == f"mcp__{g['mcp_server']}__{gname}":
        return True
    return bool(server) and server == g["mcp_server"] and name.endswith(f"__{gname}")


def attach_gateway(
    events: list[dict[str, Any]], gateway: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Junta à sessão do cliente os eventos do gateway da mesma instância (que moram na sessão do gateway).

    Devolve os eventos do gateway que casaram, com o ``tool_call_id`` trocado pelo da chamada do cliente (o id
    JSON-RPC do gateway fica em ``gateway_call_id``), e os que não casaram. Uma chamada negada pelo gancho nunca chega
    ao gateway: não casa."""
    calls = [e for e in events if e["role"] in CALL_ROLES and e["tool_call_id"] and e["source"] != "gateway"]
    denied = {e["tool_call_id"] for e in calls if e["decision"] in ("deny", "would_deny")}
    taken: set[str] = set()
    by_call: dict[str, str] = {}  # event_id da chamada do gateway -> tool_call_id do cliente
    matched: list[dict[str, Any]] = []
    rest: list[dict[str, Any]] = []
    gws = sorted(gateway, key=lambda e: (_ms(e["ts"]), e["seq"]))
    for g in gws:
        if g["role"] not in CALL_ROLES:
            continue
        gms = _ms(g["ts"])
        best = None
        for c in calls:
            cid = c["tool_call_id"]
            if cid in taken or cid in denied or not _gateway_matches(c, g):
                continue
            d = abs(_ms(c["ts"]) - gms)
            same = bool(c["content_sha256"]) and c["content_sha256"] == g["content_sha256"]
            if d > GATEWAY_WINDOW_MS or (not same and d > GATEWAY_LOOSE_MS):
                continue
            rank = (0 if same else 1, d)
            if best is None or rank < best[0]:
                best = (rank, cid)
        if best is None:
            rest.append(g)
            continue
        taken.add(best[1])
        by_call[g["event_id"]] = best[1]
        matched.append({**g, "gateway_call_id": g["tool_call_id"], "tool_call_id": best[1]})
    for g in gws:
        if g["role"] in CALL_ROLES:
            continue
        cid = by_call.get(g["parent_id"])
        if cid is None:
            rest.append(g)
            continue
        matched.append({**g, "gateway_call_id": g["tool_call_id"], "tool_call_id": cid})
    return matched, rest


def counts(items: list[dict[str, Any]], milestones: list[dict[str, Any]], turns: int) -> dict[str, Any]:
    """Os números do resumo da sessão, sobre os itens unificados."""
    calls = [i for i in items if i["role"] == "tool_call"]
    red = _merge_totals(items, "redactions")
    det = _merge_totals(items, "detections")
    return {
        "events": len(items),
        "turns": turns,
        "tool_calls": len(calls),
        "denied": sum(1 for i in calls if i["decision"] in ("deny", "would_deny")),
        "destructive": sum(1 for i in items if i["destructive"]),
        "redactions": red,
        "detections": det,
        "injection": _merge_totals(items, "injection"),
        "truncated": sum(1 for i in items if i["truncated"]),
        "late_mask": sum(1 for i in items if i["late_mask"]),
        "milestones": len(milestones),
        "sources": [s for s in SOURCE_ORDER if any(s in i["sources"] for i in items)],
    }


def _merge_totals(items: list[dict[str, Any]], field: str) -> list[dict[str, Any]]:
    out: dict[str, int] = {}
    for i in items:
        for r in i.get(field) or []:
            out[r["kind"]] = out.get(r["kind"], 0) + r["count"]
    return [{"kind": k, "count": n} for k, n in sorted(out.items())]
