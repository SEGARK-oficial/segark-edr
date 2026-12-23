"""Unificação por turno das fontes de uma sessão de IA (``openedr/ai_conversations_unify.py``), sem banco.

* Linhas reais (cenário f da bancada do agente, sessão real do Claude Code 2.1.353): cada sessão dá N itens sem
  duplicata, a chamada negada traz argumentos e decisão, as fontes estão certas e o gateway MCP da mesma instância se
  junta à chamada do cliente.
* Casos sintéticos: só transcript, só gancho, as duas fontes fora de ordem, o mesmo ``tool_use_id`` com argumentos
  novos (contrato do agente ``conversas-ia.md`` §0.1 e §2) e a repetição idêntica.

A integração (gateway → armazenamento → API, lista, busca e árvore) está em ``test_ai_conversations.py``.
"""

import hashlib
import json
import random
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from openedr import ai_conversations as conv
from openedr import ai_conversations_unify as unify

FIXTURE = Path(__file__).parent / "fixtures" / "agent" / "conversation_events_linux_sessao_real_f.jsonl"
SESSAO_1 = "59d78002-550c-4d18-8782-1a93cc61bd94"  # Bash: cat + curl permitido, rm negado pelo gancho
SESSAO_2 = "e18f5935-3823-41d4-be88-11a03f2b07b0"  # ToolSearch (argumentos normalizados) + MCP fs pelo gateway
SESSAO_3 = "cbee9ebc-101d-45e3-8ac4-101a5744d80e"  # MCP, sleep, MCP negado pela trava da instância


def detail_event(e: dict[str, Any]) -> dict[str, Any]:
    """O evento como ``session_detail`` o devolve (o id de armazenamento aqui é o do produtor com um prefixo)."""
    tokens = {
        k: e[f]
        for k, f in (
            ("input", "tokens_in"), ("output", "tokens_out"), ("cache_read", "tokens_cache_read"),
            ("cache_creation", "tokens_cache_creation"), ("reasoning", "tokens_reasoning"),
        )
        if e[f]
    }  # fmt: skip
    state = "metadata_only" if e["capture_mode"] == "metadata" else ("shown" if e["content"] else "absent")
    keep = (
        "role", "tool_name", "tool_call_id", "mcp_server", "tool_identity", "decision", "decision_state",
        "governance_call_id", "is_error", "content_kind", "native_id", "agent_id", "model", "content_len_original",
        "content_sha256", "truncated", "dropped_before", "late_mask", "stream", "destructive", "process_guid",
        "correlation_confidence", "correlation_reason", "capture_policy_rev", "capture_mode", "content",
    )  # fmt: skip
    return {
        "event_id": f"s{e['producer_event_id']}",
        "producer_event_id": e["producer_event_id"],
        "session_key": conv.session_ref(e),
        "source": e["source"],
        "ts": datetime.fromtimestamp(e["ts_ms"] / 1000, UTC).isoformat(),
        "seq": e["seq"],
        "turn_id": e["turn_id"],
        "parent_id": e["parent_id"],
        "tokens": tokens or None,
        "redactions": [{"kind": k, "count": n} for k, n in sorted(e["redactions"].items())],
        "detections": [{"kind": k, "count": n} for k, n in sorted(e["detections"].items())],
        "content_state": state,
        **{k: e[k] for k in keep},
    }


def storage_parents(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_producer = {e["producer_event_id"]: e["event_id"] for e in events}
    for e in events:
        e["parent_id"] = by_producer.get(e["parent_id"], "") if e["parent_id"] else ""
    return events


def real_sessions() -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for line in FIXTURE.read_text(encoding="utf-8").splitlines():
        e = conv.parse_agent_row(json.loads(line))
        out.setdefault(conv.session_ref(e), []).append(detail_event(e))
    return {k: storage_parents(v) for k, v in out.items()}


def unify_real(session: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    sessions = real_sessions()
    gateway = [e for k, evs in sessions.items() if k.startswith("gw:") for e in evs]
    events = sessions[session]
    linked, _ = unify.attach_gateway(events, gateway)
    return unify.unify(events + linked), events + linked


# ============================================================================ linhas reais


def test_real_session_gives_one_item_per_fact_with_both_sources():
    u, raw = unify_real(SESSAO_1)
    items = u["items"]
    assert len(raw) == 13
    assert [i["role"] for i in items] == ["user", "tool_call", "tool_result", "tool_call", "tool_result", "assistant"]
    assert u["turns"] == 1 and {i["turn_id"] for i in items} == {items[0]["id"]}
    # sem duplicata: cada evento de origem está em exatamente um item ou marco
    ids = [x for i in items for x in i["event_ids"]] + [m["event_id"] for m in u["milestones"]]
    assert sorted(ids) == sorted(e["event_id"] for e in raw)
    assert [i["sources"] for i in items] == [["transcript", "hook"]] * 4 + [["transcript"], ["transcript", "hook"]]
    # marcos, não turnos
    marks = [(m["kind"], m["content"]) for m in u["milestones"]]
    assert marks == [("session_start", "startup"), ("session_end", "other")]
    assert not any(i["role"] == "system" for i in items)
    # a resposta e os tokens vêm do transcript; o mesmo segredo mascarado nas duas fontes conta uma vez
    assert items[5]["content_source"] == "transcript" and items[5]["tokens"]["output"] == 174
    assert items[0]["redactions"] == [{"kind": "aws_access_key", "count": 1}]
    c = unify.counts(items, u["milestones"], u["turns"])
    assert (c["events"], c["turns"], c["tool_calls"], c["denied"], c["milestones"]) == (6, 1, 2, 1, 2)
    assert c["sources"] == ["transcript", "hook"]


def test_real_denied_call_carries_arguments_and_the_hooks_decision():
    u, _ = unify_real(SESSAO_1)
    rm = next(i for i in u["items"] if i["role"] == "tool_call" and i["decision"] == "deny")
    assert rm["sources"] == ["transcript", "hook"] and rm["decision_state"] == "refused"
    assert rm["decision_source"] == "hook" and rm["governance_call_ids"] == ["cal-0997393857effff86e9aa930"]
    assert json.loads(rm["content"])["command"] == "rm -f /srv/ficticio/canario-f.txt"
    assert rm["content_state"] == "shown" and rm["tool_call_id"].endswith("TxHriooj")
    res = next(i for i in u["items"] if i["id"] == rm["result_id"])
    assert res["call_id"] == rm["id"] and res["is_error"] and "PreToolUse:Bash hook error" in res["content"]
    # a decisão de cada fonte fica no item (o transcript não decide)
    assert [(d["source"], d["decision"]) for d in rm["decisions"]] == [("hook", "deny")]
    allowed = next(i for i in u["items"] if i["role"] == "tool_call" and i["decision"] == "allow")
    assert allowed["decision_state"] == "audited" and allowed["result_id"]


def test_real_gateway_of_the_same_instance_joins_the_mcp_call():
    u, raw = unify_real(SESSAO_2)
    items = u["items"]
    assert len(raw) == 17 and len(items) == 6 and u["turns"] == 1
    mcp = next(i for i in items if i["tool_name"] == "mcp__fs__read_text_file" and i["role"] == "tool_call")
    assert mcp["sources"] == ["transcript", "hook", "gateway"]
    # gancho allow:released, gateway allow:forwarded: o gateway é o último a decidir
    assert (mcp["decision"], mcp["decision_state"], mcp["decision_source"]) == ("allow", "forwarded", "gateway")
    assert mcp["tool_identity"] and mcp["process_guid"] == "b70808ff:93887:5929601"  # o processo do gateway
    res = next(i for i in items if i["id"] == mcp["result_id"])
    assert res["sources"] == ["transcript", "hook", "gateway"] and res["content_source"] == "transcript"
    assert res["redactions"] == [{"kind": "github_token", "count": 1}]
    # ToolSearch: o gancho disparou duas vezes com o mesmo tool_use_id, a segunda com o argumento normalizado
    ts = next(i for i in items if i["tool_name"] == "ToolSearch" and i["role"] == "tool_call")
    assert ts["args_changed"] and len(ts["event_ids"]) == 3 and ts["sources"] == ["transcript", "hook"]
    assert json.loads(ts["content"]) == {"query": "select:mcp__fs__read_text_file"}  # o que o modelo pediu


def test_real_denied_mcp_call_never_takes_the_gateway():
    u, _ = unify_real(SESSAO_3)
    calls = [i for i in u["items"] if i["role"] == "tool_call"]
    assert [(i["tool_name"], i["decision"]) for i in calls] == [
        ("ToolSearch", "allow"), ("mcp__fs__read_text_file", "allow"), ("Bash", "allow"),
        ("mcp__fs__read_text_file", "deny"),
    ]  # fmt: skip
    assert calls[1]["sources"] == ["transcript", "hook", "gateway"] and calls[3]["sources"] == ["transcript", "hook"]
    assert len(u["items"]) == 10 and u["turns"] == 1 and len(u["milestones"]) == 2


# ============================================================================ casos sintéticos

T0 = 1_797_863_700_000


def ev(source: str, role: str, n: int, content: str | None = None, at: int = 0, **over: Any) -> dict[str, Any]:
    raw = content or ""
    base = {
        "event_id": hashlib.sha256(f"{source}|{role}|{n}".encode()).hexdigest()[:32],
        "producer_event_id": hashlib.sha256(f"p|{source}|{role}|{n}".encode()).hexdigest()[:32],
        "session_key": "k",
        "source": source,
        "ts": datetime.fromtimestamp((T0 + at) / 1000, UTC).isoformat(),
        "seq": T0 + at if source == "hook" else n * 256,
        "turn_id": "",
        "parent_id": "",
        "role": role,
        "tool_name": "",
        "tool_call_id": "",
        "mcp_server": "",
        "tool_identity": "",
        "decision": "",
        "decision_state": "",
        "governance_call_id": "",
        "is_error": False,
        "content_kind": "text",
        "native_id": "",
        "agent_id": "",
        "model": "",
        "tokens": None,
        "content_len_original": len(raw.encode()),
        "content_sha256": hashlib.sha256(raw.encode()).hexdigest() if content is not None else "",
        "truncated": False,
        "redactions": [],
        "detections": [],
        "dropped_before": 0,
        "late_mask": False,
        "stream": "",
        "destructive": False,
        "process_guid": "",
        "correlation_confidence": "high",
        "correlation_reason": "peer_cred",
        "capture_policy_rev": "",
        "capture_mode": "full",
        "content_state": "shown" if content is not None else "absent",
        "content": content,
    }
    base.update(over)
    return base


def conversation(source: str, shift: int = 0) -> list[dict[str, Any]]:
    """Pergunta, resposta curta, uma chamada com resultado e a resposta final, como uma fonte a vê."""
    q = ev(source, "user", 1, "liste os arquivos", at=shift)
    a = ev(source, "assistant", 2, "Vou listar.", at=900 + shift, parent_id=q["event_id"])
    if source == "transcript":
        a["tokens"] = {"input": 10, "output": 5}
    call = ev(
        source, "tool_call", 3, '{"command":"ls"}', at=1000 + shift, tool_name="Bash", tool_call_id="toolu_1",
        parent_id=q["event_id"],
    )  # fmt: skip
    if source == "hook":
        call.update(decision="allow", decision_state="audited", governance_call_id="cal-1")
    res = ev(
        source, "tool_result", 4, "a.txt" if source == "transcript" else '{"stdout":"a.txt"}', at=1100 + shift,
        tool_name="Bash", tool_call_id="toolu_1", parent_id=call["event_id"],
    )  # fmt: skip
    end = ev(source, "assistant", 5, "Há um arquivo: a.txt.", at=2000 + shift, parent_id=q["event_id"])
    out = [q, call, res, end] if source == "hook" else [q, a, call, res, end]
    for e in out:
        e["turn_id"] = q["producer_event_id"]
    return out


def shape(u: dict[str, Any]) -> list[tuple[str, tuple[str, ...]]]:
    return [(i["role"], tuple(i["sources"])) for i in u["items"]]


def test_only_transcript():
    u = unify.unify(conversation("transcript"))
    assert shape(u) == [
        ("user", ("transcript",)), ("assistant", ("transcript",)), ("tool_call", ("transcript",)),
        ("tool_result", ("transcript",)), ("assistant", ("transcript",)),
    ]  # fmt: skip
    call = u["items"][2]
    assert call["decision"] == "" and call["result_id"] == u["items"][3]["id"] and u["turns"] == 1


def test_only_hook():
    u = unify.unify(conversation("hook"))
    assert shape(u) == [
        ("user", ("hook",)), ("tool_call", ("hook",)), ("tool_result", ("hook",)), ("assistant", ("hook",)),
    ]  # fmt: skip
    assert u["items"][1]["decision"] == "allow" and u["items"][1]["result_id"] == u["items"][2]["id"]


def test_both_sources_in_any_order_give_the_same_items():
    events = conversation("transcript") + conversation("hook", shift=4)
    expected = unify.unify(events)
    assert shape(expected) == [
        ("user", ("transcript", "hook")), ("assistant", ("transcript",)), ("tool_call", ("transcript", "hook")),
        ("tool_result", ("transcript", "hook")), ("assistant", ("transcript", "hook")),
    ]  # fmt: skip
    rng = random.Random(7)
    for _ in range(20):
        shuffled = events[:]
        rng.shuffle(shuffled)
        assert unify.unify(shuffled) == expected
    # o gancho antes do transcript no relógio: as mesmas junções
    early = conversation("transcript", shift=30) + conversation("hook")
    assert shape(unify.unify(early)) == shape(expected)
    call = expected["items"][2]
    assert call["decision"] == "allow" and call["content_source"] == "transcript"
    assert expected["items"][3]["content"] == "a.txt"  # o resultado que o modelo viu
    assert expected["items"][1]["tokens"] == {"input": 10, "output": 5}


def test_same_tool_use_id_with_new_arguments_is_one_call_with_the_variant():
    """Contrato do agente §0.1: o gancho repete o mesmo ``tool_use_id`` com o argumento normalizado; o agente dá a
    essa versão um ``event_id`` próprio (``tool:<id>#<hash>``), filho da primeira. É a mesma chamada."""
    t = ev("transcript", "tool_call", 1, '{"query":"x"}', tool_name="ToolSearch", tool_call_id="toolu_9")
    h1 = ev(
        "hook", "tool_call", 1, '{"query":"x"}', at=4, tool_name="ToolSearch", tool_call_id="toolu_9",
        decision="allow", decision_state="audited",
    )  # fmt: skip
    h2 = ev(
        "hook", "tool_call", 2, '{"max_results":5,"query":"x"}', at=9, tool_name="ToolSearch", tool_call_id="toolu_9",
        decision="allow", decision_state="audited", parent_id=h1["event_id"],
    )  # fmt: skip
    r = ev("transcript", "tool_result", 3, "ok", at=20, tool_name="ToolSearch", tool_call_id="toolu_9")
    u = unify.unify([h2, r, h1, t])
    assert shape(u) == [("tool_call", ("transcript", "hook")), ("tool_result", ("transcript",))]
    call = u["items"][0]
    assert call["args_changed"] and call["event_ids"] == [t["event_id"], h1["event_id"], h2["event_id"]]
    assert call["content"] == '{"query":"x"}' and call["result_id"] == u["items"][1]["id"]
    assert len(call["decisions"]) == 2
    # só o gancho, sem o transcript: ainda uma chamada, com o primeiro argumento
    u = unify.unify([h2, h1])
    assert len(u["items"]) == 1 and u["items"][0]["content"] == '{"query":"x"}' and u["items"][0]["args_changed"]


def test_identical_repetition_stays_two_facts_and_the_same_event_is_one():
    """A mesma pergunta repetida de propósito (dois turnos) continua sendo duas, cada uma com as duas fontes; o mesmo
    evento entregue de novo (pelo menos uma vez) tem o mesmo ``event_id`` e já some no armazenamento."""
    events = []
    for n, at in ((1, 0), (2, 30_000)):
        events.append(ev("transcript", "user", n, "continue", at=at))
        events.append(ev("hook", "user", n, "continue", at=at + 3))
    u = unify.unify(events)
    assert shape(u) == [("user", ("transcript", "hook")), ("user", ("transcript", "hook"))] and u["turns"] == 2
    # o mesmo texto só no gancho, muito depois (fora da janela): outro fato
    late = ev("hook", "user", 9, "continue", at=10 * 60_000)
    assert len(unify.unify([*events[:2], late])["items"]) == 2


def test_hook_result_without_tool_call_id_follows_the_call_by_its_parent():
    """O gancho sem ``tool_call_id`` (bancada j): o resultado entra no item do resultado da chamada-pai."""
    tc = ev("transcript", "tool_call", 1, "{}", tool_name="Read", tool_call_id="toolu_5")
    tr = ev("transcript", "tool_result", 2, "texto", at=10, tool_name="Read", tool_call_id="toolu_5")
    hc = ev("hook", "tool_call", 1, "{}", at=2, tool_name="Read", tool_call_id="toolu_5", decision="allow")
    hr = ev("hook", "tool_result", 2, "texto", at=12, tool_name="Read", parent_id=hc["event_id"])
    u = unify.unify([tc, tr, hc, hr])
    assert shape(u) == [("tool_call", ("transcript", "hook")), ("tool_result", ("transcript", "hook"))]


def test_metadata_only_and_restricted_content_still_join():
    t = ev("transcript", "user", 1, "segredo de negócio", content_state="restricted")
    t["content"] = None
    h = ev("hook", "user", 1, "segredo de negócio", at=3, content_state="restricted")
    h["content"] = None
    u = unify.unify([t, h])
    assert shape(u) == [("user", ("transcript", "hook"))] and u["items"][0]["content_state"] == "restricted"


def test_gateway_never_joins_a_call_of_another_tool_or_far_in_time():
    call = ev(
        "transcript", "tool_call", 1, '{"path":"/a"}', tool_name="mcp__fs__read_text_file", tool_call_id="toolu_7",
        mcp_server="fs",
    )  # fmt: skip
    other = ev(
        "gateway", "tool_call", 2, '{"path":"/a"}', at=5, tool_name="write_file", tool_call_id="2", mcp_server="fs"
    )
    far = ev(
        "gateway", "tool_call", 3, '{"path":"/a"}', at=60_000, tool_name="read_text_file", tool_call_id="3",
        mcp_server="fs",
    )  # fmt: skip
    near = ev(
        "gateway", "tool_call", 4, '{"path":"/a"}', at=8, tool_name="read_text_file", tool_call_id="4", mcp_server="fs"
    )
    linked, rest = unify.attach_gateway([call], [other, far, near])
    assert [g["event_id"] for g in linked] == [near["event_id"]] and linked[0]["tool_call_id"] == "toolu_7"
    assert linked[0]["gateway_call_id"] == "4" and {g["event_id"] for g in rest} == {other["event_id"], far["event_id"]}
