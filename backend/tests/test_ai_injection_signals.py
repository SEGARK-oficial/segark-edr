"""Sinais de injeção de instrução das conversas (contrato C6) e as contagens da lista de sessões: aceitar, guardar,
somar, expor como risco, sem confundir com dado sensível e sem recusar o agente antigo."""

import json
import time
import uuid

import pytest

from openedr import ai_conversations as conv
from tests import agent_rows as ar
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_conversations import _feed, agent_row

SIGNALS = [{"kind": "injection_instruction", "count": 2}, {"kind": "injection_hidden_text", "count": 1}]


def _parse(**over):
    row = agent_row("s", 1, "tool_result", "conteúdo da página", tool_name="WebFetch", tool_call_id="c-1", **over)
    return conv.parse_agent_row(row)


def test_signals_are_optional_strict_and_kept_without_content():
    assert _parse()["detections"] == {}  # agente antigo: sem o campo
    assert _parse(signals="")["detections"] == {} and _parse(signals="[]")["detections"] == {}
    event = _parse(signals=json.dumps(SIGNALS))
    assert event["detections"] == {"injection_instruction": 2, "injection_hidden_text": 1} and "signals" not in event
    # em ``metadata`` o sinal vem e o texto não
    meta = agent_row("s", 1, "tool_result", None, tool_name="WebFetch", capture_mode="metadata")
    event = conv.parse_agent_row({**meta, "signals": json.dumps(SIGNALS)})
    assert event["content"] is None and event["detections"]["injection_instruction"] == 2
    many = [{"kind": f"injection_k{i}", "count": 1} for i in range(17)]
    for bad in (
        "{}",
        "nao-json",
        json.dumps(many),
        json.dumps([{"kind": "injection_x"}]),
        json.dumps([{"kind": "cpf", "count": 1}]),  # não se passa por classificador da plataforma
        json.dumps([{"kind": "injection_x", "count": -1}]),
        json.dumps([{"kind": "injection_" + "x" * 31, "count": 1}]),
        json.dumps([{"kind": "injection_x", "count": 1, "text": "trecho"}]),
    ):
        with pytest.raises(conv.ConvError) as exc:
            _parse(signals=bad)
        assert exc.value.path.startswith("signals")
    assert len(_parse(signals=json.dumps(many[:16]))["detections"]) == 16


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-dev-01")
    return {"tenant": tenant, "device": device, "analyst": login(api, make_user(tenant, "analyst")[1])}


def _all(api, org, **params):
    """Todas as páginas da lista (duas sessões por vez), com o total e as contagens de cada uma."""
    items, cursor, seen = [], None, []
    while True:
        q = {**params, "limit": 2, **({"cursor": cursor} if cursor else {})}
        r = api.get("/api/ai/conversations/sessions", params=q, headers=auth(org["analyst"]))
        got = r.json()
        assert r.status_code == 200 and got["available"] is True, r.text
        items += got["items"]
        seen.append((got["total"], got["counts"]))
        cursor = got["next"]
        assert len(items) <= got["total"], "a página seguinte tem de avançar"
        if cursor is None:
            assert all(s == seen[0] for s in seen)  # a página não muda o total
            return items, seen[0][0], seen[0][1]


def test_the_totals_are_those_of_the_list_and_signals_are_a_risk_of_their_own(api, gw, org):
    s = uuid.uuid4().hex[:8]
    call = {"tool_name": "Bash", "tool_call_id": "c-1"}
    rows = [
        # só injeção: não é dado sensível
        agent_row(f"inj-{s}", 1, "tool_result", "página", signals=json.dumps(SIGNALS), **call),
        agent_row(f"inj-{s}", 2, "tool_result", "outra", signals=json.dumps(SIGNALS[:1]), tool_call_id="c-2"),
        agent_row(f"cpf-{s}", 1, "user", "o CPF é 529.982.247-25"),
        agent_row(f"apaga-{s}", 1, "tool_call", '{"command":"rm -rf /srv/x"}', decision="deny:refused", **call),
        agent_row(f"cpf2-{s}", 1, "user", "CPF 529.982.247-25", client="codex"),
        agent_row(f"limpa-{s}", 1, "user", "oi", client="codex"),
    ]
    assert _feed(gw, org["device"], [ar.item(conv.FEED, r) for r in rows], 1)["accepted"] == len(rows)
    items, total, counts = _all(api, org)
    assert total == len(items) == 5
    assert counts == {"sensitive": 2, "destructive": 1, "denied": 1, "injection_signals": 1}
    for risk in ("sensitive", "destructive", "denied", "injection_signals", "late_mask", "loss"):
        page, n, same = _all(api, org, risk=risk)
        assert len(page) == n == counts.get(risk, 0) and same == counts  # as contagens não dependem do risco pedido
        assert all(risk in i["signals"] for i in page)
    mine, n, counts = _all(api, org, client="codex")
    assert len(mine) == n == 2 and counts["sensitive"] == 1 and counts["destructive"] == 0
    assert _all(api, org, tool="Bash")[1] == 2

    [injected] = [i for i in items if "injection_signals" in i["signals"]]
    assert injected["injection"] == [
        {"kind": "injection_hidden_text", "count": 1},
        {"kind": "injection_instruction", "count": 4},
    ]
    assert injected["detections"] == [] and injected["signals"] == ["injection_signals"]
    detail = api.get(f"/api/ai/conversations/sessions/{injected['key']}", headers=auth(org["analyst"])).json()
    assert detail["session"]["injection"] == injected["injection"] and detail["session"]["detections"] == []
    first = min(detail["items"], key=lambda i: i["seq"])
    assert first["injection"] == sorted(SIGNALS, key=lambda x: x["kind"]) and first["detections"] == []
    assert [(r["signal"], r["count"]) for r in detail["risk"]] == [("injection_signals", 2)]


def test_no_session_is_lost_or_repeated_between_pages_of_the_same_second(api, gw, org):
    """O corte entre páginas leva os milissegundos: sem eles, as sessões do mesmo segundo sumiam da lista."""
    base = (int(time.time()) - 60) * 1000
    names = [f"p{n}-{uuid.uuid4().hex[:8]}" for n in range(7)]
    rows = [
        agent_row(s, 1, "user", "oi", ts=str(base + n * 100), observed_at=str(base + n * 100))
        for n, s in enumerate(names)
    ]
    assert _feed(gw, org["device"], [ar.item(conv.FEED, r) for r in rows], 1)["accepted"] == 7
    items, total, _counts = _all(api, org)
    assert total == 7 and [i["session_id"] for i in items] == names[::-1]


def test_a_failing_store_has_no_totals(api, org, monkeypatch):
    from openedr.http import ApiError

    def down(*_a, **_k):
        raise ApiError(503, "datalake_unavailable", "x")

    monkeypatch.setattr(conv, "_q", down)
    got = api.get("/api/ai/conversations/sessions", headers=auth(org["analyst"])).json()
    assert (got["available"], got["total"], got["counts"]) == (False, None, None)
