"""O elo entre a chamada retida e a conversa que a pediu (contrato C3): por ``governance_call_id``, no mesmo host e na
mesma organização, sem nenhum valor de argumento na resposta."""

import json
import time
import uuid
from datetime import datetime

from openedr import ai_conversations as conv
from openedr import ai_governance
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_conversations import _feed, agent_row
from tests.test_ai_governance_active import FULL, _call_row, _calls, _inbox, _snapshot

VALUE = "ramo-confidencial-7f3a"
ARGS = json.dumps({"repo": "acme/api", "branch": VALUE})


def _org(api, gw, batch: int = 1):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-ia-01")
    _snapshot(device["device_id"], FULL)
    return {
        "tenant": tenant,
        "device": device,
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "responder": login(api, make_user(tenant, "responder")[1]),
        "batch": iter(range(batch, 1000)),
    }


def _conversation(gw, org, session: str, call_id: str, device=None, **over):
    row = agent_row(
        session, 3, "tool_call", ARGS, tool_name="delete_branch", mcp_server="github", decision="ask:pending",
        governance_call_id=call_id, **over,
    )  # fmt: skip
    assert _feed(gw, device or org["device"], [ar.item(conv.FEED, row)], next(org["batch"]))["accepted"] == 1


def _pending(n: int) -> str:
    return f"pnd-{n:024d}"


def test_a_held_call_points_to_its_conversation_and_never_to_the_values(api, gw, monkeypatch):
    mine, other = _org(api, gw), _org(api, gw)
    second_host = enroll(gw, make_enrollment_token(mine["tenant"]), hostname="estacao-ia-02")
    ids = [f"cal-{uuid.uuid4().hex[:12]}" for _ in range(4)]
    _calls(gw, mine, [_call_row(mine, call_id=c, pending_id=_pending(i), seq=i + 1) for i, c in enumerate(ids)])
    session = f"sess-{uuid.uuid4().hex[:8]}"
    # a mesma chamada na sessão própria do gateway: vale a do cliente
    _conversation(gw, mine, "", ids[0], source="gateway", event_id=uuid.uuid4().hex)
    _conversation(gw, mine, session, ids[0])
    # só metadados: a conversa existe, o texto não
    meta = agent_row(
        session, 9, "tool_call", None, tool_name="delete_branch", decision="ask:pending", governance_call_id=ids[1],
        capture_mode="metadata",
    )  # fmt: skip
    _feed(gw, mine["device"], [ar.item(conv.FEED, meta)], next(mine["batch"]))
    # o mesmo id de chamada em outro host e em outra organização não é a mesma chamada
    _conversation(gw, mine, "sessao-de-outro-host", ids[2], device=second_host)
    _conversation(gw, other, "sessao-de-outra-organizacao", ids[2])

    items = {i["call_id"]: i for i in _inbox(api, mine)}
    key = conv.session_key(str(mine["tenant"]), mine["device"]["device_id"], session)
    linked = items[ids[0]]["conversation"]
    assert set(linked) == {"session_key", "event_id", "has_content"}
    assert (linked["session_key"], linked["has_content"]) == (key, True)
    assert (items[ids[1]]["conversation"]["session_key"], items[ids[1]]["conversation"]["has_content"]) == (key, False)
    assert items[ids[2]]["conversation"] is None and items[ids[3]]["conversation"] is None
    # o event_id é o que a tela da sessão conhece
    detail = api.get(f"/api/ai/conversations/sessions/{key}", headers=auth(mine["analyst"])).json()
    assert len(linked["event_id"]) == 64
    assert linked["event_id"] in {e["event_id"] for e in detail["events"]}
    # o papel que decide também não recebe valor nenhum: só o resumo redigido
    raw = api.get("/api/ai/governance/approvals/pending", headers=auth(mine["responder"])).text
    assert VALUE not in raw and "acme/api" not in raw and '"branch"' in raw

    # consultas fixas: nem o data lake nem o banco crescem com o número de pendências
    reads = []
    real = conv._q
    monkeypatch.setattr(conv, "_q", lambda *a: reads.append(1) or real(*a))
    _inbox(api, mine)
    assert len(reads) == 2

    # o armazenamento das conversas fora do ar não derruba a aprovação
    def down(*_a, **_k):
        raise ApiError(503, "datalake_unavailable", "x")

    monkeypatch.setattr(conv, "_q", down)
    got = api.get("/api/ai/governance/approvals/pending", headers=auth(mine["analyst"])).json()
    assert got["available"] is True and got["total"] == 4 and got["conversations_available"] is False
    assert all(i["conversation"] is None for i in got["items"])


def test_the_count_of_the_overview_is_the_total_of_the_inbox(api, gw):
    org = _org(api, gw)
    _calls(gw, org, [_call_row(org, pending_id=_pending(i), seq=i + 1, rule_id="x") for i in range(3)])
    got = api.get("/api/ai/governance/approvals/pending", headers=auth(org["analyst"])).json()
    with session_scope() as db:
        total, oldest = ai_governance.pending_summary(db, org["tenant"])
    assert total == got["total"] == 3 and oldest == min(i["pending_at"] for i in got["items"])


def test_a_cut_inbox_keeps_the_calls_that_expire_first(api, gw, monkeypatch):
    org = _org(api, gw)
    ages = (30, 240, 120)
    rows = [
        _call_row(org, pending_id=_pending(i), seq=i + 1, rule_id="x", at=str(int(time.time()) - age))
        for i, age in enumerate(ages)
    ]
    _calls(gw, org, rows)
    monkeypatch.setattr(ai_governance, "PAGE_MAX", 2)
    got = api.get("/api/ai/governance/approvals/pending", headers=auth(org["analyst"])).json()
    assert got["total"] == 3 and [i["pending_id"] for i in got["items"]] == [_pending(1), _pending(2)]
    assert [i["expires_at"] for i in got["items"]] == sorted(i["expires_at"] for i in got["items"])
    assert abs((utc_now() - datetime.fromisoformat(got["now"])).total_seconds()) < 60, "a hora do servidor"


def test_a_removed_host_leaves_the_inbox(api, gw):
    org = _org(api, gw)
    _calls(gw, org, [_call_row(org, pending_id=_pending(1))])
    assert len(_inbox(api, org)) == 1
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(org["device"]["device_id"]))
        assert device is not None
        device.state, device.deleted_at = "revoked", utc_now()
    assert _inbox(api, org) == []
