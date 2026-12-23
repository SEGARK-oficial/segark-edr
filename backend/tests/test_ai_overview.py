"""Visão geral da governança de IA (contrato C4): cada número é o ``total`` da lista que ele abre, por organização; a
parte que falha vira ``null`` e as outras seguem; o número de consultas não cresce com os dados.

Dados fictícios (hosts, pessoas e agentes inventados para o teste).
"""

import json
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, update

from openedr import ai_conversations as conv
from openedr import ai_inventory, ai_overview, ai_supply_chain, clickhouse
from openedr.db import get_engine, session_scope
from openedr.http import ApiError
from openedr.models import Device, DevicePolicy, ExecTrustProposal
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_conversations import _feed, agent_row
from tests.test_ai_governance import INSTANCE, _change
from tests.test_ai_governance_active import FULL, _call_row, _calls, _doc
from tests.test_ai_response import _containment, _post, _ready, _snapshot, org  # noqa: F401

SIGNAL = json.dumps([{"kind": "injection_instruction", "count": 1}])
LISTS = {
    "containments_to_authorize": ("/api/ai/containments", {"state": "awaiting_approval"}),
    "approvals": ("/api/ai/governance/approvals/pending", {}),
    "responses_open": ("/api/ai/response-orders", {"open": "true"}),
    "exceptions": ("/api/ai/exec-trust/exceptions", {"state": "pending"}),
    "reassessments": ("/api/ai/supply-chain/assessments", {"status": "open"}),
}


def _get(api, org, url: str, **params: Any) -> dict[str, Any]:  # noqa: F811
    r = api.get(url, params=params, headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    return r.json()


def _total(api, org, url: str, **params: Any) -> int:  # noqa: F811
    """O ``total`` da lista, conferido com os itens dela."""
    got = _get(api, org, url, **params)
    assert got["total"] == len(got["items"])
    return got["total"]


def _host(gw, org, name: str, policy: dict[str, str] | None = None) -> dict[str, Any]:  # noqa: F811
    device = enroll(gw, make_enrollment_token(org["tenant"]), hostname=name)
    if policy is not None:
        _snapshot(device["device_id"], policy)
    return device


def _talk(gw, org, device: dict[str, Any], rows: list[dict[str, str]]) -> None:  # noqa: F811
    got = _feed(gw, device, [ar.item(conv.FEED, r) for r in rows], next(org["batch"]))
    assert got["accepted"] == len(rows)


def _assert_every_number_opens_its_list(api, org, days: int = 7) -> dict[str, Any]:  # noqa: F811
    got = _get(api, org, "/api/ai/overview", days=days)
    assert (got["available"], got["unavailable"], got["window_days"]) == (True, [], days)
    for name, (url, params) in LISTS.items():
        assert got["pending"][name] == _total(api, org, url, **params), name
    proposals = _get(api, org, "/api/ai/exec-trust/proposals")["items"]
    assert got["pending"]["profile_proposals"] == sum(1 for p in proposals if p["status"] == "pending")

    c, hosts = got["coverage"], "/api/ai/overview/hosts"
    assert c["hosts_total"] == _total(api, org, hosts, days=days)
    by_state = {s: _total(api, org, hosts, days=days, state=s) for s in ("governed", "observed_only", "not_reporting")}
    assert (c["hosts_governed"], c["hosts_observed_only"]) == (by_state["governed"], by_state["observed_only"])
    assert by_state["not_reporting"] == c["hosts_total"] - c["hosts_reporting"]
    assert sum(by_state.values()) == c["hosts_total"]
    items = _get(api, org, hosts, days=days)["items"]
    assert c["hosts_with_ai"] == sum(1 for h in items if h["with_ai"])
    assert c["sources_incomplete"] == len(_get(api, org, "/api/ai/health")["items"])
    assert c["sources_incomplete"] == sum(h["sources_incomplete"] for h in items)
    assert c["browsers_uncovered"] == _get(api, org, "/api/ai/browser/coverage")["not_covered"]

    for name in ("added", "changed", "removed"):
        assert got["changes"][name] == _total(api, org, "/api/ai/changes", days=days, change=name), name
        assert got["changes"][name] == sum(d[name] for d in got["changes"]["series"])
    assert got["changes"]["high_risk"] == _total(api, org, "/api/ai/changes", days=days, risk="high")

    sessions = "/api/ai/conversations/sessions"
    assert got["sessions"]["total"] == _total(api, org, sessions, days=days)
    for name in ("sensitive", "destructive", "denied"):
        assert got["sessions"][name] == _total(api, org, sessions, days=days, risk=name), name

    a = got["agents"]
    assert a["total"] == sum(a["by_risk"].values()) and len(a["items"]) == min(a["total"], ai_overview.ITEMS_MAX)
    risks = {**ai_overview._SESSION_REASONS}
    for i in a["items"]:
        assert i["sessions"] == _total(api, org, sessions, days=days, client=i["key"]), i["key"]
        reasons = {r["code"]: r["count"] for r in i["reasons"]}
        for code, risk in risks.items():
            assert reasons.get(code, 0) == _total(api, org, sessions, days=days, client=i["key"], risk=risk), code
        high = _total(api, org, "/api/ai/assets", client=i["key"], risk="high")
        assert reasons.get("high_risk_assets", 0) == high
        assert i["risk"] == ai_overview.agent_risk(reasons)
    order = [ai_overview.RISKS.index(i["risk"]) for i in a["items"]]
    assert order == sorted(order)
    return got


def test_the_risk_of_an_agent_is_only_its_reasons():
    risk = ai_overview.agent_risk
    assert risk({}) == risk({"denied_calls": 0}) == "none"
    assert risk({"sensitive_data": 900}) == "low", "volume não muda a faixa"
    for reason in ai_overview.STRONG:
        assert risk({reason: 1}) == risk({reason: 50, "sensitive_data": 3}) == "medium"
    assert risk({"denied_calls": 1, "injection_signals": 1}) == "high"
    assert set(ai_overview.REASONS) == {
        "denied_calls", "destructive_calls", "sensitive_data", "high_risk_assets", "detections", "injection_signals",
    }  # fmt: skip
    assert [ai_overview.agent_name(k) for k in ("claude_code", "agente_ficticio", "exemplo_web")] == [
        "Claude Code",
        "Agente Ficticio",
        "Exemplo (web)",
    ]


@pytest.fixture
def busy(api, gw, org):  # noqa: F811
    """Uma organização com um pouco de tudo, e outra com dados que não podem aparecer nela."""
    main, now = org["device"], int(time.time()) - 60
    silent = _host(gw, org, "servidor-calado")
    talks = _host(gw, org, "estacao-que-conversa")
    announced = _host(gw, org, "estacao-que-anuncia", {**FULL, "aiGovernance": "1"})
    gone = _host(gw, org, "estacao-excluida")

    # a resposta coordenada deixa a contenção dela à espera do segundo operador
    order = _ready(api, gw, org, identity=False)
    assert order["state"] == "awaiting_approval"
    _calls(gw, org, [_call_row(org)])
    r = api.post(
        "/api/ai/exec-trust/exceptions",
        json={"match": {"path": "/home/ficticio/bin/relatorio"}, "reason": "fechamento (fictício)", "valid_days": 7},
        headers=auth(org["analyst"]),
    )
    assert r.status_code == 201, r.text
    with session_scope() as db:
        db.add(
            ExecTrustProposal(
                tenant_id=org["tenant"],
                sequence=1,
                status="pending",
                base_rev="r",
                new_rev="r2",
                document={},
                diff={},
                source={},
                digest="0" * 64,
                created_at=utc_now() - timedelta(days=2),
            )
        )

    rows = [
        ar.item("inv_ai_asset_changes", _change("added", "mcp_server:a", risk="high"), now - 90),
        ar.item("inv_ai_asset_changes", _change("changed", "mcp_server:a", risk="high", changed_aspects="tools"), now),
        ar.item("inv_ai_asset_changes", _change("added", "mcp_server:b", risk="low", client="cursor"), now),
        ar.item("inv_ai_asset_changes", _change("added", "model:c", risk="none", client="", asset_type="model"), now),
        ar.item("inv_ai_asset_changes", _change("removed", "mcp_server:d", client="vscode"), now),
        ar.item(
            "inv_ai_inventory_health",
            {"source": "mcp:user:1001", "status": "truncated", "parent": "", "_op": "added"},
            now,
        ),
        ar.item(
            "inv_ai_governance_coverage",
            {"_op": "snapshot", "kind": "client", "client": "claude_code", "name": "", "route": "hook_managed"},
            now,
        ),
    ]
    _post(gw, org, rows, main)
    s = uuid.uuid4().hex[:8]
    bash = {"tool_name": "Bash", "tool_call_id": "c-1"}
    _talk(
        gw,
        org,
        main,
        [
            agent_row(f"a-{s}", 1, "tool_call", '{"command":"rm -rf /srv/x"}', decision="deny:refused", **bash),
            agent_row(f"b-{s}", 1, "tool_result", "página", signals=SIGNAL, **bash),
            agent_row(f"c-{s}", 1, "user", "oi", instance=INSTANCE),
        ],
    )
    other_client = {"client": "codex", "instance": "", "user": json.dumps({"id": "1002", "name": "bruno.costa"})}
    _talk(gw, org, talks, [agent_row(f"d-{s}", 1, "user", "o CPF é 529.982.247-25", **other_client)])
    _post(gw, org, [ar.item("inv_ai_asset_changes", _change("added", "mcp_server:z", client="windsurf"), now)], gone)
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(gone["device_id"]))
            .values(deleted_at=utc_now(), state="revoked")
        )

    other: dict[str, Any] = {"tenant": make_tenant(), "batch": iter(range(1, 1000))}
    other["device"] = _host(gw, other, "de-outra-organizacao", FULL)
    other["analyst"] = login(api, make_user(other["tenant"], "analyst")[1])
    _talk(gw, other, other["device"], [agent_row(f"x-{s}", 1, "user", "oi", client="aider")])
    _post(gw, other, [ar.item("inv_ai_asset_changes", _change("added", "mcp_server:y", client="opencode"), now)])
    _calls(gw, other, [_call_row(other)])
    return {**org, "silent": silent, "talks": talks, "announced": announced, "other": other, "order": order, "s": s}


def test_every_number_is_the_total_of_the_list_it_opens(api, gw, busy):
    got = _assert_every_number_opens_its_list(api, busy)
    p = got["pending"]
    assert (p["approvals"], p["containments_to_authorize"], p["responses_open"], p["exceptions"]) == (1, 1, 1, 1)
    assert p["profile_proposals"] == 1 and p["reassessments"] >= 1
    oldest = datetime.fromisoformat(got["generated_at"]) - datetime.fromisoformat(p["oldest_at"])
    assert oldest.days == 2, "a mais antiga é a proposta de dois dias atrás"
    c = got["coverage"]
    assert (c["hosts_total"], c["hosts_with_ai"], c["hosts_reporting"]) == (4, 2, 3)
    assert (c["hosts_governed"], c["hosts_observed_only"], c["sources_incomplete"]) == (0, 3, 1)
    agents = {i["key"]: i for i in got["agents"]["items"]}
    assert set(agents) == {"claude_code", "codex", "cursor"}, "removido, excluído e outra organização não contam"
    claude = agents["claude_code"]
    assert claude["risk"] == "high" and {r["code"] for r in claude["reasons"]} == {
        "detections", "injection_signals", "destructive_calls", "denied_calls", "high_risk_assets",
    }  # fmt: skip
    assert claude["reasons"][0] == {"code": "detections", "count": 1}
    assert (claude["hosts"], claude["sessions"], agents["codex"]["risk"], agents["cursor"]["risk"]) == (
        1, 3, "low", "none",
    )  # fmt: skip
    assert got["agents"]["new"] == 3
    assert _assert_every_number_opens_its_list(api, busy, days=1)["window_days"] == 1

    # a organização vizinha vê só o que é dela
    theirs = _assert_every_number_opens_its_list(api, busy["other"], days=30)
    assert {i["key"] for i in theirs["agents"]["items"]} == {"aider", "opencode"}
    assert (theirs["pending"]["approvals"], theirs["pending"]["responses_open"]) == (1, 0)
    assert theirs["coverage"]["hosts_total"] == 1

    # o painel mostra os mesmos números, a quem pode abrir as listas
    ai = _get(api, busy, "/api/dashboard")["ai"]
    assert ai == {"approvals": 1, "containments_to_authorize": 1, "agents_high_risk": got["agents"]["by_risk"]["high"]}
    viewer = login(api, make_user(busy["tenant"], "viewer")[1])
    assert api.get("/api/dashboard", headers=auth(viewer)).json()["ai"] is None
    for url in ("/api/ai/overview", "/api/ai/overview/hosts"):
        assert api.get(url, headers=auth(viewer)).status_code == 403
        assert api.get(url, params={"days": 5}, headers=auth(busy["analyst"])).status_code == 400

    # a contenção autorizada sai da fila, e a resposta cancelada deixa de estar em aberto
    oid = busy["order"]["id"]
    r = api.post(f"/api/ai/response-orders/{oid}/cancel", headers=auth(busy["first"]))
    assert r.status_code == 200, r.text
    p = _assert_every_number_opens_its_list(api, busy)["pending"]
    assert (p["containments_to_authorize"], p["responses_open"]) == (0, 0)


def test_a_host_is_governed_only_when_the_policy_enforces_there(api, gw, busy):
    def state(**over: str) -> dict[str, str]:
        _snapshot(busy["device"]["device_id"], {**FULL, "revApplied": "r-000042", **over})
        got = _assert_every_number_opens_its_list(api, busy)["coverage"]
        items = _get(api, busy, "/api/ai/overview/hosts")["items"]
        by_id = {h["device_id"]: h["state"] for h in items}
        assert got["hosts_governed"] == list(by_id.values()).count("governed")
        return by_id

    main = busy["device"]["device_id"]

    def save(rev: str, mode: str) -> None:
        r = api.post(
            "/api/ai/governance/policy", json={"document": _doc(rev=rev, mode=mode)}, headers=auth(busy["admin"])
        )
        assert r.status_code == 201, r.text
        with session_scope() as db:
            db.execute(
                update(DevicePolicy)
                .where(DevicePolicy.device_id == uuid.UUID(main))
                .values(status="signed", rev="r-000042")
            )

    save("2026-12-21.1", "audit")
    assert state()[main] == "observed_only", "auditoria registra, não impõe"
    save("2026-12-21.2", "enforce")
    got = state()
    assert got[main] == "governed"
    assert got[busy["announced"]["device_id"]] == "observed_only", "a política ainda não chegou"
    assert got[busy["talks"]["device_id"]] == "observed_only", "só conversa"
    assert got[busy["silent"]["device_id"]] == "not_reporting"
    assert state(revApplied="r-000041")[main] == "observed_only", "espera o agente"
    # sem nenhum cliente pelo gancho ou pelo gateway, a política aplicada não alcança nada
    row = {"_op": "snapshot", "kind": "client", "client": "claude_code", "name": "", "route": "hook_absent"}
    _post(gw, busy, [ar.item("inv_ai_governance_coverage", row, int(time.time()))], busy["device"])
    assert state()[main] == "observed_only"
    page = _get(api, busy, "/api/ai/overview/hosts", limit=1, offset=1)
    assert (page["total"], len(page["items"]), page["limit"], page["offset"]) == (4, 1, 1, 1)


def _down(*_a: Any, **_k: Any) -> Any:
    raise ApiError(503, "datalake_unavailable", "x")


def test_a_part_that_fails_is_null_and_the_rest_goes_on(api, busy, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(conv, "_q", _down)
        got = _get(api, busy, "/api/ai/overview")
        assert got["available"] is True and got["unavailable"] == ["agents", "coverage", "sessions"]
        assert set(got["sessions"].values()) == {None}
        assert got["agents"] == {"total": None, "new": None, "by_risk": dict.fromkeys(ai_overview.RISKS), "items": []}
        assert (got["coverage"]["hosts_total"], got["coverage"]["hosts_governed"]) == (4, None)
        assert got["coverage"]["sources_incomplete"] == 1 and got["changes"]["added"] == 3
        assert got["pending"]["approvals"] == 1
        assert _get(api, busy, "/api/dashboard")["ai"] is None
    with monkeypatch.context() as m:
        m.setattr(ai_inventory, "_lake", _down)
        got = _get(api, busy, "/api/ai/overview")
        assert got["unavailable"] == ["agents", "coverage", "changes"] and got["sessions"]["total"] == 4
        assert _get(api, busy, "/api/ai/overview/hosts") == {
            "available": False, "items": [], "total": 0, "limit": 50, "offset": 0,
        }  # fmt: skip
    monkeypatch.setattr(clickhouse, "tenant_query", _down)
    got = _get(api, busy, "/api/ai/overview")
    assert got["available"] is False
    assert got["unavailable"] == ["pending", "agents", "coverage", "changes", "sessions"]
    p = got["pending"]
    assert (p["approvals"], p["reassessments"], p["containments_to_authorize"], p["exceptions"]) == (None, None, 1, 1)


def test_a_long_queue_of_new_assessments_is_not_measured_yet_and_catches_up(api, busy, monkeypatch):
    monkeypatch.setattr(ai_supply_chain, "SUMMARY_SYNC_MAX", 0)
    got = _get(api, busy, "/api/ai/overview")
    assert got["pending"]["reassessments"] is None and got["unavailable"] == ["pending"]
    monkeypatch.undo()
    _assert_every_number_opens_its_list(api, busy)


def test_the_number_of_queries_does_not_grow_with_the_data(api, gw, busy, monkeypatch):
    lake: list[str] = []
    real = clickhouse.tenant_query

    def spy(tenant: str, sql: str, *a: Any, **k: Any) -> Any:
        assert tenant == str(busy["tenant"]) and "tenant_id" in sql, "toda consulta é da organização"
        lake.append(sql)
        return real(tenant, sql, *a, **k)

    monkeypatch.setattr(clickhouse, "tenant_query", spy)
    relational: list[str] = []

    def count(_c: Any, _cur: Any, statement: str, *_a: Any) -> None:
        relational.append(statement)

    def measure() -> tuple[int, int]:
        lake.clear()
        relational.clear()
        event.listen(get_engine(), "before_cursor_execute", count)
        try:
            _get(api, busy, "/api/ai/overview")
        finally:
            event.remove(get_engine(), "before_cursor_execute", count)
        return len(lake), len(relational)

    measure()  # a primeira leitura abre as reavaliações novas
    before = measure()
    _get(api, busy, "/api/ai/supply-chain/assessments")
    for n in range(3):
        device = _host(gw, busy, f"estacao-extra-{n}", FULL)
        _talk(gw, busy, device, [agent_row(f"m{n}-{busy['s']}", 1, "user", "oi", client=f"agente_{n}")])
        _calls(gw, busy, [_call_row(busy, pending_id=f"pnd-{n:024d}", seq=n + 5)])
    assert measure() == before
    assert before[0] <= 20 and before[1] <= 40


def test_the_filters_by_state_agree_with_the_state_of_each_order(api, gw, busy):
    everything = _get(api, busy, "/api/ai/containments")["items"]
    seen = {i["state"] for i in everything}
    for state in ("planning", "awaiting_approval", "plan_failed", "cancelled", "confirmed"):
        got = _get(api, busy, "/api/ai/containments", state=state)
        assert got["total"] == sum(1 for i in everything if i["state"] == state), state
    assert seen == {"awaiting_approval"}
    r = api.get("/api/ai/containments", params={"state": "outro"}, headers=auth(busy["analyst"]))
    assert r.status_code in (400, 422)
    # o plano vence em minutos: sai da fila sem ninguém mexer nele
    plan = _containment(busy["order"]).plan_action_id
    from openedr.models import Action

    with session_scope() as db:
        db.execute(update(Action).where(Action.id == plan).values(completed_at=utc_now() - timedelta(minutes=16)))
    assert _get(api, busy, "/api/ai/containments", state="awaiting_approval")["total"] == 0
    assert _get(api, busy, "/api/ai/containments", state="plan_expired")["total"] == 1


def test_every_browser_app_has_the_same_name_in_the_extension_the_api_and_the_console():
    root = Path(__file__).resolve().parents[2]
    apps = json.loads((root / "extensions/navegador-ia/catalogo.json").read_text(encoding="utf-8"))["apps"]
    console = (root / "web/src/pages/ai/conversationLabels.ts").read_text(encoding="utf-8")
    for app in apps:
        assert ai_overview._NAMES.get(app["id"]) == app["name"], app["id"]
        assert f"  {app['id']}: '{app['name']}',\n" in console, app["id"]
