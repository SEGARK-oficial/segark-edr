"""Listas do inventário de IA (contrato C5): página, ordem, busca e contagens no data lake, do universo filtrado.

Dados fictícios (hosts, usuários e caminhos inventados para o teste).
"""

import time
import uuid

import pytest
from sqlalchemy import update

from openedr import ai_inventory, ai_supply_chain
from openedr.db import session_scope
from openedr.models import Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_governance import _change, _post

URL = "/api/ai/assets"
RISK = ("high", "medium", "low", "none", "")


def _asset(n: int, change: str = "added") -> dict[str, str]:
    kind = ("mcp_server", "instruction", "model")[n % 3]
    return _change(
        change,
        f"{kind}:/home/exemplo/p{n:02d}",
        asset_type=kind,
        name=f"Ativo-{n:02d}",
        path=f"/home/exemplo/p{n:02d}",
        client="claude_code" if n % 2 else "codex",
        risk=RISK[n % 5],
        source=f"fonte:{n % 4}",
    )


@pytest.fixture
def fleet(api, gw):
    """Três hosts (dois com o mesmo nome) com 20 ativos cada, e um excluído com mais 20."""
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    now = int(time.time())
    hosts = []
    for h, name in enumerate(("beta", "alfa", "Beta", "apagado")):
        device = enroll(gw, token, hostname=f"{name}-ficticio")
        hosts.append(device["device_id"])
        rows = [ar.item("inv_ai_asset_changes", _asset(n), now - 1000 - (n % 7)) for n in range(20)]
        rows.append(ar.item("inv_ai_asset_changes", _asset(3, "changed"), now - 500))
        rows.append(ar.item("inv_ai_asset_changes", _asset(4, "removed"), now - 400))
        if h == 0:
            for source, op, at in (("fonte:1", "added", 90), ("fonte:2", "added", 90), ("fonte:2", "removed", 80)):
                rows.append(
                    ar.item(
                        "inv_ai_inventory_health",
                        {"source": source, "status": "truncated", "parent": "", "_op": op},
                        now - at,
                    )
                )
        _post(gw, device, rows, batch_id=1)
    with session_scope() as db:
        db.execute(
            update(Device).where(Device.id == uuid.UUID(hosts[3])).values(deleted_at=utc_now(), state="deregistered")
        )
    analyst = auth(login(api, make_user(tenant, "analyst")[1]))
    return {"tenant": tenant, "hosts": hosts[:3], "deleted": hosts[3], "headers": analyst}


def _all(api, fleet, step: int = 7, **params) -> tuple[list[dict], dict]:
    """Todas as páginas, na ordem, e a última resposta."""
    items: list[dict] = []
    while True:
        r = api.get(URL, params={**params, "limit": step, "offset": len(items)}, headers=fleet["headers"])
        assert r.status_code == 200, r.text
        got = r.json()
        assert (got["limit"], got["offset"], got["truncated"]) == (step, len(items), False)
        items += got["items"]
        if not got["items"] or len(items) >= got["total"]:
            return items, got


@pytest.mark.parametrize("sort", ["risk", "name", "host", "last_change"])
@pytest.mark.parametrize("order", ["asc", "desc"])
def test_pages_cover_the_set_once_in_a_stable_order(api, fleet, sort, order):
    items, got = _all(api, fleet, sort=sort, order=order)
    assert got["total"] == len(items) == 57 == got["counts"]["all"]  # 3 hosts x 19, the deleted host left out
    keys = [(i["device_id"], i["asset_id"]) for i in items]
    assert len(set(keys)) == 57 and fleet["deleted"] not in {k[0] for k in keys}
    rank = {"high": 4, "medium": 3, "low": 2, "none": 1, "": 0}
    value = {
        "risk": lambda i: rank[i["risk"]],
        "name": lambda i: i["name"].lower(),
        "host": lambda i: i["hostname"].lower(),
        "last_change": lambda i: i["last_change_at"],
    }[sort]
    expected = sorted(items, key=lambda i: (i["device_id"], i["asset_id"]))
    expected.sort(key=value, reverse=order == "desc")
    assert keys == [(i["device_id"], i["asset_id"]) for i in expected]
    whole = api.get(URL, params={"sort": sort, "order": order}, headers=fleet["headers"]).json()
    assert [(i["device_id"], i["asset_id"]) for i in whole["items"]] == keys


def test_total_and_counts_are_of_the_filtered_set_not_of_the_page(api, fleet):
    everything, _ = _all(api, fleet, step=500)
    page = api.get(URL, params={"limit": 1}, headers=fleet["headers"]).json()
    assert len(page["items"]) == 1
    c = page["counts"]
    assert c["high_risk"] == sum(1 for i in everything if i["risk"] == "high")
    assert c["source_incomplete"] == sum(1 for i in everything if i["source_incomplete"]) == 5
    assert c["hosts"] == 3 and page["incomplete_sources"] == 1
    for kind, n in c["by_type"].items():
        assert api.get(URL, params={"type": kind, "limit": 1}, headers=fleet["headers"]).json()["total"] == n > 0
    high = api.get(URL, params={"risk": "high", "limit": 1}, headers=fleet["headers"]).json()
    assert high["total"] == c["high_risk"]
    changed = next(i for i in everything if i["change"] == "changed")
    assert changed["changes"] == 2 and changed["last_change_at"] > changed["first_reported"]


def test_the_search_reads_the_text_and_the_hostname(api, fleet):
    by_host, got = _all(api, fleet, q="BETA-fic")
    assert got["total"] == 38 and {i["hostname"] for i in by_host} == {"beta-ficticio", "Beta-ficticio"}
    assert got["counts"]["hosts"] == 2
    by_text, got = _all(api, fleet, q="ativo-1", sort="host")
    assert got["total"] == 30 and all("Ativo-1" in i["name"] for i in by_text)
    by_client, got = _all(api, fleet, client="codex", risk="high")
    assert got["total"] == len(by_client) and {(i["client"], i["risk"]) for i in by_client} == {("codex", "high")}
    assert api.get(URL, params={"q": "' OR 1=1 --"}, headers=fleet["headers"]).json()["total"] == 0
    beyond = api.get(URL, params={"offset": 1000}, headers=fleet["headers"]).json()
    assert beyond["items"] == [] and beyond["total"] == 57


def test_the_parameters_are_bounded(api, fleet):
    for bad in ({"sort": "path"}, {"order": "up"}, {"offset": -1}, {"offset": 100_001}, {"limit": 501}):
        assert api.get(URL, params=bad, headers=fleet["headers"]).status_code in (400, 422), bad


def test_the_device_filter_sends_its_smaller_side(monkeypatch):
    from openedr.search import Query

    present = {f"d{n:03d}" for n in range(100)}
    q = Query("t")
    assert ai_inventory._only_devices(q, present, present) == ("1", False)
    sql, cut = ai_inventory._only_devices(q, present - {"d001"}, present)
    assert sql.startswith("NOT (device_id IN") and not cut and ["d001"] in q.params.values()
    monkeypatch.setattr(ai_inventory, "DEVICES_MAX", 10)
    monkeypatch.setattr(ai_inventory, "DEVICES_CHUNK", 4)
    q = Query("t")
    sql, cut = ai_inventory._only_devices(q, {f"d{n:03d}" for n in range(50)}, present)
    sent = [v for v in q.params.values() if isinstance(v, list)]
    assert cut and [len(v) for v in sent] == [4, 4, 2] and not sql.startswith("NOT")  # cut, never a hidden device


def test_the_changes_list_filters_by_risk_and_leaves_deleted_hosts_out(api, fleet):
    url = "/api/ai/changes"
    got = api.get(url, params={"days": 7, "limit": 500}, headers=fleet["headers"]).json()
    assert got["total"] == len(got["items"]) == 66 and all(i["hostname"] for i in got["items"])
    high = api.get(url, params={"days": 7, "risk": "high", "limit": 500}, headers=fleet["headers"]).json()
    assert high["total"] == len(high["items"]) == sum(1 for i in got["items"] if i["risk"] == "high") > 0
    with session_scope() as db:
        s = ai_inventory.changes_summary(db, fleet["tenant"], 7)
    assert s["high_risk"] == high["total"]
    for kind in ("added", "changed", "removed"):
        listed = api.get(url, params={"days": 7, "change": kind}, headers=fleet["headers"]).json()["total"]
        assert s[kind] == listed == sum(d[kind] for d in s["series"])
    assert s["series"][-1]["day"] == utc_now().date().isoformat() and len(s["series"]) == 8


def test_the_ai_bom_has_every_asset_and_says_when_it_does_not(api, fleet, monkeypatch):
    monkeypatch.setattr(ai_inventory, "PAGE_MAX", 10)
    with session_scope() as db:
        doc = ai_supply_chain.aibom(db, fleet["tenant"])
        refs = [c["bom-ref"] for c in doc["components"] if c["bom-ref"].startswith("asset-")]
        assert len(refs) == len(set(refs)) == 57
        assert "segark:truncated" not in {p["name"] for p in doc["metadata"]["properties"]}
        monkeypatch.setattr(ai_supply_chain, "BOM_MAX", 20)
        doc = ai_supply_chain.aibom(db, fleet["tenant"])
    assert {"name": "segark:truncated", "value": "20/57"} in doc["metadata"]["properties"]
