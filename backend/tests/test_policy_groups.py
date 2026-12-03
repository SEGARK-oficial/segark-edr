"""Server and workstation policies, device groups (static and dynamic) and why a policy applies (migration 0042)."""
# ruff: noqa: F811  (the org fixture comes from test_policies)

import uuid

from sqlalchemy import text

from openedr.db import session_scope
from openedr.models import Device
from tests.conftest import auth, login, make_tenant, make_user
from tests.test_policies import (  # noqa: F401  (org is a fixture)
    _chunk,
    _create,
    _effective,
    _order,
    _publish,
    _targets,
    _version,
    org,
)


def _set_device(device: dict, **values) -> None:
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        for k, v in values.items():
            setattr(d, k, v)


def _groups(api, token) -> dict[str, dict]:
    r = api.get("/api/device-groups", headers=auth(token))
    assert r.status_code == 200, r.text
    return {g["name"]: g for g in r.json()["items"]}


def _group(api, token, name, kind="static", rule=None, description=None):
    body = {"name": name, "kind": kind}
    if rule is not None:
        body["rule"] = rule
    if description is not None:
        body["description"] = description
    r = api.post("/api/device-groups", json=body, headers=auth(token))
    assert r.status_code == 201, r.text
    return r.json()


def _members(api, token, group_id, add=(), remove=()):
    return api.post(
        f"/api/device-groups/{group_id}/members",
        json={"add": list(add), "remove": list(remove)},
        headers=auth(token),
    )


def test_a_workstation_gets_workstation_policies_and_a_server_server_policies(api, gw, org):
    """A server policy never applies to a workstation, nor the reverse, whatever the targets; each device
    type falls back to its own base policy."""
    _set_device(org["db"], is_server=False)  # db-1 reports it is not a server
    server = _create(api, org["a1"], "data_collection", "coleta-servidores")
    station = _create(api, org["a1"], "data_collection", "coleta-estacoes", device_type="workstation")
    assert (server["device_type"], station["device_type"]) == ("server", "workstation")
    assert (server["priority"], station["priority"]) == (1, 1)  # one ordered list per device type
    for p in (server, station):
        _version(api, org["a1"], p["id"], {"flags": {"telemetry.tables.dns_events": False}})
        assert _publish(api, org["a1"], p["id"], 2).status_code == 200
    _targets(api, org["a1"], server["id"], [{"type": "all"}])
    web = _effective(api, org["viewer"], org["web"])["data_collection"]
    db_host = _effective(api, org["viewer"], org["db"])["data_collection"]
    assert web["policy"]["id"] == server["id"] and web["why"] == "Todos os servidores" and web["why_code"] == "all"
    assert db_host["policy"]["is_base"] is True and db_host["why_code"] == "base"
    assert db_host["why"].startswith("Política base das estações de trabalho")
    assert "Estações de trabalho" in db_host["policy"]["name"]
    r = api.get(f"/api/devices/{org['db']['device_id']}/effective-policies", headers=auth(org["viewer"])).json()
    assert (r["device_type"], r["device_type_label"], r["os"], r["group"]) == (
        "workstation",
        "Estações de trabalho",
        "linux",
        "db",
    )
    # a device target: assigned directly
    _targets(api, org["a1"], station["id"], [{"type": "device", "value": org["db"]["device_id"]}])
    db_host = _effective(api, org["viewer"], org["db"])["data_collection"]
    assert db_host["policy"]["id"] == station["id"] and db_host["why"] == "Atribuída diretamente a este dispositivo"
    detail = api.get(f"/api/policies/{station['id']}", headers=auth(org["viewer"])).json()
    assert detail["targets"][0]["device_type"] == "workstation" and detail["targets"][0]["os"] == "linux"
    assert detail["devices"] == {"total": 1, "linux": 1, "windows": 0}
    assert detail["target_counts"] == {"all": False, "groups": 0, "devices": 1, "tags": 0}
    # the server policy targeting that workstation directly still does not apply to it
    _targets(api, org["a1"], server["id"], [{"type": "device", "value": org["db"]["device_id"]}])
    assert _effective(api, org["viewer"], org["db"])["data_collection"]["policy"]["id"] == station["id"]
    # list filters and per-device-type order
    items = api.get("/api/policies?type=data_collection&device_type=workstation", headers=auth(org["a1"])).json()
    assert {p["device_type"] for p in items["items"]} == {"workstation"}
    assert _order(api, org["a1"], "data_collection", [station["id"]]).status_code == 400  # servers by default
    r = api.post(
        "/api/policies/order",
        json={"type": "data_collection", "device_type": "workstation", "policy_ids": [station["id"]]},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 200 and r.json()["items"][-1]["is_base"] is True
    # FIM exists for servers only
    r = api.post(
        "/api/policies",
        json={"name": "fim-pc", "type": "file_integrity", "device_type": "workstation"},
        headers=auth(org["a1"]),
    )
    assert r.status_code == 400


def test_static_groups_add_and_remove_devices_and_policies_follow(api, gw, org):
    groups = _groups(api, org["viewer"])
    assert {"default", "web", "db"} <= set(groups)  # the names in use are groups already
    assert groups["web"]["devices"]["total"] == 1 and groups["default"]["is_default"] is True
    finance = _group(api, org["a1"], "financeiro", description="Servidores do financeiro")
    p = _create(api, org["a1"], "isolation", "isolamento-financeiro")
    _version(api, org["a1"], p["id"], {"isolation_exceptions": {"exclusions": [{"cidr": "10.20.0.0/16"}]}})
    _publish(api, org["a1"], p["id"], 2)
    r = _targets(api, org["a1"], p["id"], [{"type": "group", "value": "financeiro"}])
    assert r.status_code == 200 and r.json()["targets"][0]["group_id"] == finance["id"]
    assert _effective(api, org["viewer"], org["web"])["isolation"]["policy"]["is_base"] is True
    # adding web-1 moves it out of "web" and the policy applies to it at once (manifest recompiled)
    r = _members(api, org["a1"], finance["id"], add=[org["web"]["device_id"]])
    assert r.status_code == 200 and r.json()["devices"]["total"] == 1 and r.json()["devices_changed"] == 1
    assert [m["hostname"] for m in r.json()["members"]] == ["web-1"]
    assert r.json()["policies"] == [
        {
            "id": p["id"],
            "name": "isolamento-financeiro",
            "type": "isolation",
            "device_type": "server",
            "priority": 1,
            "enabled": True,
        }
    ]
    eff = _effective(api, org["viewer"], org["web"])["isolation"]
    assert eff["policy"]["id"] == p["id"] and eff["why"] == 'Via grupo "financeiro"'
    assert _chunk(org["web"], "isolation_exceptions")["exclusions"][0]["cidr"] == "10.20.0.0/16"
    # removing puts it back in "default"
    r = _members(api, org["a1"], finance["id"], remove=[org["web"]["device_id"]])
    assert r.status_code == 200 and r.json()["devices"]["total"] == 0
    with session_scope() as db:
        assert db.get(Device, uuid.UUID(org["web"]["device_id"])).group_name == "default"
    assert _effective(api, org["viewer"], org["web"])["isolation"]["policy"]["is_base"] is True
    # a group a policy targets cannot be deleted; renaming carries the targets along
    r = api.delete(f"/api/device-groups/{finance['id']}", headers=auth(org["a1"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "group_in_use"
    r = api.patch(f"/api/device-groups/{finance['id']}", json={"name": "fin"}, headers=auth(org["a1"]))
    assert r.status_code == 200 and r.json()["name"] == "fin"
    detail = api.get(f"/api/policies/{p['id']}", headers=auth(org["viewer"])).json()
    assert detail["targets"][0]["value"] == "fin"
    _targets(api, org["a1"], p["id"], [])
    _members(api, org["a1"], finance["id"], add=[org["db"]["device_id"]])
    r = api.delete(f"/api/device-groups/{finance['id']}", headers=auth(org["a1"]))
    assert r.status_code == 200 and r.json()["moved_to_default"] == 1
    # the default group stays
    default_id = _groups(api, org["a1"])["default"]["id"]
    assert api.delete(f"/api/device-groups/{default_id}", headers=auth(org["a1"])).status_code == 409
    assert _members(api, org["a1"], default_id, remove=[org["db"]["device_id"]]).status_code == 400
    r = api.patch(f"/api/device-groups/{default_id}", json={"name": "outro"}, headers=auth(org["a1"]))
    assert r.status_code == 409
    # duplicate names and bad requests
    assert api.post("/api/device-groups", json={"name": "web"}, headers=auth(org["a1"])).status_code == 409
    bad = api.post("/api/device-groups", json={"name": "x", "rule": {"os": "linux"}}, headers=auth(org["a1"]))
    assert bad.status_code == 400
    with session_scope() as db:
        audit_actions = {
            a
            for (a,) in db.execute(
                text("SELECT action FROM audit_event WHERE tenant_id = :t AND action LIKE 'device_group.%'"),
                {"t": org["tenant"]},
            ).all()
        }
    assert audit_actions == {
        "device_group.create",
        "device_group.members",
        "device_group.update",
        "device_group.delete",
    }


def test_dynamic_groups_follow_their_rule(api, gw, org):
    _set_device(org["db"], os="windows", is_server=True)
    linux = _group(api, org["a1"], "linux-web", kind="dynamic", rule={"os": "linux", "hostname": "WEB-*"})
    windows = _group(api, org["a1"], "srv-windows", kind="dynamic", rule={"os": "windows", "device_type": "server"})
    tagged = _group(api, org["a1"], "prod", kind="dynamic", rule={"tag": "env:prod"})
    groups = _groups(api, org["viewer"])
    assert groups["linux-web"]["devices"]["total"] == 1 and groups["srv-windows"]["devices"]["windows"] == 1
    assert groups["prod"]["devices"]["total"] == 1 and linux["rule"] == {"os": "linux", "hostname": "WEB-*"}
    assert _members(api, org["a1"], tagged["id"], add=[org["web"]["device_id"]]).status_code == 400  # by rule only
    p = _create(api, org["a1"], "exclusions", "excecoes-windows")
    _version(api, org["a1"], p["id"], {"allowlists": {"sha256_allow": ["ab" * 32]}})
    _publish(api, org["a1"], p["id"], 2)
    _targets(api, org["a1"], p["id"], [{"type": "group", "value": "srv-windows"}])
    eff = _effective(api, org["viewer"], org["db"])["exclusions"]
    assert eff["policy"]["id"] == p["id"] and eff["why"] == 'Via grupo "srv-windows"'
    assert _effective(api, org["viewer"], org["web"])["exclusions"]["policy"]["is_base"] is True
    # changing the rule recompiles: now the Linux web server matches and the Windows one does not
    r = api.patch(f"/api/device-groups/{windows['id']}", json={"rule": {"hostname": "web-1"}}, headers=auth(org["a1"]))
    assert r.status_code == 200 and [m["hostname"] for m in r.json()["members"]] == ["web-1"]
    assert _effective(api, org["viewer"], org["web"])["exclusions"]["policy"]["id"] == p["id"]
    assert _effective(api, org["viewer"], org["db"])["exclusions"]["policy"]["is_base"] is True
    for rule in ({}, {"os": "macos"}, {"tag": "bad key"}, {"hostname": "a b"}, {"color": "red"}):
        r = api.post(
            "/api/device-groups",
            json={"name": f"g-{uuid.uuid4().hex[:6]}", "kind": "dynamic", "rule": rule},
            headers=auth(org["a1"]),
        )
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_rule", rule


def test_groups_are_admin_only_and_tenant_scoped(api, org):
    web = _groups(api, org["viewer"])["web"]
    for role in ("viewer", "responder"):
        h = auth(org[role])
        assert api.get(f"/api/device-groups/{web['id']}", headers=h).status_code == 200
        assert api.post("/api/device-groups", json={"name": "z"}, headers=h).status_code == 403
        assert api.patch(f"/api/device-groups/{web['id']}", json={"description": "x"}, headers=h).status_code == 403
        assert _members(api, org[role], web["id"], add=[org["db"]["device_id"]]).status_code == 403
        assert api.delete(f"/api/device-groups/{web['id']}", headers=h).status_code == 403
    other = make_tenant()
    _, outsider = make_user(other, "admin")
    t = login(api, outsider)
    assert "web" not in _groups(api, t)
    assert api.get(f"/api/device-groups/{web['id']}", headers=auth(t)).status_code == 404
    mine = _group(api, t, "meu")
    r = _members(api, t, mine["id"], add=[org["db"]["device_id"]])
    assert r.status_code == 404  # another tenant's device
    assert api.post("/api/device-groups", json={"name": "web"}, headers=auth(t)).status_code == 201
