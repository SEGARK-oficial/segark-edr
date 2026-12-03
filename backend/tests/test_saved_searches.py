"""Saved data lake searches: storage (migration 0058), permissions, visibility, validation, audit and runs."""

import os
import time
import uuid

import pytest
from sqlalchemy import create_engine, text

from openedr.db import session_scope
from openedr.models import AuditEvent, SavedSearch
from openedr.settings import get_settings
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

NET = {
    "kind": "events",
    "feed": "network_connections",
    "filters": [{"field": "remote_address", "op": "eq", "value": "203.0.113.7"}],
    "range": {"preset": "7d"},
    "columns": ["exe", "remote_address"],
}


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    users = {role: make_user(tenant, role) for role in ("viewer", "analyst", "admin")}
    _, other_analyst = make_user(tenant, "analyst")
    device = enroll(gw, make_enrollment_token(tenant))
    now = int(time.time())
    rows = [
        ar.network(200, "/usr/bin/curl", "203.0.113.7", 443, sni="evil.example", ts=now - 120),
        ar.network(300, "/usr/bin/nc", "10.9.9.9", 4444, ts=now - 60),
    ]
    body, headers = feed_request(device, rows, batch_id=1)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text
    return {
        "tenant": tenant,
        "device": device,
        "ids": {role: uid for role, (uid, _) in users.items()},
        "viewer": login(api, users["viewer"][1]),
        "analyst": login(api, users["analyst"][1]),
        "admin": login(api, users["admin"][1]),
        "other": login(api, other_analyst),
    }


def _create(api, token, **overrides):
    body = {"name": "Conexões com o C2", "definition": NET, **overrides}
    return api.post("/api/saved-searches", json=body, headers=auth(token))


def _audit(tenant):
    with session_scope() as db:
        return [
            (a.action, a.target_id, a.detail)
            for a in db.query(AuditEvent).filter(AuditEvent.tenant_id == tenant).order_by(AuditEvent.id)
        ]


def test_crud_normalises_the_definition_and_audits_each_change(api, org):
    r = _create(api, org["analyst"], description="  Caça ao IP do incidente  ", tags=["c2", "Incidente 42", "C2"])
    assert r.status_code == 201, r.text
    saved = r.json()
    assert saved["visibility"] == "private" and saved["kind"] == "events" and saved["can_edit"] is True
    assert saved["description"] == "Caça ao IP do incidente"
    assert saved["tags"] == ["c2", "Incidente 42"]  # same tag in another case is one tag
    assert saved["definition"] == {**NET, "v": 1, "limit": 100}  # defaults written out
    assert saved["owner_name"] and saved["last_run_at"] is None and saved["run_count"] == 0
    sid = saved["id"]

    r = api.patch(
        f"/api/saved-searches/{sid}",
        json={"name": "C2 — conexões", "visibility": "tenant", "definition": {**NET, "range": {"preset": "24h"}}},
        headers=auth(org["analyst"]),
    )
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "C2 — conexões" and r.json()["definition"]["range"] == {"preset": "24h"}
    assert api.get(f"/api/saved-searches/{sid}", headers=auth(org["analyst"])).json()["visibility"] == "tenant"
    assert api.delete(f"/api/saved-searches/{sid}", headers=auth(org["analyst"])).status_code == 204
    assert api.get(f"/api/saved-searches/{sid}", headers=auth(org["analyst"])).status_code == 404

    trail = [(a, t) for a, t, _ in _audit(org["tenant"]) if a.startswith("saved_search.")]
    assert trail == [("saved_search.create", sid), ("saved_search.update", sid), ("saved_search.delete", sid)]
    details = [d for a, _, d in _audit(org["tenant"]) if a.startswith("saved_search.")]
    assert details[0]["filters"] == [["remote_address", "eq"]] and details[0]["feed"] == "network_connections"
    assert "203.0.113.7" not in str(details)  # an indicator is not copied into the audit trail
    assert details[1]["changed"] == ["definition", "name", "visibility"]


def test_visibility_roles_and_ownership(api, org):
    private = _create(api, org["analyst"], name="Minha busca").json()["id"]
    shared = _create(api, org["analyst"], name="Da organização", visibility="tenant").json()["id"]
    mine_other = _create(api, org["other"], name="Do colega", visibility="private").json()["id"]

    def names(token, **params):
        r = api.get("/api/saved-searches", params=params, headers=auth(token))
        assert r.status_code == 200, r.text
        return sorted(i["name"] for i in r.json()["items"])

    assert names(org["analyst"]) == ["Da organização", "Minha busca"]
    assert names(org["analyst"], scope="mine") == ["Da organização", "Minha busca"]
    assert names(org["analyst"], scope="tenant") == ["Da organização"]
    assert names(org["other"]) == ["Da organização", "Do colega"]
    assert names(org["viewer"]) == ["Da organização"]  # a viewer reads what is shared
    assert names(org["admin"]) == ["Da organização"]  # private is private, even for an administrator

    # Someone else's private search does not exist for the others.
    for token in (org["other"], org["viewer"], org["admin"]):
        assert api.get(f"/api/saved-searches/{private}", headers=auth(token)).status_code == 404
        assert api.patch(f"/api/saved-searches/{private}", json={"name": "xyz"}, headers=auth(token)).status_code in (
            403,
            404,
        )
    assert api.get(f"/api/saved-searches/{mine_other}", headers=auth(org["analyst"])).status_code == 404

    # A shared one: everyone reads it, only the owner or an administrator changes it.
    viewer_view = api.get(f"/api/saved-searches/{shared}", headers=auth(org["viewer"])).json()
    assert viewer_view["can_edit"] is False
    assert _create(api, org["viewer"], name="Não pode").status_code == 403
    assert (
        api.patch(f"/api/saved-searches/{shared}", json={"name": "Outro"}, headers=auth(org["other"])).status_code
        == 403
    )
    assert api.delete(f"/api/saved-searches/{shared}", headers=auth(org["other"])).status_code == 403
    assert api.delete(f"/api/saved-searches/{shared}", headers=auth(org["viewer"])).status_code == 403
    assert api.get(f"/api/saved-searches/{shared}", headers=auth(org["admin"])).json()["can_edit"] is True
    r = api.patch(f"/api/saved-searches/{shared}", json={"tags": ["revisada"]}, headers=auth(org["admin"]))
    assert r.status_code == 200 and r.json()["tags"] == ["revisada"]
    with session_scope() as db:
        row = db.get(SavedSearch, uuid.UUID(shared))
        assert row.owner_id == org["ids"]["analyst"] and row.updated_by == org["ids"]["admin"]
    assert api.delete(f"/api/saved-searches/{shared}", headers=auth(org["admin"])).status_code == 204


def test_tenants_are_isolated(api, gw, org):
    sid = _create(api, org["analyst"], name="Compartilhada", visibility="tenant").json()["id"]
    outsider_tenant = make_tenant()
    _, outsider = make_user(outsider_tenant, "admin")
    token = login(api, outsider)
    assert api.get("/api/saved-searches", headers=auth(token)).json() == {"items": [], "total": 0}
    for method, path in (
        ("GET", f"/api/saved-searches/{sid}"),
        ("PATCH", f"/api/saved-searches/{sid}"),
        ("DELETE", f"/api/saved-searches/{sid}"),
        ("POST", f"/api/saved-searches/{sid}/run"),
    ):
        assert api.request(method, path, json={}, headers=auth(token)).status_code == 404, (method, path)
    # Another organisation's device cannot be pinned in a definition.
    other_device = enroll(gw, make_enrollment_token(outsider_tenant))
    r = _create(api, org["analyst"], name="Device alheio", definition={**NET, "device_id": other_device["device_id"]})
    assert r.status_code == 404


def test_search_filter_and_paging(api, org):
    for i, (name, tags, kind) in enumerate(
        [("Conexões C2", ["c2"], "events"), ("Hash do ransomware", ["ransomware"], "ioc"), ("Logins SSH", [], "events")]
    ):
        definition = NET if kind == "events" else {"kind": "ioc", "ioc": {"type": "sha256", "value": "ab" * 32}}
        r = _create(api, org["analyst"], name=name, tags=tags, definition=definition, description=f"descrição {i}")
        assert r.status_code == 201, r.text

    def names(**params):
        return [
            i["name"]
            for i in api.get("/api/saved-searches", params=params, headers=auth(org["analyst"])).json()["items"]
        ]

    assert names(q="ransom") == ["Hash do ransomware"]
    assert names(q="Descrição 2") == ["Logins SSH"]
    assert names(q="100%") == []  # LIKE wildcards are text
    assert names(tag="C2") == ["Conexões C2"]
    assert names(kind="ioc") == ["Hash do ransomware"]
    assert names() == ["Logins SSH", "Hash do ransomware", "Conexões C2"]  # newest first
    page = api.get("/api/saved-searches", params={"limit": 2, "offset": 2}, headers=auth(org["analyst"])).json()
    assert page["total"] == 3 and [i["name"] for i in page["items"]] == ["Conexões C2"]
    # One name per owner, whatever the case; another person may reuse it.
    assert _create(api, org["analyst"], name="conexões c2").status_code == 409
    assert _create(api, org["other"], name="Conexões C2").status_code == 201


@pytest.mark.parametrize(
    ("definition", "why"),
    [
        (
            {"kind": "events", "feed": "network_connections", "filters": [{"field": "nope", "op": "eq", "value": "x"}]},
            "nope",
        ),
        (
            {"kind": "events", "feed": "process_events", "filters": [{"field": "pid", "op": "contains", "value": "1"}]},
            "numeric",
        ),
        (
            {"kind": "events", "feed": "process_events", "filters": [{"field": "path", "op": "drop", "value": "x"}]},
            "operator",
        ),
        (
            {"kind": "events", "feed": "process_events", "filters": [{"field": "path", "op": "in", "value": "x"}]},
            "list",
        ),
        (
            {
                "kind": "events",
                "feed": "network_connections",
                "filters": [{"field": "remote_address", "op": "cidr", "value": "10.0.0.0/4"}],
            },
            "wide",
        ),
        (
            {
                "kind": "events",
                "feed": "network_connections",
                "filters": [{"field": "remote_port", "op": "cidr", "value": "10.0.0.0/8"}],
            },
            "numeric",
        ),
        ({"kind": "events", "feed": "x; DROP TABLE events"}, "feed"),
        ({"kind": "events", "feed": "process_events", "columns": ["nope"]}, "column"),
        ({"kind": "events", "range": {"preset": "90d"}}, "preset"),
        (
            {
                "kind": "events",
                "range": {"preset": "custom", "from": "2026-01-01T00:00:00Z", "to": "2026-03-01T00:00:00Z"},
            },
            "31",
        ),
        ({"kind": "events", "range": {"preset": "7d", "from": "2026-01-01T00:00:00Z"}}, "custom"),
        ({"kind": "events", "limit": 5000}, "limit"),
        ({"kind": "events", "unexpected": 1}, "unexpected"),
        ({"kind": "sql", "query": "SELECT 1"}, "kind"),
        ({"kind": "ioc", "ioc": {"type": "sha256", "value": "nothex"}}, "SHA-256"),
        ({"kind": "ioc", "ioc": {"type": "mutex", "value": "x"}}, "type"),
        ({"kind": "events", "filters": [{"field": "a", "op": "eq", "value": "x"}] * 21}, "filters"),
        ({"kind": "events", "text": "x" * 300}, "text"),
    ],
)
def test_the_definition_is_validated_like_a_search(api, org, definition, why):
    r = _create(api, org["analyst"], name=f"Inválida {uuid.uuid4().hex[:6]}", definition=definition)
    assert r.status_code == 400, (why, r.text)
    assert r.json()["error"]["code"] == "invalid_definition", r.text


def test_limits_on_name_tags_and_size(api, org):
    assert _create(api, org["analyst"], name="ab").status_code == 400
    assert _create(api, org["analyst"], name="x" * 121).status_code == 400
    assert _create(api, org["analyst"], name="ok tags", tags=[f"t{i}" for i in range(11)]).status_code == 400
    assert _create(api, org["analyst"], name="tag ruim", tags=["<script>"]).status_code == 400
    assert _create(api, org["analyst"], name="desc", description="d" * 1001).status_code == 400
    huge = {**NET, "filters": [{"field": "exe", "op": "in", "value": ["v" * 200] * 100}]}
    r = _create(api, org["analyst"], name="Grande demais", definition=huge)
    assert r.status_code == 400 and "16 KiB" in r.json()["error"]["message"]
    assert _create(api, org["analyst"], name="Visibilidade", visibility="public").status_code == 400


def test_run_executes_the_definition_and_records_it(api, org):
    sid = _create(api, org["analyst"], name="Rodar", visibility="tenant").json()["id"]
    r = api.post(f"/api/saved-searches/{sid}/run", headers=auth(org["other"]))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "events" and [i["columns"]["remote_address"] for i in body["items"]] == ["203.0.113.7"]
    assert body["items"][0]["hostname"] == "host-1"
    seen = api.get(f"/api/saved-searches/{sid}", headers=auth(org["analyst"])).json()
    assert seen["run_count"] == 1 and seen["last_run_at"] is not None
    runs = [d for a, _, d in _audit(org["tenant"]) if a == "search.events"]
    assert runs[-1]["saved_search_id"] == sid and runs[-1]["feed"] == "network_connections"
    # A viewer reads the search but does not run it (a data lake search needs analyst).
    assert api.post(f"/api/saved-searches/{sid}/run", headers=auth(org["viewer"])).status_code == 403

    # Paging: the next pages are not new runs.
    wide = _create(api, org["analyst"], name="Tudo", definition={"kind": "events", "feed": "network_connections"})
    wid = wide.json()["id"]
    first = api.post(f"/api/saved-searches/{wid}/run", json={"limit": 1}, headers=auth(org["analyst"])).json()
    assert len(first["items"]) == 1 and first["next_cursor"]
    second = api.post(
        f"/api/saved-searches/{wid}/run",
        json={"limit": 1, "cursor": first["next_cursor"]},
        headers=auth(org["analyst"]),
    ).json()
    assert second["items"][0]["event_id"] != first["items"][0]["event_id"]
    assert api.get(f"/api/saved-searches/{wid}", headers=auth(org["analyst"])).json()["run_count"] == 1

    ioc = _create(
        api, org["analyst"], name="IOC", definition={"kind": "ioc", "ioc": {"type": "ip", "value": " 10.9.9.9 "}}
    ).json()
    assert ioc["definition"] == {
        "v": 1,
        "kind": "ioc",
        "ioc": {"type": "ip", "value": "10.9.9.9"},
        "range": {"preset": "7d"},
    }
    hits = api.post(f"/api/saved-searches/{ioc['id']}/run", headers=auth(org["analyst"])).json()
    assert hits["kind"] == "ioc" and hits["hits"][0]["device_id"] == org["device"]["device_id"]


def test_cidr_filter_through_a_saved_search(api, org):
    definition = {
        "kind": "events",
        "feed": "network_connections",
        "filters": [{"field": "remote_address", "op": "cidr", "value": "203.0.113.99/24"}],
    }
    saved = _create(api, org["analyst"], name="Faixa", definition=definition).json()
    assert saved["definition"]["filters"][0]["value"] == "203.0.113.99/24"  # stored as typed; normalised on use
    items = api.post(f"/api/saved-searches/{saved['id']}/run", headers=auth(org["analyst"])).json()["items"]
    assert [i["columns"]["remote_address"] for i in items] == ["203.0.113.7"]


@pytest.fixture
def scratch():
    from tests.conftest import _OWNER_URL

    base, name = _OWNER_URL.rsplit("/", 1)
    db_name = f"{name}_mig0058"
    admin = create_engine(_OWNER_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    previous = os.environ["OPENEDR_DATABASE_URL"]
    os.environ["OPENEDR_DATABASE_URL"] = f"{base}/{db_name}"
    get_settings.cache_clear()
    try:
        yield f"{base}/{db_name}"
    finally:
        os.environ["OPENEDR_DATABASE_URL"] = previous
        get_settings.cache_clear()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)'))
        admin.dispose()


def test_migration_0058_up_and_down(scratch):
    from alembic import command

    from openedr.cli import _alembic

    cfg = _alembic()
    command.upgrade(cfg, "0058")
    engine = create_engine(scratch)
    try:
        with engine.connect() as c:
            cols = {
                r[0]
                for r in c.execute(
                    text("SELECT column_name FROM information_schema.columns WHERE table_name='saved_search'")
                )
            }
            assert {"tenant_id", "owner_id", "name", "visibility", "definition", "tags", "last_run_at"} <= cols
            indexes = {r[0] for r in c.execute(text("SELECT indexname FROM pg_indexes WHERE tablename='saved_search'"))}
            assert {"ix_saved_search_owner", "ix_saved_search_tenant", "uq_saved_search_owner_name"} <= indexes
            grants = {
                r[0]
                for r in c.execute(
                    text(
                        "SELECT privilege_type FROM information_schema.role_table_grants "
                        "WHERE table_name='saved_search' AND grantee='openedr_app'"
                    )
                )
            }
            assert grants == {"SELECT", "INSERT", "UPDATE", "DELETE"}
        command.downgrade(cfg, "0057")
        with engine.connect() as c:
            assert c.execute(text("SELECT to_regclass('saved_search')")).scalar() is None
        command.upgrade(cfg, "head")
        with engine.connect() as c:
            assert c.execute(text("SELECT to_regclass('saved_search')")).scalar() == "saved_search"
    finally:
        engine.dispose()
