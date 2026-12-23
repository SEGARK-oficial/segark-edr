"""Confiança no exec na plataforma (fase 4B; ``openedr/exec_trust.py``; contrato do agente ``confianca-exec.md`` §4,
§5, §6 e §10), contra PostgreSQL e ClickHouse reais.

* Entrega: o host que anuncia ``appControlPolicyVersions="1,2,3"`` recebe a v3 com ``exec_trust``; o que anuncia
  ``1,2`` recebe a projeção sem ``exec_trust`` e a console conta a cobertura reduzida.
* Aprendizado → estrito: o feed ``inv_exec_trust_learned`` chega pelo gateway, a plataforma dobra os sujeitos, aponta a
  divergência com a proposta do agente e gera a proposta com diff; quem propõe não aprova; a aprovação confere o
  resumo e a revisão base e publica uma nova revisão (perfil ``strict``) pelo caminho normal da política; proposta
  antiga é recusada.
* Exceções: pedido com validade de 1 a 90 dias; quem pede não aprova; aprovada, vai numa nova revisão com quem pediu,
  quem aprovou e o vencimento; uma revisão salva à mão não cria nem altera exceção; revogar publica outra sem ela;
  vencida some da revisão seguinte.
* Contenção × prevenção: ``blocked`` conta como prevenção, ``contained`` como contenção (nunca prevenção),
  ``would_block`` como observação; as colunas novas ficam tipadas em ``ev_av``.

Dados fictícios.
"""

import json
import os
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import clickhouse
from openedr.db import session_scope
from openedr.models import AuditEvent, ExecTrustException
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_governance_active import _snapshot
from tests.test_ai_governance_delivery import _app_control
from tests.test_ai_response import scratch  # noqa: F401 (fixture)

SHA_COLETOR = "b2" * 32
SHA_ROTINA = "c3" * 32
SHA_BUILD = "a1" * 32
V3 = {"chunkKinds": "network_block,app_control", "appControlPolicyVersions": "1,2,3", "behaviorRulesAbi": "3"}
V2 = {"chunkKinds": "network_block,app_control", "appControlPolicyVersions": "1,2", "behaviorRulesAbi": "3"}


def _doc(rev: str = "2026-12-21.1", profile: str = "learning") -> dict[str, Any]:
    return {
        "v": 3,
        "rev": rev,
        "mode": "enforce",
        "defaults": {"remote_access": "block"},
        "rules": [{"id": "r-build", "action": "allow", "match": {"sha256": SHA_BUILD}, "label": "/opt/ci/bin/build"}],
        "exec_trust": {"profile": profile, "trusted_installers": ["dpkg"], "late": "contain"},
    }


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    new = enroll(gw, make_enrollment_token(tenant), hostname="estacao-aprendiz-01")
    old = enroll(gw, make_enrollment_token(tenant), hostname="estacao-v2-02")
    _snapshot(new["device_id"], V3)
    _snapshot(old["device_id"], V2)
    suffix = uuid.uuid4().hex[:6]
    return {
        "tenant": tenant,
        "new": new,
        "old": old,
        "admin": login(api, make_user(tenant, "admin", username=f"admin.ficticio.{suffix}")[1]),
        "admin2": login(api, make_user(tenant, "admin", username=f"chefe.ficticia.{suffix}")[1]),
        "analyst": login(api, make_user(tenant, "analyst", username=f"ana.ficticia.{suffix}")[1]),
        "viewer": login(api, make_user(tenant, "viewer")[1]),
        "suffix": suffix,
        "batch": iter(range(1, 1000)),
    }


def _post(gw, org, device: dict[str, Any], items: list[dict[str, Any]]) -> None:
    body, headers = feed_request(device, items, batch_id=next(org["batch"]))
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _save(api, org, doc: dict[str, Any], who: str = "admin"):
    return api.post("/api/ai/governance/policy", json={"document": doc}, headers=auth(org[who]))


def _current(api, org) -> dict[str, Any]:
    return api.get("/api/ai/governance/policy", headers=auth(org["analyst"])).json()["current"]


def _learned(**over: Any) -> dict[str, str]:
    row = {
        "key": f"sha256:{SHA_COLETOR}",
        "kind": "exec",
        "path": "/opt/ficticia/bin/coletor",
        "sha256": SHA_COLETOR,
        "size": "182044",
        "interpreter": "",
        "app_id": "",
        "name": "coletor",
        "category": "",
        "provenance": "none",
        "uids": "1000,1001",
        "first_seen": str(int(time.time()) - 86400 * 3),
        "last_seen": str(int(time.time()) - 600),
        "exec_count": "14",
        "would_block_count": "14",
        "proposed": "sha256",
        "proposed_match": json.dumps({"sha256": SHA_COLETOR}),
        "profile_rev": "2026-12-21.1",
        "learned_since": str(int(time.time()) - 86400 * 7),
    }
    row.update(over)
    return row


def _learn(gw, org) -> None:
    rows = [
        _learned(),
        _learned(
            key=f"sha256:{SHA_ROTINA}",
            kind="script",
            path="/srv/ficticio/rotina.py",
            sha256=SHA_ROTINA,
            interpreter="/usr/bin/python3",
            proposed="script_sha256",
            proposed_match=json.dumps({"script_sha256": SHA_ROTINA}),
        ),
        _learned(
            key="path:/opt/ficticia/bin/grande",
            sha256="",
            path="/opt/ficticia/bin/grande",
            proposed="path",
            proposed_match=json.dumps({"path": "/opt/ficticia/bin/grande"}),
        ),
        _learned(
            key="inline:/usr/bin/python3",
            kind="inline",
            sha256="",
            path="",
            interpreter="/usr/bin/python3",
            proposed="inline",
            proposed_match="",
        ),
        _learned(
            key="sha256:" + "d4" * 32,
            sha256="d4" * 32,
            path="/usr/bin/ls",
            provenance="trusted_base",
            proposed="none",
            proposed_match="",
        ),
        # o agente propôs por caminho, mas há hash: a plataforma recalcula e aponta a divergência
        _learned(key="sha256:" + "e5" * 32, sha256="e5" * 32, path="/opt/ficticia/bin/diverge", proposed="path"),
    ]
    _post(gw, org, org["new"], [ar.item("inv_exec_trust_learned", r) for r in rows])


def test_v3_only_to_who_announces_3_and_reduced_coverage_for_the_others(api, gw, org):
    assert _save(api, org, _doc()).status_code == 201
    v3, v2 = _app_control(org["new"]["device_id"]), _app_control(org["old"]["device_id"])
    assert v3 == _doc() and v3["exec_trust"]["profile"] == "learning"
    assert v2["v"] == 1 and "exec_trust" not in v2, "sem governance, a projeção para quem lê 1,2 é a v1"
    ov = api.get("/api/ai/exec-trust/overview", headers=auth(org["analyst"])).json()
    hosts = {h["hostname"]: h for h in ov["hosts"]}
    assert (hosts["estacao-aprendiz-01"]["delivers"], hosts["estacao-aprendiz-01"]["exec_trust"]) == (3, "applies")
    assert (hosts["estacao-v2-02"]["delivers"], hosts["estacao-v2-02"]["exec_trust"]) == (1, "not_applicable")
    assert ov["coverage"] == {"v3": 1, "reduced": 1, "total": 2}
    assert ov["policy"]["exec_trust"]["profile"] == "learning" and ov["limits"] == {"default_days": 30, "max_days": 90}
    # a regra com seletor da v3 sai da projeção e a console diz qual
    doc = _doc(rev="2026-12-21.2")
    doc["rules"].append({"id": "r-rotina", "action": "allow", "match": {"script_sha256": SHA_ROTINA}})
    assert _save(api, org, doc).status_code == 201
    hosts = {
        h["hostname"]: h for h in api.get("/api/ai/exec-trust/overview", headers=auth(org["analyst"])).json()["hosts"]
    }
    assert (
        hosts["estacao-v2-02"]["dropped_rules"] == ["r-rotina"] and hosts["estacao-aprendiz-01"]["dropped_rules"] == []
    )
    assert [r["id"] for r in _app_control(org["old"]["device_id"])["rules"]] == ["r-build"]
    # o pacote: a tabela aprendida só vai a quem lê a v3
    from openedr.policy import pack

    assert pack.GATE_EXEC_TRUST in pack.pack_gates({"policy": V3})
    assert pack.GATE_EXEC_TRUST not in pack.pack_gates({"policy": V2})
    # visualizador não vê
    assert api.get("/api/ai/exec-trust/overview", headers=auth(org["viewer"])).status_code == 403


def test_learning_to_strict_with_diff_four_eyes_and_a_new_signed_revision(api, gw, org):
    assert _save(api, org, _doc()).status_code == 201
    _learn(gw, org)
    learned = api.get("/api/ai/exec-trust/learned", headers=auth(org["analyst"])).json()
    assert learned["available"] is True and len(learned["items"]) == 6
    by_path = {s["path"]: s for s in learned["items"]}
    assert by_path["/opt/ficticia/bin/coletor"]["proposal"]["rule"]["id"] == f"learn-{SHA_COLETOR[:12]}"
    assert by_path["/srv/ficticio/rotina.py"]["proposal"]["match"] == {"script_sha256": SHA_ROTINA}
    assert by_path["/opt/ficticia/bin/grande"]["proposal"]["weak"] is True
    assert by_path["/usr/bin/ls"]["proposal"]["proposed"] == "none"
    assert by_path["/opt/ficticia/bin/diverge"]["divergent"] is True and learned["divergent"] == 1
    assert learned["devices"] == [{"device_id": org["new"]["device_id"], "hostname": "estacao-aprendiz-01"}]

    r = api.post("/api/ai/exec-trust/proposals", json={"comment": "piloto fictício"}, headers=auth(org["analyst"]))
    assert r.status_code == 201, r.text
    prop = r.json()
    assert prop["status"] == "pending" and prop["base_rev"] == "2026-12-21.1"
    added = {a["id"] for a in prop["diff"]["added"]}
    assert added == {
        f"learn-{SHA_COLETOR[:12]}",
        f"learn-{SHA_ROTINA[:12]}",
        f"learn-{'e5' * 6}",
        prop["diff"]["added"][[a["match"] for a in prop["diff"]["added"]].index({"path": "/opt/ficticia/bin/grande"})][
            "id"
        ],
    }
    assert prop["diff"]["profile"] == {"from": "learning", "to": "strict"} and prop["diff"]["weak"] == 1
    assert prop["document"]["exec_trust"]["profile"] == "strict" and prop["document"]["rev"] == prop["new_rev"]
    # nada mudou ainda na política nem no host
    assert _current(api, org)["rev"] == "2026-12-21.1"
    assert _app_control(org["new"]["device_id"])["exec_trust"]["profile"] == "learning"

    url = f"/api/ai/exec-trust/proposals/{prop['id']}"
    # analista não aprova; administrador que propôs também não (quatro olhos)
    assert api.post(f"{url}/approve", json={"digest": prop["digest"]}, headers=auth(org["analyst"])).status_code == 403
    own = api.post("/api/ai/exec-trust/proposals", json={}, headers=auth(org["admin"])).json()
    r = api.post(
        f"/api/ai/exec-trust/proposals/{own['id']}/approve", json={"digest": own["digest"]}, headers=auth(org["admin"])
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    # resumo diferente do que foi visto: recusa
    r = api.post(f"{url}/approve", json={"digest": "0" * 64}, headers=auth(org["admin"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "digest_mismatch"

    r = api.post(f"{url}/approve", json={"digest": prop["digest"], "note": "ok"}, headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    done = r.json()
    assert done["status"] == "published" and done["published_rev"] == prop["new_rev"]
    current = _current(api, org)
    assert current["rev"] == prop["new_rev"] and current["exec_trust"]["profile"] == "strict"
    assert current["created_by"]["id"] != prop["created_by"]["id"]
    sent = _app_control(org["new"]["device_id"])
    assert sent["rev"] == prop["new_rev"] and sent["exec_trust"]["profile"] == "strict"
    assert {r["id"] for r in sent["rules"]} >= added
    # a outra proposta pendente ficou superada; uma proposta sobre revisão antiga é recusada
    assert (
        api.get(f"/api/ai/exec-trust/proposals/{own['id']}", headers=auth(org["analyst"])).json()["status"]
        == "superseded"
    )
    stale = api.post("/api/ai/exec-trust/proposals", json={}, headers=auth(org["analyst"])).json()
    assert _save(api, org, {**sent, "rev": "2026-12-21.manual"}).status_code == 201
    r = api.post(
        f"/api/ai/exec-trust/proposals/{stale['id']}/approve",
        json={"digest": stale["digest"]},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale"
    with session_scope() as db:
        actions = set(
            db.execute(select(AuditEvent.action).where(AuditEvent.tenant_id == org["tenant"])).scalars().all()
        )
    assert {"exec_trust.proposal_create", "exec_trust.proposal_publish", "ai_governance.policy_save"} <= actions


def test_exceptions_four_eyes_validity_trail_and_revocation(api, gw, org):
    r = api.post(
        "/api/ai/exec-trust/exceptions",
        json={"match": {"path": "/home/ficticio/bin/relatorio"}, "reason": "fechamento (fictício)", "valid_days": 7},
        headers=auth(org["analyst"]),
    )
    assert r.status_code == 201
    first = r.json()
    r = api.post(f"/api/ai/exec-trust/exceptions/{first['id']}/approve", json={}, headers=auth(org["admin"]))
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_policy"
    assert _save(api, org, _doc(profile="strict")).status_code == 201

    body = {
        "match": {"path": "/home/ficticio/bin/relatorio"},
        "uids": [1101],
        "reason": "fechamento do mês (fictício)",
        "ticket": "CHG-1042",
    }
    for bad, code in (({"valid_days": 91}, 400), ({"valid_days": 0}, 400), ({"match": {}}, 422)):
        assert (
            api.post("/api/ai/exec-trust/exceptions", json={**body, **bad}, headers=auth(org["analyst"])).status_code
            == code
        )
    assert (
        api.post(
            "/api/ai/exec-trust/exceptions", json={**body, "match": {"path": "relativo"}}, headers=auth(org["analyst"])
        ).json()["error"]["code"]
        == "invalid_match"
    )
    x = api.post("/api/ai/exec-trust/exceptions", json=body, headers=auth(org["admin"])).json()
    assert x["state"] == "pending" and x["valid_days"] == 30, "30 dias por padrão"
    url = f"/api/ai/exec-trust/exceptions/{x['id']}"
    r = api.post(f"{url}/approve", json={}, headers=auth(org["admin"]))
    assert r.status_code == 403 and r.json()["error"]["code"] == "four_eyes"
    assert api.post(f"{url}/approve", json={}, headers=auth(org["analyst"])).status_code == 403
    r = api.post(f"{url}/approve", json={"note": "ok"}, headers=auth(org["admin2"]))
    assert r.status_code == 200, r.text
    approved = r.json()
    assert approved["state"] == "active" and approved["days_left"] in (29, 30) and approved["policy_rev"]
    current = _current(api, org)
    assert current["rev"] == approved["policy_rev"]
    entry = current["exec_trust"]["exceptions"][0]
    assert entry["id"] == x["exception_id"] and entry["requested_by"] == f"admin.ficticio.{org['suffix']}"
    assert entry["approved_by"] == [f"chefe.ficticia.{org['suffix']}"] and entry["ticket"] == "CHG-1042"
    assert entry["uids"] == [1101] and entry["expires_at"] == approved["expires_at"]
    sent = _app_control(org["new"]["device_id"])
    assert sent["exec_trust"]["exceptions"][0]["id"] == x["exception_id"]

    # revisão salva à mão não cria exceção nem muda uma aprovada
    forged = json.loads(json.dumps(sent))
    forged["rev"] = "2026-12-21.forjada"
    forged["exec_trust"]["exceptions"].append(
        {**forged["exec_trust"]["exceptions"][0], "id": "exc-forjada", "approved_by": ["alguem"]}
    )
    r = _save(api, org, forged)
    assert r.status_code == 422 and r.json()["error"]["code"] == "exception_not_approved"
    changed = json.loads(json.dumps(sent))
    changed["rev"] = "2026-12-21.alterada"
    changed["exec_trust"]["exceptions"][0]["expires_at"] = "2027-12-31T00:00:00Z"
    r = _save(api, org, changed)
    assert r.status_code == 422 and r.json()["error"]["code"] == "exception_changed"
    unchanged = {**sent, "rev": "2026-12-21.mesma"}
    assert _save(api, org, unchanged).status_code == 201, "a exceção aprovada, como foi aprovada, pode seguir"

    # recusa, cancelamento
    y = api.post("/api/ai/exec-trust/exceptions", json=body, headers=auth(org["analyst"])).json()
    assert api.post(f"/api/ai/exec-trust/exceptions/{y['id']}/cancel", headers=auth(org["admin"])).status_code == 403
    assert (
        api.post(f"/api/ai/exec-trust/exceptions/{y['id']}/cancel", headers=auth(org["analyst"])).json()["state"]
        == "cancelled"
    )
    z = api.post("/api/ai/exec-trust/exceptions", json=body, headers=auth(org["analyst"])).json()
    assert (
        api.post(
            f"/api/ai/exec-trust/exceptions/{z['id']}/reject", json={"note": "não"}, headers=auth(org["admin"])
        ).json()["state"]
        == "rejected"
    )

    # revogar publica uma revisão sem a exceção
    r = api.post(f"{url}/revoke", json={"note": "encerrado"}, headers=auth(org["admin"]))
    assert r.status_code == 200 and r.json()["state"] == "revoked" and r.json()["revoked_rev"]
    current = _current(api, org)
    assert current["rev"] == r.json()["revoked_rev"] and current["exec_trust"]["exceptions"] == []

    # vencida: aparece como vencida e sai da revisão seguinte
    w = api.post("/api/ai/exec-trust/exceptions", json={**body, "valid_days": 1}, headers=auth(org["analyst"])).json()
    assert (
        api.post(f"/api/ai/exec-trust/exceptions/{w['id']}/approve", json={}, headers=auth(org["admin"])).status_code
        == 200
    )
    with session_scope() as db:
        db.execute(
            update(ExecTrustException)
            .where(ExecTrustException.id == uuid.UUID(w["id"]))
            .values(expires_at=utc_now() - timedelta(minutes=1))
        )
    listed = api.get("/api/ai/exec-trust/exceptions", headers=auth(org["analyst"])).json()
    states = {i["id"]: i["state"] for i in listed["items"]}
    assert states[w["id"]] == "expired" and states[x["id"]] == "revoked" and states[first["id"]] == "pending"
    assert listed["counts"]["expired"] == 1
    v = api.post("/api/ai/exec-trust/exceptions", json=body, headers=auth(org["analyst"])).json()
    assert (
        api.post(f"/api/ai/exec-trust/exceptions/{v['id']}/approve", json={}, headers=auth(org["admin"])).status_code
        == 200
    )
    assert [e["id"] for e in _current(api, org)["exec_trust"]["exceptions"]] == [v["exception_id"]]
    only_pending = api.get("/api/ai/exec-trust/exceptions?state=pending", headers=auth(org["analyst"])).json()
    assert [i["id"] for i in only_pending["items"]] == [first["id"]]
    with session_scope() as db:
        trail = db.execute(
            select(AuditEvent.action, AuditEvent.detail).where(
                AuditEvent.tenant_id == org["tenant"], AuditEvent.action == "exec_trust.exception_approve"
            )
        ).all()
    assert any(
        d["requested_by"] == f"admin.ficticio.{org['suffix']}" and d["rev"] and d["expires_at"] for _, d in trail
    )


def _av(event: str, enforcement: str, n: int, **over: str) -> dict[str, str]:
    now = int(time.time()) - 5
    cols = {
        "event_id": f"app-{event}-{n}-{uuid.uuid4().hex[:6]}",
        "kind": "app_control",
        "path": "/tmp/ficticio/ferramenta",
        "sha256": "f6" * 32,
        "pid": str(4000 + n),
        "succeeded": "true",
        "result": event,
        "trigger": "exec",
        "event_ts": str(now),
        "app_event": event,
        "app_id": "",
        "app_name": "ferramenta",
        "app_category": "unknown",
        "app_action": "block",
        "app_decision_source": "strict_profile",
        "app_mode": "enforce",
        "app_policy_rev": "2026-12-21.1",
        "app_uid": "1000",
        "app_profile": "strict",
        "app_provenance": "none",
        "app_subject": "exec",
        "app_interpreter": "",
        "app_enforcement": enforcement,
        "app_previous": "",
        "app_hash_state": "computed",
    }
    cols.update(over)
    return ar.item("av_events", cols, now)


def test_containment_is_never_counted_as_prevention(api, gw, org):
    items = [
        _av("blocked", "prevention", 1),
        _av("contained", "containment", 2),
        _av("contained", "containment", 3, app_hash_state="background"),
        _av("would_block", "observation", 4, app_evidence="contencao_recusada:processo_saiu"),
        _av("would_block", "observation", 5, app_decision_source="category_default"),
        _av(
            "allowed_by_rule",
            "observation",
            6,
            app_decision_source="exception",
            app_rule_id="exc-1",
            app_action="allow",
        ),
        _av(
            "contained",
            "prevention",  # fora do contrato: a console aponta, e mesmo assim não conta como prevenção
            7,
            app_subject="script",
            app_interpreter="/usr/bin/python3",
        ),
    ]
    _post(gw, org, org["new"], items)
    rows = (
        clickhouse.client()
        .query(
            "SELECT app_event, app_enforcement, app_profile, app_subject, app_interpreter, app_hash_state "
            "FROM ev_av FINAL WHERE device_id = {d:String} AND kind = 'app_control' ORDER BY pid",
            parameters={"d": org["new"]["device_id"]},
        )
        .result_rows
    )
    assert rows[0] == ("blocked", "prevention", "strict", "exec", "", "computed")
    assert rows[6] == ("contained", "prevention", "strict", "script", "/usr/bin/python3", "computed")
    out = api.get("/api/ai/exec-trust/enforcement", headers=auth(org["analyst"])).json()
    assert out["available"] is True
    (host,) = out["items"]
    assert host["hostname"] == "estacao-aprendiz-01"
    assert (host["prevention"], host["containment"], host["observation"]) == (1, 3, 2)
    assert host["containment_refused"] == 1 and host["exception_allowed"] == 1 and host["strict_profile"] == 4
    assert host["mismatched"] == 1
    assert out["totals"]["prevention"] == 1
    only = api.get(
        f"/api/ai/exec-trust/enforcement?device_id={org['old']['device_id']}", headers=auth(org["analyst"])
    ).json()
    assert only["items"] == []
    # filtro por host de outra organização: 404
    other = make_tenant()
    stranger = enroll(gw, make_enrollment_token(other), hostname="alheio-01")
    assert (
        api.get(
            f"/api/ai/exec-trust/enforcement?device_id={stranger['device_id']}", headers=auth(org["analyst"])
        ).status_code
        == 404
    )


# ----------------------------------------------------------------------------- migração 0083


@pytest.mark.usefixtures("scratch")
def test_migration_0083_up_and_down():
    """As duas tabelas, as restrições (validade de 1 a 90 dias) e as permissões do papel da aplicação; a descida as
    remove e a cabeça volta a subir."""
    from alembic import command
    from sqlalchemy import create_engine, text

    from openedr.cli import _alembic

    tables = ("exec_trust_proposal", "exec_trust_exception")
    cfg = _alembic()
    command.upgrade(cfg, "0083")
    engine = create_engine(os.environ["OPENEDR_DATABASE_URL"])  # o banco descartável do fixture
    try:
        with engine.connect() as c:
            assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0083"
            for table in tables:
                assert c.execute(text(f"SELECT to_regclass('{table}')")).scalar() == table
                grants = {
                    r[0]
                    for r in c.execute(
                        text(
                            "SELECT privilege_type FROM information_schema.role_table_grants "
                            "WHERE table_name=:t AND grantee='openedr_app'"
                        ),
                        {"t": table},
                    )
                }
                assert {"SELECT", "INSERT", "UPDATE"} <= grants, table
            checks = {
                r[0]
                for r in c.execute(
                    text(
                        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                        "WHERE conrelid = 'exec_trust_exception'::regclass AND contype = 'c'"
                    )
                )
            }
            assert any("valid_days" in d and "90" in d for d in checks), checks
        command.downgrade(cfg, "0082")
        with engine.connect() as c:
            for table in tables:
                assert c.execute(text(f"SELECT to_regclass('{table}')")).scalar() is None
        command.upgrade(cfg, "head")
    finally:
        engine.dispose()
