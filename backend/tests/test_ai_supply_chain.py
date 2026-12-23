"""Cadeia de suprimentos de IA na plataforma (governança de IA, fase 5; ``openedr/ai_supply_chain.py``).

Aceites do marco 5 do plano do agente (``CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md`` §10):

* "Mudança de dependência, modelo ou ferramenta exige nova avaliação": a ferramenta MCP que mudou de descrição abre
  uma reavaliação, invalida a aprovação da 3A, marca a exceção fixada na identidade antiga e lista a sessão que usou a
  versão anterior; a mudança de dependência de um servidor MCP e a de risco de carga de um modelo também reabrem;
* "Exportação válida e rastreável": a AI-BOM valida contra o JSON Schema oficial do CycloneDX 1.7 (tag 1.7.2, sha256
  conferido, sem rede), cada componente aponta o ativo (``bom-ref`` = ``bom_ref`` do inventário) e nada sensível sai.

Dados fictícios (hosts, usuários, pacotes e caminhos inventados para o teste).
"""

import hashlib
import json
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update

from openedr import ai_governance
from openedr import ai_governance_policy as gp
from openedr import ai_supply_chain as sc
from openedr.db import session_scope
from openedr.models import AiToolApproval, Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

SCHEMAS = Path(__file__).parent / "data" / "cyclonedx-1.7.2"
SCHEMA_SHA256 = {
    "bom-1.7.schema.json": "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "cryptography-defs.schema.json": "027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44",
}
OLD_ID, NEW_ID = "ab" * 32, "cd" * 32
SESSION = "sess-7f3a9c"
INSTANCE = "1a2b3c4d:4242:90012"
REV = "2026-12-21.5"


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-ia-05")
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(device["device_id"])).values(os="linux"))
    suffix = uuid.uuid4().hex[:6]
    return {
        "tenant": tenant,
        "device": device,
        "admin": login(api, make_user(tenant, "admin")[1]),
        "responder": login(api, make_user(tenant, "responder", username=f"rita.souza.{suffix}")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "batch": iter(range(1, 1000)),
    }


def _change(change: str, asset_id: str, **extra: str) -> dict[str, str]:
    base = {
        "scan_id": "s1",
        "change": change,
        "asset_id": asset_id,
        "asset_type": "mcp_server",
        "client": "claude_code",
        "name": "github",
        "path": "/home/exemplo/.claude.json",
        "scope": "global",
        "uid": "1001",
        "user": "exemplo",
        "risk": "medium",
        "fingerprint": "f" * 16,
        "previous_fingerprint": "",
        "first_seen": "1766232000",
        "last_seen": "1766232000",
        "source": "mcp:user:1001",
        "source_status": "complete",
        "_op": "added",
    }
    return {**base, **extra}


def _prov(**over: Any) -> str:
    doc = {
        "origin": "npm",
        "publisher": "@acme",
        "package": "@acme/github-mcp",
        "version": "1.4.2",
        "integrity": "none",
        "assurance": "pinned",
        "signature": "not_checked",
        "dependencies": [{"ecosystem": "npm", "name": "zod", "version": "3.23.8", "origin": "config_args"}],
        "permissions": ["env:GITHUB_TOKEN", "fs:/home/exemplo/projetos"],
        "evidence": ["package:args"],
        "version_of_rules": "provenance/1",
    }
    doc.update(over)
    return json.dumps(doc)


def _call(**over: Any) -> dict[str, str]:
    row = {
        "consumer": "pack",
        "seq": "1",
        "call_id": f"cal-{uuid.uuid4().hex[:12]}",
        "at": str(int(time.time())),
        "channel": "mcp_gateway",
        "client": "claude_code",
        "client_version": "",
        "session": SESSION,
        "instance": INSTANCE,
        "uid": "1000",
        "server": "github",
        "server_version": "1.4.2",
        "tool": "delete_branch",
        "tool_identity": OLD_ID,
        "action": "destructive",
        "params_hash": "ef" * 32,
        "resource_hash": "01" * 32,
        "decision": "allow",
        "effective": "allow",
        "reason": "rule",
        "rule_id": "excecao-github",
        "policy_rev": REV,
        "pending_id": "",
        "approval_id": "",
        "binding_hash": "",
        "forward_state": "completed",
        "result": "ok",
        "contingency": "0",
        "unknown_fields": "[]",
        "arg_keys": '["branch","repo"]',
        "committed": "1",
        "arg_bytes": "41",
        "latency_ms": "3",
        "changed_fields": "[]",
    }
    row.update({k: str(v) for k, v in over.items()})
    return row


def _policy(api, org) -> None:
    doc = {
        "v": 2,
        "rev": REV,
        "mode": "enforce",
        "defaults": {"ai_agent": "monitor"},
        "rules": [],
        "governance": {
            "mode": "enforce",
            "unknown": {"hook": "audit", "mcp_gateway": "deny"},
            "contingency": {"hook": {"low": "allow", "high": "deny"}, "mcp_gateway": {"low": "deny", "high": "deny"}},
            "hold_s": 110,
            "approval": {"ttl_s": 900, "four_eyes": False},
            "servers": [{"id": "github", "versions": ["1.4.2"], "trust_annotations": False}],
            "tools": [{"server": "github", "tool": "delete_branch", "action": "destructive", "resource_arg": "/repo"}],
            "rules": [
                {
                    "id": "excecao-github",
                    "decision": "allow",
                    "match": {"server": "github", "tool": "delete_branch", "tool_identity": OLD_ID},
                    "expires_at": "2027-03-01T00:00:00Z",
                    "exception": {"owner": "rita.souza", "justification": "limpeza de branches", "ticket": "CHG-1"},
                },
                {"id": "g-destrutiva", "decision": "ask", "match": {"server": "github", "action": "destructive"}},
            ],
        },
    }
    r = api.post("/api/ai/governance/policy", json={"document": doc}, headers=auth(org["admin"]))
    assert r.status_code == 201, r.text


def _approval(org, identity: str, *, tool: str = "delete_branch") -> str:
    binding = {
        "org": str(org["tenant"]),
        "device": org["device"]["device_id"],
        "instance": INSTANCE,
        "session": SESSION,
        "channel": "mcp_gateway",
        "client": "claude_code",
        "server": "github",
        "serverVersion": "1.4.2",
        "tool": tool,
        "toolIdentity": identity,
        "paramsHash": "ef" * 32,
        "target": "01" * 32,
        "policyRev": REV,
        "ruleId": "g-destrutiva",
    }
    approval_id = f"apv-{uuid.uuid4().hex[:24]}"
    with session_scope() as db:
        db.add(
            AiToolApproval(
                tenant_id=org["tenant"],
                device_id=uuid.UUID(org["device"]["device_id"]),
                approval_id=approval_id,
                pending_id=f"pnd-{uuid.uuid4().hex[:24]}",
                verdict="approve",
                binding=binding,
                binding_hash=gp.binding_hash(binding),
                summary={"tool": tool, "server": "github"},
                ttl_s=900,
                pending_expires_at=utc_now() + timedelta(minutes=10),
                first_at=utc_now() - timedelta(minutes=5),
                created_at=utc_now() - timedelta(minutes=5),
            )
        )
    return approval_id


def _approval_row(approval_id: str) -> AiToolApproval:
    with session_scope() as db:
        a = db.query(AiToolApproval).filter_by(approval_id=approval_id).one()
        db.expunge(a)
        return a


def _assessments(api, org, **params: Any) -> dict[str, Any]:
    r = api.get("/api/ai/supply-chain/assessments", params=params, headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    return r.json()


# ----------------------------------------------------------------------------- reavaliação na mudança


def test_tool_description_change_reopens_invalidates_approval_and_exception_and_lists_sessions(api, gw, org):
    _policy(api, org)
    stale = _approval(org, OLD_ID)
    current = _approval(org, NEW_ID)
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            ar.item("exec_ai_tool_calls", _call(at=now - 120), now - 120),
            ar.item(
                "exec_ai_tool_calls",
                _call(
                    seq="2",
                    at=now - 30,
                    session="",
                    tool_identity=NEW_ID,
                    decision="deny",
                    effective="invalidated",
                    reason="tool_identity_changed",
                    forward_state="invalidated",
                    result="",
                    rule_id="",
                    changed_fields='["description"]',
                ),
                now - 30,
            ),
        ],
        next(org["batch"]),
    )
    got = _assessments(api, org)
    assert got["sync"] == "ok" and got["counts"]["open"] == 1, got
    a = got["items"][0]
    assert (a["subject_type"], a["trigger"], a["changed"]) == ("tool", "tool_identity_changed", ["description"])
    assert (a["server"], a["tool"], a["fingerprint"]) == ("github", "delete_branch", NEW_ID)
    assert [x["approval_id"] for x in a["invalidated_approvals"]] == [stale], "só a da identidade antiga"
    assert a["incompatible_exceptions"] == [
        {
            "policy_rev": REV,
            "rule_id": "excecao-github",
            "decision": "allow",
            "owner": "rita.souza",
            "ticket": "CHG-1",
            "expires_at": "2027-03-01T00:00:00Z",
            "why": "pinned_to_old_identity",
        }
    ]
    assert a["sessions_tracked"] is True
    assert [(s["session"], s["calls"], s["identities"]) for s in a["impacted_sessions"]] == [(SESSION, 1, [OLD_ID])]
    # a aprovação da 3A fica invalidada (a outra, já na identidade nova, não)
    assert _approval_row(stale).invalidated_reason == "tool_identity_changed"
    assert _approval_row(current).invalidated_at is None
    with session_scope() as db:
        row = db.query(AiToolApproval).filter_by(approval_id=stale).one()
        assert ai_governance.approval_state(row, None, None) == "invalidated"
    # idempotente: ler de novo não abre outra
    assert _assessments(api, org)["total"] == 1
    # decisão: analista não decide; exceção exige validade; decidida não volta
    path = f"/api/ai/supply-chain/assessments/{a['id']}/decision"
    body = {"decision": "accept_with_exception", "note": "revisada com o time de plataforma"}
    assert api.post(path, json=body, headers=auth(org["analyst"])).status_code == 403
    assert api.post(path, json=body, headers=auth(org["responder"])).status_code == 400
    until = (utc_now() + timedelta(days=30)).isoformat()
    r = api.post(path, json={**body, "valid_until": until}, headers=auth(org["responder"]))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "accepted_with_exception" and r.json()["decision"]["valid_until"]
    again = api.post(path, json={"decision": "reject", "note": "outra opinião aqui"}, headers=auth(org["responder"]))
    assert again.status_code == 409


def test_dependency_and_load_risk_changes_reopen_and_supersede(api, gw, org):
    approval = _approval(org, OLD_ID, tool="create_issue")
    mcp = "mcp:claude_code:/home/exemplo/.claude.json:github"
    model = "model:/home/exemplo/.cache/modelos/classificador.pt"
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            ar.item(
                "inv_ai_asset_changes",
                _change("changed", mcp, changed_aspects="dependency", provenance=_prov(), identity="pinned"),
                now - 90,
            ),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "changed",
                    model,
                    asset_type="model",
                    client="pytorch",
                    name="classificador.pt",
                    path="/home/exemplo/.cache/modelos/classificador.pt",
                    risk="high",
                    changed_aspects="load_risk",
                    signals="pickle_dangerous_import,pickle",
                    analysis="complete",
                    sha256="0f" * 32,
                    identity="unknown",
                    source="model:user:1001",
                ),
                now - 80,
            ),
        ],
        next(org["batch"]),
    )
    got = _assessments(api, org)
    by_key = {a["subject_key"]: a for a in got["items"]}
    assert by_key[mcp]["changed"] == ["dependency"] and by_key[mcp]["identity"] == "pinned"
    assert [x["approval_id"] for x in by_key[mcp]["invalidated_approvals"]] == [approval]
    assert by_key[mcp]["provenance"]["dependencies"][0]["name"] == "zod"
    assert by_key[mcp]["provenance"]["permissions"] == ["env:GITHUB_TOKEN", "fs:~/projetos"], "home redigido"
    m = by_key[model]
    assert (m["changed"], m["risk"], m["signals"], m["sessions_tracked"]) == (
        ["load_risk"],
        "high",
        ["pickle_dangerous_import", "pickle"],
        False,
    )
    # uma nova mudança do mesmo servidor substitui a aberta
    _post(
        gw,
        org["device"],
        [ar.item("inv_ai_asset_changes", _change("changed", mcp, changed_aspects="permissions"), now - 10)],
        next(org["batch"]),
    )
    got = _assessments(api, org, subject_key=mcp)
    assert sorted(a["status"] for a in got["items"]) == ["open", "superseded"]
    detail = api.get(f"/api/ai/supply-chain/assessments/{got['items'][0]['id']}", headers=auth(org["analyst"])).json()
    assert len(detail["history"]) == 1 and detail["history"][0]["status"] == "superseded"


# ----------------------------------------------------------------------------- AI-BOM


def _validator():
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    resources = []
    for name, digest in SCHEMA_SHA256.items():
        raw = (SCHEMAS / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest, f"{name} não é o esquema oficial fixado"
        doc = json.loads(raw)
        resources.append((doc["$id"], Resource.from_contents(doc)))
    registry = Registry().with_resources(resources)
    schema = json.loads((SCHEMAS / "bom-1.7.schema.json").read_bytes())
    assert schema["$id"] == sc.SCHEMA_URL and SCHEMA_SHA256["bom-1.7.schema.json"] == sc.SCHEMA_SHA256
    return Draft7Validator(schema, registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def test_aibom_is_valid_cyclonedx_traceable_and_without_sensitive_data(api, gw, org):
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            ar.item(
                "inv_ai_asset_changes",
                _change("added", "mcp:claude_code:/home/exemplo/.claude.json:github", provenance=_prov()),
                now - 60,
            ),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "added",
                    "mcp:claude_code:/home/exemplo/.claude.json:remoto",
                    name="remoto",
                    provenance=json.dumps(
                        {
                            "origin": "remote_service",
                            "publisher": "mcp.exemplo.com",
                            "integrity": "none",
                            "assurance": "name_only",
                            "signature": "not_checked",
                            "version_of_rules": "provenance/1",
                        }
                    ),
                    identity="name_only",
                ),
                now - 60,
            ),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "added",
                    "model:/home/exemplo/.ollama/models/blobs/sha256-" + "1a" * 32,
                    asset_type="model",
                    client="ollama",
                    name="llama:8b",
                    path="/home/exemplo/.ollama/models/blobs/sha256-" + "1a" * 32,
                    risk="none",
                    sha256="1a" * 32,
                    identity="verified",
                    analysis="complete",
                    analyzer="load_risk/2",
                    provenance=json.dumps(
                        {
                            "origin": "ollama",
                            "integrity": "verified",
                            "sha256": "1a" * 32,
                            "declared_sha256": "1a" * 32,
                            "assurance": "verified",
                            "signature": "not_checked",
                            "version_of_rules": "provenance/1",
                        }
                    ),
                    source="model:user:1001",
                ),
                now - 60,
            ),
            ar.item(
                "inv_ai_asset_changes",
                _change(
                    "added",
                    "instr:/srv/projeto-x/.claude/skills/deploy/SKILL.md",
                    asset_type="instruction",
                    client="claude_code",
                    name="SKILL.md",
                    path="/srv/projeto-x/.claude/skills/deploy/SKILL.md",
                    scope="/srv/projeto-x",
                    risk="high",
                    signals="invisible_unicode",
                    sha256="2b" * 32,
                    identity="pinned",
                    provenance=json.dumps(
                        {
                            "origin": "project_file",
                            "repository": "https://usuario:segredo@git.exemplo.com/acme/projeto-x.git?token=x",
                            "revision": "3" * 40,
                            "integrity": "computed",
                            "assurance": "pinned",
                            "signature": "not_checked",
                            "version_of_rules": "provenance/1",
                        }
                    ),
                    source="instr:project:/srv/projeto-x",
                ),
                now - 60,
            ),
        ],
        next(org["batch"]),
    )
    assets = api.get("/api/ai/assets", headers=auth(org["analyst"])).json()
    refs = {i["bom_ref"] for i in assets["items"]}
    assert len(refs) == 4
    r = api.get("/api/ai/supply-chain/aibom", headers=auth(org["analyst"]))
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    text = r.text
    doc = r.json()
    errors = sorted(_validator().iter_errors(doc), key=lambda e: list(e.absolute_path))
    assert not errors, [f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]]
    assert (doc["bomFormat"], doc["specVersion"]) == ("CycloneDX", "1.7")
    # rastreável: cada ativo do inventário é um componente
    comps = {c["bom-ref"]: c for c in doc["components"]}
    assert refs <= set(comps)
    model = next(c for c in comps.values() if c["type"] == "machine-learning-model")
    assert model["hashes"] == [{"alg": "SHA-256", "content": "1a" * 32}]
    mcp = next(c for c in comps.values() if c["type"] == "application" and c.get("purl"))
    assert mcp["purl"] == "pkg:npm/%40acme/github-mcp@1.4.2"
    # dependência só a declarada (config_args), nenhuma inferida
    assert [(d["ref"], len(d["dependsOn"])) for d in doc["dependencies"]] == [(mcp["bom-ref"], 1)]
    for d in doc["dependencies"]:
        dep = comps[d["dependsOn"][0]]
        assert (
            dep["name"] == "zod" and {"name": "segark:dependency_origin", "value": "config_args"} in dep["properties"]
        )
    # sem dado sensível: sem home, usuário, credencial, query, valor de variável nem nome do host
    for needle in ("/home/", "exemplo/", "segredo", "usuario", "token=", "estacao-ia-05"):
        assert needle not in text, needle
    assert "env:GITHUB_TOKEN" in text, "o nome da variável é permissão; o valor nunca vem"
    # extensões declaradas: toda propriedade segark:* usada está na lista
    declared = next(p["value"] for p in doc["metadata"]["properties"] if p["name"] == "segark:extensions")
    used = {p["name"] for c in doc["components"] for p in c.get("properties", [])}
    assert used <= set(declared.split(",")), used - set(declared.split(","))
    # o nome do host só sai quando pedido
    named = api.get("/api/ai/supply-chain/aibom?include_hostnames=true", headers=auth(org["analyst"]))
    assert "estacao-ia-05" in named.text
    summary = api.get("/api/ai/supply-chain/aibom?summary=true", headers=auth(org["analyst"])).json()
    assert summary["schema_sha256"] == sc.SCHEMA_SHA256 and summary["components"] == len(doc["components"])


def test_provenance_from_the_agent_is_redacted_again():
    p = sc.clean_provenance(
        json.dumps(
            {
                "origin": "git",
                "repository": "https://u:p@git.exemplo.com/a/b.git?x=1#f",
                "dependencies": [
                    {"ecosystem": "pypi", "name": "requests", "origin": "config_args"},
                    {"ecosystem": "pypi", "name": "inferida", "origin": "lockfile"},
                ],
                "permissions": ["fs:/home/outra/.ssh", "env:API_KEY", "x\x01y"],
            }
        )
    )
    assert p is not None
    assert p["repository"] == "https://git.exemplo.com/a/b.git"
    assert [d["name"] for d in p["dependencies"]] == ["requests"]
    assert p["permissions"] == ["fs:~/.ssh", "env:API_KEY"]
    assert p["signature"] == "not_checked"
    assert sc.clean_provenance("{não é json") is None and sc.clean_provenance("") is None


# ----------------------------------------------------------------------------- controles


def test_control_mapping_has_scope_exceptions_validity_and_never_certifies(api, org):
    got = api.get("/api/ai/supply-chain/controls", headers=auth(org["analyst"])).json()
    assert "Não certifica conformidade" in got["disclaimer"]
    iso_fw = next(f for f in got["frameworks"] if f["id"] == "iso_42001")
    assert iso_fw["verified"] is False and "Não verificado" in iso_fw["note"]
    assert {i["status"] for i in got["items"]} == {"undefined"}
    body = {"scope": "hosts Linux de desenvolvimento", "exceptions": "laboratório", "owner": "segurança"}
    past = (utc_now() - timedelta(days=1)).isoformat()
    assert api.put("/api/ai/supply-chain/controls/sc-aibom", json=body, headers=auth(org["analyst"])).status_code == 403
    assert api.put("/api/ai/supply-chain/controls/nao-existe", json=body, headers=auth(org["admin"])).status_code == 404
    r = api.put(
        "/api/ai/supply-chain/controls/sc-aibom", json={**body, "valid_until": past}, headers=auth(org["admin"])
    )
    assert r.status_code == 200 and r.json()["status"] == "expired"
    future = (utc_now() + timedelta(days=90)).isoformat()
    r = api.put(
        "/api/ai/supply-chain/controls/sc-aibom", json={**body, "valid_until": future}, headers=auth(org["admin"])
    )
    assert (r.json()["status"], r.json()["scope"], r.json()["updated_by"]["name"]) == (
        "valid",
        body["scope"],
        r.json()["updated_by"]["name"],
    )


# ----------------------------------------------------------------------------- migração


@pytest.fixture
def scratch():
    import os

    from sqlalchemy import create_engine, text

    from openedr.settings import get_settings
    from tests.conftest import _OWNER_URL

    base, name = _OWNER_URL.rsplit("/", 1)
    db_name = f"{name}_mig0084"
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


def test_migration_0084_up_and_down(scratch):
    from alembic import command
    from sqlalchemy import create_engine, text

    from openedr.cli import _alembic

    cfg = _alembic()
    command.upgrade(cfg, "0084")
    engine = create_engine(scratch)
    try:
        with engine.connect() as c:
            for table in ("ai_supply_assessment", "ai_control_mapping"):
                assert c.execute(text(f"SELECT to_regclass('{table}')")).scalar() == table
            cols = {
                r[0]
                for r in c.execute(
                    text("SELECT column_name FROM information_schema.columns WHERE table_name='ai_tool_approval'")
                )
            }
            assert {"invalidated_at", "invalidated_reason", "invalidated_by"} <= cols
        command.downgrade(cfg, "0082")
        with engine.connect() as c:
            assert c.execute(text("SELECT to_regclass('ai_supply_assessment')")).scalar() is None
        command.upgrade(cfg, "0084")
    finally:
        engine.dispose()
