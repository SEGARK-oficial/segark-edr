"""Navegador, rede e dados da governança de IA (fase 4A; ``openedr/browser_data.py`` e ``browser_data_policy.py``;
contrato do agente ``docs/contratos/navegador-rede-dados.md``, segark-edr-agent, branch ``feat/governanca-ia-4a``).

* Política: esquema estrito (campo desconhecido, regex com quantificador aninhado, limite fora da faixa, classificador
  não declarado recusam a política inteira) e a decisão do §3 célula a célula da matriz conta × direção × ação.
* Cobertura (§6): batimento velho é ``extension_inactive``, perfil sem gestão é ``unmanaged_profile``; nenhum estado de
  lacuna vira bloqueio.
* Ingestão (§7): token da organização, lote estrito (campo desconhecido ou texto livre: 400), domínio só de conta
  corporativa, teto de corpo e de eventos, e o marcador de conteúdo nunca persistido.
* Destinos de rede (§8.2): as linhas do pacote ``linux/net_ai_attribution`` com origem e confiança.
* Distribuição (§10): artefatos com ``ExtensionSettings`` ``force_installed`` e a política em ``3rdparty``.

Dados fictícios: organização, hosts, contas e domínios inventados.
"""

import copy
import json
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import update

from openedr import browser_data as bd
from openedr import browser_data_policy as bp
from openedr import clickhouse
from openedr.db import session_scope
from openedr.models import BrowserDataPolicy, BrowserInstallation
from openedr.policy import pack
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

EXT_ID = "mknglbhhkjgmpiimamcjljnhpdcjpgho"
MARKER = "MARCADOR-CONTEUDO-FICTICIO-4A"


def policy(rev: str = "bdp-2026-12-20.1", mode: str = "enforce") -> dict[str, Any]:
    return {
        "schema": bp.SCHEMA,
        "rev": rev,
        "mode": mode,
        "corporateDomains": ["empresa.example"],
        "apps": {
            "custom": [
                {
                    "id": "chat_lab",
                    "name": "Chat de laboratório",
                    "hosts": ["127.0.0.1"],
                    "accountSelector": "[data-conta]",
                    "composerSelector": "#entrada",
                    "sendSelector": "#enviar",
                    "responseSelector": "#respostas",
                }
            ],
            "blocked": ["chat_proibido"],
        },
        "classifiers": {
            "builtin": ["cpf", "cnpj", "secret_key", "private_key", "jwt", "email"],
            "custom": [{"id": "projeto_x", "label": "Projeto X", "pattern": "PROJ-X-[0-9]{4}", "flags": "i"}],
            "keywords": [{"id": "confidencial", "terms": ["CONFIDENCIAL-FICTICIO"]}],
        },
        "rules": [
            {
                "id": "corp-mascara",
                "account": ["corporate"],
                "direction": "input",
                "actions": ["paste", "submit", "attach"],
                "classifiers": ["cpf", "cnpj"],
                "decision": "mask",
            },
            {
                "id": "pessoal-recusa",
                "account": ["personal"],
                "direction": "input",
                "actions": ["paste", "submit", "attach"],
                "decision": "block",
                "message": "Conta pessoal: dados da empresa não podem ser enviados.",
            },
            {
                "id": "desconhecida-orienta",
                "account": ["unknown"],
                "direction": "input",
                "classifiers": ["cpf", "cnpj"],
                "decision": "warn",
            },
            {"id": "segredo", "classifiers": ["secret_key", "private_key"], "direction": "input", "decision": "block"},
            {"id": "saida-pessoal", "account": ["personal"], "direction": "output", "decision": "block"},
        ],
        "defaults": {"detected": "report", "clean": "allow"},
        "unsupported": {"format": "block", "size": "warn", "language": "report", "stream": "report"},
        "limits": {"maxTextBytes": 65536, "maxFileBytes": 1048576},
    }


# ============================================================================ esquema (§2)


def test_the_example_policy_is_valid():
    doc = policy()
    doc["apps"]["custom"][0]["category"] = "ai_chat"
    p = bp.validate(doc)
    assert p.rev == "bdp-2026-12-20.1" and p.mode == "enforce"
    assert {"cpf", "projeto_x", "confidencial"} <= set(p.classifier_ids)


@pytest.mark.parametrize(
    ("mutate", "path"),
    [
        (lambda d: d.update(extra=1), "extra"),
        (lambda d: d["rules"][0].update(text="segredo"), "rules[0].text"),
        (lambda d: d["apps"]["custom"][0].update(url="https://x"), "apps.custom[0].url"),
        (lambda d: d["apps"]["custom"][0].update(category="chat"), "apps.custom[0].category"),
        (lambda d: d.update(schema="openedr.browser-data-policy/v2"), "schema"),
        (lambda d: d.update(mode="block"), "mode"),
        (lambda d: d["rules"][1].update(decision="deny"), "rules[1].decision"),
        (lambda d: d["rules"][0].update(classifiers=["cartao"]), "rules[0].classifiers[0]"),
        (lambda d: d["classifiers"]["custom"][0].update(pattern="(a+)+$"), "classifiers.custom[0].pattern"),
        (lambda d: d["classifiers"]["custom"][0].update(pattern="(\\w{2,})*x"), "classifiers.custom[0].pattern"),
        (lambda d: d["classifiers"]["custom"][0].update(pattern="(abc"), "classifiers.custom[0].pattern"),
        (lambda d: d["classifiers"]["custom"][0].update(flags="g"), "classifiers.custom[0].flags"),
        (lambda d: d["limits"].update(maxTextBytes=10), "limits.maxTextBytes"),
        (lambda d: d["limits"].update(maxFileBytes=64 * 1024 * 1024), "limits.maxFileBytes"),
        (lambda d: d.update(corporateDomains=["Empresa.Example"]), "corporateDomains[0]"),
        (lambda d: d["apps"]["custom"][0].update(hosts=["https://chat.lab"]), "apps.custom[0].hosts[0]"),
        (lambda d: d["unsupported"].pop("stream"), "unsupported.stream"),
        (lambda d: d.pop("defaults"), "defaults"),
        (lambda d: d["rules"].append(copy.deepcopy(d["rules"][0])), "rules[5]"),
    ],
)
def test_any_refusal_refuses_the_whole_policy(mutate, path):
    doc = policy()
    mutate(doc)
    with pytest.raises(bp.PolicyError) as exc:
        bp.validate(doc)
    assert exc.value.path == path, exc.value


# ============================================================================ decisão (§3), célula a célula


def _d(ctx: dict[str, Any], doc: dict[str, Any] | None = None) -> dict[str, Any]:
    return bp.decide(bp.validate(doc or policy()), {"app": "chat_lab", **ctx})


CPF = {"cpf": 1}


@pytest.mark.parametrize(
    ("account", "direction", "action", "detections", "decision", "effective", "rule"),
    [
        ("corporate", "input", "paste", CPF, "mask", "mask", "corp-mascara"),
        ("corporate", "input", "submit", {"cnpj": 2}, "mask", "mask", "corp-mascara"),
        ("corporate", "input", "attach", CPF, "mask", "mask", "corp-mascara"),
        ("corporate", "input", "type", CPF, "report", "report", None),
        ("corporate", "input", "submit", {"secret_key": 1}, "block", "block", "segredo"),
        ("corporate", "input", "submit", {"secret_key": 1, "cpf": 1}, "mask", "mask", "corp-mascara"),
        ("corporate", "input", "submit", {}, "allow", "allow", None),
        ("personal", "input", "paste", CPF, "block", "block", "pessoal-recusa"),
        ("personal", "input", "submit", CPF, "block", "block", "pessoal-recusa"),
        ("personal", "input", "attach", CPF, "block", "block", "pessoal-recusa"),
        ("personal", "input", "submit", {}, "block", "block", "pessoal-recusa"),
        ("unknown", "input", "submit", CPF, "warn", "warn", "desconhecida-orienta"),
        ("unknown", "input", "type", CPF, "warn", "warn", "desconhecida-orienta"),
        ("unknown", "input", "submit", {}, "allow", "allow", None),
        ("corporate", "output", "response_stream", CPF, "report", "report", None),
        ("personal", "output", "response_stream", CPF, "block", "report", "saida-pessoal"),
    ],
)
def test_matrix_cell(account, direction, action, detections, decision, effective, rule):
    r = _d({"account": account, "direction": direction, "action": action, "detections": detections})
    assert (r["decision"], r["effective"], r["ruleId"]) == (decision, effective, rule), r


def test_output_is_never_counted_as_blocked():
    ctx = {"account": "personal", "direction": "output", "action": "response_stream", "detections": CPF}
    r = _d(ctx)
    assert (r["unsupported"], r["reason"], r["effective"]) == ("stream", "stream_report_only", "report")
    doc = policy()
    doc["unsupported"]["stream"] = "warn"
    assert _d(ctx, doc)["effective"] == "warn"


def test_typing_never_blocks_on_its_own():
    ctx = {"account": "personal", "direction": "input", "action": "type", "detections": CPF}
    assert _d(ctx)["effective"] == "report"  # a regra pessoal não lista "type": vale o padrão com detecção
    doc = policy()
    doc["rules"][1]["actions"].append("type")
    r = _d(ctx, doc)
    assert (r["decision"], r["effective"]) == ("block", "warn")


def test_unsupported_cases_take_the_stricter_decision():
    base = {"account": "corporate", "direction": "input", "detections": CPF}
    r = _d({**base, "action": "attach", "fileExt": "pdf"})
    assert (r["decision"], r["unsupported"], r["reason"]) == ("block", "format", "unsupported")
    r = _d({**base, "action": "attach", "fileExt": "csv"})
    assert r["decision"] == "mask" and r["unsupported"] is None
    r = _d({**base, "action": "submit", "detections": {}, "unsupported": "size"})
    assert (r["decision"], r["reason"]) == ("warn", "unsupported")
    r = _d({**base, "action": "submit", "unsupported": "language"})
    assert r["decision"] == "mask"  # report é menos restritiva que a regra: vale a regra


def test_audit_mode_off_and_blocked_app():
    ctx = {"account": "personal", "direction": "input", "action": "submit", "detections": CPF}
    assert _d(ctx, policy(mode="audit"))["effective"] == "would_block"
    assert _d({**ctx, "account": "corporate"}, policy(mode="audit"))["effective"] == "would_mask"
    off = _d(ctx, policy(mode="off"))
    assert (off["decision"], off["effective"], off["reason"]) == ("allow", "allow", "mode_off")
    nav = bp.decide(bp.validate(policy()), {"app": "chat_proibido", "direction": "input", "action": "navigate"})
    assert (nav["effective"], nav["reason"]) == ("block", "app_blocked")


def test_specificity_then_most_restrictive_then_document_order():
    doc = policy()
    doc["rules"] = [
        {"id": "a", "account": ["corporate"], "decision": "report"},
        {"id": "b", "account": ["corporate"], "decision": "warn"},
        {"id": "c", "account": ["corporate"], "actions": ["submit"], "decision": "allow"},
    ]
    assert _d({"account": "corporate", "direction": "input", "action": "submit"}, doc)["ruleId"] == "c"
    r = _d({"account": "corporate", "direction": "input", "action": "paste"}, doc)
    assert r["ruleId"] == "b"


# ============================================================================ cobertura (§6)


def test_coverage_gap_is_never_a_block():
    now = 1_000_000
    common = {"heartbeat_s": 300, "browser": "chrome", "version": "143.0.7499.4", "mode": "enforce"}

    def state(**kw: Any) -> str:
        return bp.coverage_state(now=now, **{**common, **kw})

    assert state(last_seen=now - 10, reported="covered", managed=True) == "covered"
    assert state(last_seen=now - 901, reported="covered", managed=True) == "extension_inactive"
    assert state(last_seen=None, reported=None, managed=True) == "extension_inactive"
    assert state(last_seen=now, reported="unmanaged_profile", managed=False) == "unmanaged_profile"
    assert state(last_seen=now, reported="policy_invalid", managed=True) == "policy_invalid"
    assert state(last_seen=now, reported="covered", managed=True, version="120.0.1") == "unsupported_browser"
    assert state(last_seen=now, reported="covered", managed=True, browser="firefox") == "unsupported_browser"
    assert state(last_seen=now, reported="audit_only", managed=True, mode="audit") == "audit_only"
    assert not set(bp.COVERAGE_STATES) & set(bp.DECISIONS)
    assert set(bp.NO_COVERAGE) == set(bp.COVERAGE_STATES) - {"covered", "audit_only", "policy_stale"}


# ============================================================================ API


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-ia-4a")
    return {
        "tenant": tenant,
        "device": device,
        "admin": login(api, make_user(tenant, "admin")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }


def _issue(api, org) -> str:
    r = api.post("/api/ai/browser/tokens", headers=auth(org["admin"]))
    assert r.status_code == 201, r.text
    return r.json()["token"]


def _batch(org, events: list[dict[str, Any]], **over: Any) -> dict[str, Any]:
    base = {
        "schema": bp.EVENT_SCHEMA,
        "orgId": str(org["tenant"]),
        "deviceRef": "ESTACAO-IA-4A",
        "installId": "9b0c6a2e-1111-4c2d-8e0f-0123456789ab",
        "extension": {"id": EXT_ID, "version": "0.4.0"},
        "browser": {"name": "chrome", "version": "143.0.7499.4", "managed": True},
        "policyRev": "bdp-2026-12-20.1",
        "mode": "enforce",
        "dropped": 0,
        "events": events,
    }
    base.update(over)
    return base


def _decision(**over: Any) -> dict[str, Any]:
    e = {
        "kind": "decision",
        "id": str(uuid.uuid4()),
        "at": int(time.time() * 1000),
        "app": {"id": "chat_lab", "category": "ai_chat"},
        "host": "127.0.0.1",
        "account": {"kind": "corporate", "domain": "empresa.example"},
        "direction": "input",
        "action": "submit",
        "decision": "mask",
        "effective": "mask",
        "ruleId": "corp-mascara",
        "reason": "rule",
        "detections": [{"classifier": "cpf", "count": 2}],
        "bytes": 412,
        "file": None,
        "unsupported": None,
    }
    e.update(over)
    return e


def _heartbeat(state: str = "covered") -> dict[str, Any]:
    return {"kind": "heartbeat", "at": int(time.time() * 1000), "state": state, "catalogRev": "web-2026.12.20.1"}


def _post(gw, token: str, body: Any, **headers: str):
    """Pelo gateway, como a extensão (a API só lê o data lake)."""
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return gw.post(
        "/api/ext/browser/events",
        content=raw,
        headers={"authorization": f"Bearer {token}", "content-type": "application/json", **headers},
    )


def _lake_count(sql: str, params: dict[str, Any]) -> int:
    return int(clickhouse.client().query(sql, parameters=params).result_rows[0][0])


def test_policy_save_needs_admin_and_a_new_rev(api, org):
    r = api.post("/api/ai/browser/policy", json={"document": policy()}, headers=auth(org["analyst"]))
    assert r.status_code == 403
    r = api.post(
        "/api/ai/browser/policy", json={"document": policy(), "comment": "primeira"}, headers=auth(org["admin"])
    )
    assert r.status_code == 201, r.text
    assert r.json()["summary"]["rules"][0]["specificity"] == 8 + 2 + 1 + 1
    r = api.post("/api/ai/browser/policy", json={"document": policy()}, headers=auth(org["admin"]))
    assert r.status_code == 409
    bad = policy("bdp-2")
    bad["rules"][0]["decision"] = "deny"
    r = api.post("/api/ai/browser/policy", json={"document": bad}, headers=auth(org["admin"]))
    assert r.status_code == 422 and "rules[0].decision" in r.text
    v = api.post("/api/ai/browser/policy/validate", json={"document": bad}, headers=auth(org["analyst"])).json()
    assert v["valid"] is False and v["error"]["path"] == "rules[0].decision"
    got = api.get("/api/ai/browser/policy", headers=auth(org["analyst"])).json()
    assert got["current"]["rev"] == "bdp-2026-12-20.1" and got["extension"]["id"] == EXT_ID
    assert len(got["versions"]) == 1
    action = {
        "app": "chat_lab",
        "account": "personal",
        "direction": "input",
        "action": "paste",
        "detections": {"cpf": 1},
    }
    sim = api.post("/api/ai/browser/simulate", json={"action": action}, headers=auth(org["analyst"])).json()
    assert (sim["decision"], sim["effective"], sim["ruleId"]) == ("block", "block", "pessoal-recusa")
    sim = api.post(
        "/api/ai/browser/simulate",
        json={"action": action, "document": policy(mode="audit")},
        headers=auth(org["analyst"]),
    ).json()
    assert sim["effective"] == "would_block"


def test_ingest_requires_the_org_token(api, org, gw):
    token = _issue(api, org)
    body = _batch(org, [_heartbeat()])
    assert _post(gw, "oedrbx_naoexiste", body).status_code == 401
    assert gw.post("/api/ext/browser/events", json=body).status_code == 401
    # a API não recebe a ingestão: só o gateway escreve no data lake
    assert api.post("/api/ext/browser/events", json=body).status_code in (404, 405)
    other = make_tenant()
    assert _post(gw, token, _batch(org, [_heartbeat()], orgId=str(other))).status_code == 403
    r = _post(gw, token, body)
    assert r.status_code == 202, r.text
    # girar: o token anterior vale até o prazo de redistribuição
    token2 = _issue(api, org)
    assert _post(gw, token, body).status_code == 202 and _post(gw, token2, body).status_code == 202
    items = api.get("/api/ai/browser/tokens", headers=auth(org["admin"])).json()["items"]
    assert [i["state"] for i in items] == ["active", "expiring"]
    assert all("token" not in i for i in items)
    r = api.post(f"/api/ai/browser/tokens/{items[1]['id']}/revoke", headers=auth(org["admin"]))
    assert r.json()["state"] == "revoked"
    assert _post(gw, token, body).status_code == 401


def test_cors_only_for_the_configured_extension(api, org, gw):
    token = _issue(api, org)
    ok = gw.options("/api/ext/browser/events", headers={"origin": f"chrome-extension://{EXT_ID}"})
    assert ok.status_code == 204 and ok.headers["access-control-allow-origin"] == f"chrome-extension://{EXT_ID}"
    other = gw.options("/api/ext/browser/events", headers={"origin": "chrome-extension://" + "a" * 32})
    assert "access-control-allow-origin" not in other.headers
    bad = _post(gw, token, {"x": 1}, origin=f"chrome-extension://{EXT_ID}")
    assert bad.status_code == 400 and bad.headers["access-control-allow-origin"] == f"chrome-extension://{EXT_ID}"


@pytest.mark.parametrize(
    ("event", "path"),
    [
        (_decision(text=MARKER), "events[1].text"),
        (_decision(content=MARKER), "events[1].content"),
        (_decision(file={"name": f"{MARKER}.csv", "bytes": 10}), "events[1].file.name"),
        (_decision(host=f"127.0.0.1/{MARKER}"), "events[1].host"),
        (_decision(account={"kind": "personal", "domain": "pessoal.example"}), "events[1].account.domain"),
        (_decision(account={"kind": "corporate", "email": f"ana@{MARKER}.example"}), "events[1].account.email"),
        (_decision(ruleId=f"{MARKER} texto livre"), "events[1].ruleId"),
        (_decision(detections=[{"classifier": "cpf", "count": 1, "sample": MARKER}]), "events[1].detections[0].sample"),
        (_decision(effective="blocked"), "events[1].effective"),
        ({"kind": "screenshot", "at": 1}, "events[1].kind"),
        ({**_heartbeat(), "counts": {"allow": 1, "texto": MARKER}}, "events[1].counts.texto"),
        ({**_heartbeat(), "counters": {"allow": 1}}, "events[1].counters"),
        ({**_heartbeat(), "reason": "x" * 257}, "events[1].reason"),
        ({**_heartbeat(), "url": f"https://chat.example/{MARKER}"}, "events[1].url"),
    ],
)
def test_free_text_or_unknown_field_refuses_the_batch_and_nothing_is_stored(api, org, event, path, gw):
    token = _issue(api, org)
    r = _post(gw, token, _batch(org, [_decision(), event]))
    assert r.status_code == 400, r.text
    assert path in r.json()["error"]["message"]
    # o lote inteiro foi recusado: nem a decisão válida entrou, e o marcador não está em lugar nenhum
    tenant = {"t": str(org["tenant"])}
    assert (
        _lake_count("SELECT count() FROM events WHERE tenant_id = {t:String} AND feed = 'browser_data_events'", tenant)
        == 0
    )
    assert (
        _lake_count(
            "SELECT count() FROM events WHERE positionCaseInsensitive(toJSONString(columns), {m:String}) > 0",
            {"m": MARKER},
        )
        == 0
    )
    with session_scope() as db:
        assert db.query(BrowserInstallation).filter_by(tenant_id=org["tenant"]).count() == 0


def test_limits_of_the_batch(api, org, gw):
    token = _issue(api, org)
    r = _post(gw, token, _batch(org, [_heartbeat()] * 201))
    assert r.status_code == 400 and "events" in r.text
    r = _post(gw, token, b"{" + b" " * (300 * 1024) + b"}")
    assert r.status_code == 413
    assert _post(gw, token, b"nao-json").status_code == 400


def test_decisions_reach_the_lake_without_content_and_coverage_follows_the_heartbeat(api, org, gw):
    token = _issue(api, org)
    events = [
        _heartbeat(),
        _decision(),
        _decision(account={"kind": "personal"}, decision="block", effective="block", ruleId="pessoal-recusa"),
        _decision(
            account={"kind": "unknown"},
            action="attach",
            decision="block",
            effective="block",
            ruleId=None,
            reason="unsupported",
            unsupported="format",
            file={"ext": "pdf", "mime": "application/pdf", "bytes": 20480},
            detections=[],
        ),
        _decision(
            direction="output",
            action="response_stream",
            decision="block",
            effective="report",
            reason="stream_report_only",
            unsupported="stream",
            account={"kind": "personal"},
            ruleId="saida-pessoal",
        ),
    ]
    r = _post(gw, token, _batch(org, events))
    assert r.status_code == 202, r.text
    assert (r.json()["accepted"], r.json()["decisions"]) == (5, 4)
    # reenviar o mesmo lote não duplica (event_id deriva do id do evento)
    assert _post(gw, token, _batch(org, events)).status_code == 202
    page = api.get("/api/ai/browser/decisions", headers=auth(org["analyst"])).json()
    assert page["available"] and page["total"] == 4
    assert page["counts"]["account_kind"] == {"corporate": 1, "personal": 2, "unknown": 1}
    corp = next(i for i in page["items"] if i["account_kind"] == "corporate")
    assert corp["account_domain"] == "empresa.example" and corp["detections"] == [{"classifier": "cpf", "count": 2}]
    assert corp["hostname"] == "estacao-ia-4a" and corp["device_id"] == org["device"]["device_id"]
    out = next(i for i in page["items"] if i["direction"] == "output")
    assert (out["decision"], out["effective"], out["unsupported"]) == ("block", "report", "stream")
    assert all(i["account_domain"] == "" for i in page["items"] if i["account_kind"] != "corporate")
    filtered = api.get("/api/ai/browser/decisions?account=personal&direction=input", headers=auth(org["analyst"]))
    assert filtered.json()["total"] == 1

    cov = api.get("/api/ai/browser/coverage", headers=auth(org["analyst"])).json()
    assert cov["totals"]["covered"] == 1 and cov["items"][0]["covered"] is True
    assert cov["items"][0]["hostname"] == "estacao-ia-4a"
    # sem batimento por mais de 3 × heartbeatS: extensão inativa, sem cobertura, e nada vira bloqueio
    old = utc_now() - timedelta(seconds=901)
    with session_scope() as db:
        db.execute(
            update(BrowserInstallation)
            .where(BrowserInstallation.tenant_id == org["tenant"])
            .values(last_heartbeat_at=old, last_seen_at=old)
        )
    cov = api.get("/api/ai/browser/coverage", headers=auth(org["analyst"])).json()
    assert cov["items"][0]["state"] == "extension_inactive" and cov["items"][0]["covered"] is False
    assert not any(k in bp.DECISIONS for k in cov["totals"])


def test_unmanaged_profile_and_no_extension_are_no_coverage(api, gw, org):
    token = _issue(api, org)
    other = "0f0e0d0c-2222-4c2d-8e0f-0123456789ab"
    r = _post(
        gw,
        token,
        _batch(
            org,
            [_heartbeat("unmanaged_profile")],
            installId=other,
            deviceRef=None,
            browser={"name": "edge", "version": "143.0.3650.1", "managed": False},
        ),
    )
    assert r.status_code == 202, r.text
    # o inventário de pacotes do agente mostra o Chrome e o Firefox num host sem extensão relatando
    host = enroll(gw, make_enrollment_token(org["tenant"]), hostname="estacao-sem-extensao")
    rows = [
        ar.item("inv_deb_packages", {"name": "google-chrome-stable", "version": "143.0"}),
        ar.item("inv_deb_packages", {"name": "firefox", "version": "133.0"}),
        ar.item("inv_deb_packages", {"name": "bash", "version": "5.2"}),
    ]
    body, headers = feed_request(host, rows, batch_id=1)
    r = gw.post(f"/devices/{host['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text
    cov = api.get("/api/ai/browser/coverage", headers=auth(org["analyst"])).json()
    states = {i["install_id"]: i["state"] for i in cov["items"]}
    assert states[other] == "unmanaged_profile"
    gaps = {(g["hostname"], g["browser"]): g["state"] for g in cov["gaps"]}
    assert gaps == {
        ("estacao-sem-extensao", "chrome"): "no_extension",
        ("estacao-sem-extensao", "firefox"): "unsupported_browser",
    }
    assert all(not g["covered"] for g in cov["gaps"])
    assert cov["not_covered"] == 3 and cov["covered"] == 0


def _net(now: int, **over: str) -> dict[str, str]:
    row = {
        "window_start": str(now - now % 300),
        "window_s": "300",
        "instance": "1a2b3c4d:4242:99001",
        "instance_app": "claude_code",
        "instance_category": "ai_agent",
        "instance_source": "process_events",
        "process_guid": "1a2b3c4d:4250:99100",
        "pid": "4250",
        "executable": "/usr/bin/node",
        "uid": "1101",
        "direction": "out",
        "protocol": "tcp",
        "remote_address": "203.0.113.10",
        "remote_port": "443",
        "remote_scope": "public",
        "domain": "api.modelo-ficticio.example",
        "domain_source": "sni",
        "domain_confidence": "high",
        "domain_candidates": "",
        "destination_app": "",
        "destination_category": "",
        "connections": "3",
        "bytes_sent": "48213",
        "bytes_received": "912334",
        "attribution": "instance",
        "attribution_confidence": "high",
        "limits": "sni_client_declared,bytes_not_content",
    }
    row.update(over)
    return row


def test_network_attribution_rows_keep_source_and_confidence(api, gw, org):
    now = int(time.time())
    dns = _net(
        now,
        remote_address="198.51.100.7",
        domain="",
        domain_source="dns_ambiguous",
        domain_confidence="low",
        domain_candidates="a.exemplo-ficticio.example,b.exemplo-ficticio.example",
        attribution_confidence="medium",
        instance_source="proc",
        limits="dns_window_only,bytes_not_content",
    )
    feed = "net_ai_attribution"
    url = f"/devices/{org['device']['device_id']}/feeds/scheduled_query"
    body, headers = feed_request(org["device"], [ar.item(feed, _net(now), now), ar.item(feed, dns, now)], batch_id=1)
    assert gw.post(url, content=body, headers=headers).status_code == 202
    # reenviado num lote novo: a chave natural colapsa
    body, headers = feed_request(org["device"], [ar.item(feed, _net(now), now)], batch_id=2)
    assert gw.post(url, content=body, headers=headers).status_code == 202
    page = api.get("/api/ai/browser/network", headers=auth(org["analyst"])).json()
    assert page["available"] and page["total"] == 2 and page["instances"] == 1
    sni = next(i for i in page["items"] if i["domain_source"] == "sni")
    assert sni["domain"] == "api.modelo-ficticio.example" and sni["attribution_confidence"] == "high"
    assert sni["limits"] == ["sni_client_declared", "bytes_not_content"] and sni["bytes_received"] == 912334
    assert sni["hostname"] == "estacao-ia-4a"
    amb = next(i for i in page["items"] if i["domain_source"] == "dns_ambiguous")
    assert amb["domain"] == ""
    assert amb["domain_candidates"] == ["a.exemplo-ficticio.example", "b.exemplo-ficticio.example"]
    only = api.get("/api/ai/browser/network?confidence=medium", headers=auth(org["analyst"])).json()
    assert only["total"] == 1


def test_artifacts_force_install_and_carry_the_policy(api, org):
    r = api.post("/api/ai/browser/artifact", json={"format": "linux_json"}, headers=auth(org["admin"]))
    assert r.status_code == 409  # sem política salva
    api.post("/api/ai/browser/policy", json={"document": policy()}, headers=auth(org["admin"]))
    r = api.post("/api/ai/browser/artifact", json={"format": "linux_json"}, headers=auth(org["analyst"]))
    assert r.status_code == 403
    r = api.post("/api/ai/browser/artifact", json={"format": "linux_json"}, headers=auth(org["admin"]))
    assert r.status_code == 200 and r.headers["x-policy-rev"] == "bdp-2026-12-20.1"
    doc = r.json()
    assert doc["ExtensionSettings"][EXT_ID]["installation_mode"] == "force_installed"
    managed = doc["3rdparty"]["extensions"][EXT_ID]
    assert managed["orgId"] == str(org["tenant"]) and managed["policy"]["rev"] == "bdp-2026-12-20.1"
    assert managed["report"]["token"] == "COLE-AQUI-O-TOKEN-DE-INGESTAO"
    assert managed["report"]["url"].startswith("http") and managed["report"]["heartbeatS"] == 300
    bp.validate(managed["policy"])
    token = _issue(api, org)
    r = api.post("/api/ai/browser/artifact", json={"format": "linux_json", "token": token}, headers=auth(org["admin"]))
    assert r.json()["3rdparty"]["extensions"][EXT_ID]["report"]["token"] == token
    r = api.post(
        "/api/ai/browser/artifact", json={"format": "linux_json", "token": "oedrbx_outro"}, headers=auth(org["admin"])
    )
    assert r.status_code == 422
    for fmt, needle in (
        ("chrome_reg", "Policies\\Google\\Chrome\\3rdparty\\extensions\\" + EXT_ID),
        ("edge_reg", "Policies\\Microsoft\\Edge\\3rdparty\\extensions\\" + EXT_ID),
        ("mobileconfig", f"com.google.Chrome.extensions.{EXT_ID}"),
    ):
        r = api.post("/api/ai/browser/artifact", json={"format": fmt}, headers=auth(org["admin"]))
        assert r.status_code == 200 and needle in r.text, fmt
        assert ("ExtensionInstallForcelist" if fmt.endswith("_reg") else "force_installed") in r.text, fmt
        assert "COLE-AQUI-O-TOKEN-DE-INGESTAO" in r.text


def test_network_pack_is_gated_by_the_4a_announcement():
    queries = {q["name"]: q for q in pack.default_pack()["queries"]}
    q = queries["net_ai_attribution"]
    assert q["interval"] == 300 and "scope = 'ai'" in q["sql"] and q["category"] == "network"
    assert pack.query_gates(q) == {pack.GATE_AI_NETWORK}
    assert pack.GATE_AI_NETWORK not in pack.pack_gates({"policy": {"aiGovernance": "1"}})
    assert pack.GATE_AI_NETWORK in pack.pack_gates({"policy": {"aiGovernance": "1", "aiNetworkAttribution": "1"}})


def test_heartbeat_reason_keeps_only_the_field_path_and_counts_allowed(api, org, gw):
    token = _issue(api, org)
    beats = [
        {
            **_heartbeat("policy_invalid"),
            "reason": f"rules[3].decision: deve ser um de allow {MARKER}",
            "counts": {"allow": 7},
        },
        {**_heartbeat("policy_invalid"), "reason": f"{MARKER} com espaço", "counts": {"allow": 5}},
    ]
    for i, beat in enumerate(beats):
        r = _post(gw, token, _batch(org, [beat], installId=f"9b0c6a2e-1111-4c2d-8e0f-00000000000{i}"))
        assert r.status_code == 202, r.text
    with session_scope() as db:
        rows = {r.install_id: r for r in db.query(BrowserInstallation).filter_by(tenant_id=org["tenant"]).all()}
        assert rows["9b0c6a2e-1111-4c2d-8e0f-000000000000"].state_reason == "rules[3].decision"
        assert rows["9b0c6a2e-1111-4c2d-8e0f-000000000001"].state_reason == "outro"
        assert rows["9b0c6a2e-1111-4c2d-8e0f-000000000000"].allowed == 7
        assert all(
            MARKER not in json.dumps({c: str(getattr(r, c)) for c in ("state_reason", "accounts", "device_ref")})
            for r in rows.values()
        )
    cov = api.get("/api/ai/browser/coverage", headers=auth(org["analyst"])).json()
    assert {i["state"] for i in cov["items"]} == {"policy_invalid"} and cov["covered"] == 0
    assert MARKER not in json.dumps(cov)


def test_the_last_valid_policy_and_the_chosen_heartbeat_reach_the_console(api, org, gw):
    token = _issue(api, org)
    since = int(time.time() * 1000) - 86_400_000
    beat = {
        **_heartbeat("policy_stale"),
        "reason": "rules[0].decision",
        "policySince": since,
        "heartbeatS": 3600,
        "counts": {"allow": 1},
    }
    assert _post(gw, token, _batch(org, [beat])).status_code == 202
    other = "9b0c6a2e-1111-4c2d-8e0f-000000000009"
    lab = {"name": "chrome", "version": "110.0", "managed": True}
    r = _post(gw, token, _batch(org, [_heartbeat("unsupported_browser")], installId=other, browser=lab))
    assert r.status_code == 202, r.text
    old = utc_now() - timedelta(seconds=1800)  # 3 × 300 s já passou; 3 × 3600 s, não
    with session_scope() as db:
        db.execute(
            update(BrowserInstallation)
            .where(BrowserInstallation.tenant_id == org["tenant"])
            .values(last_heartbeat_at=old, last_seen_at=old)
        )
    cov = api.get("/api/ai/browser/coverage", headers=auth(org["analyst"])).json()
    items = {i["install_id"]: i for i in cov["items"]}
    stale = items["9b0c6a2e-1111-4c2d-8e0f-0123456789ab"]
    assert (stale["state"], stale["covered"], stale["state_reason"]) == ("policy_stale", True, "rules[0].decision")
    assert stale["heartbeat_s"] == 3600 and stale["policy_since"].startswith("20")
    assert items[other]["state"] == "extension_inactive"  # sem intervalo relatado (0.6.0): vale o padrão
    assert cov["catalog"] == {"apps": 38, "account": 0, "response": 0}


def test_policy_reason_is_a_closed_set():
    assert bd.policy_reason("rules[0].decision: deve ser um de: allow") == "rules[0].decision"
    assert bd.policy_reason("classifiers.custom[2].pattern quantificador aninhado") == "classifiers.custom[2].pattern"
    assert bd.policy_reason("$: documento acima de 65536 bytes") == "$"
    assert bd.policy_reason("rules.SEGREDO: x") == "outro"
    assert bd.policy_reason("CPF 123.456.789-09") == "outro"
    assert bd.policy_reason(None) is None


def test_artifact_refuses_a_stored_policy_the_browser_would_trim(api, org):
    """O Chrome descarta campo desconhecido aninhado antes de entregar o storage.managed à extensão: a recusa por campo
    desconhecido tem de acontecer aqui, antes de gerar o artefato."""
    doc = policy()
    doc["rules"][0]["extra"] = "o navegador tiraria isto em silêncio"
    with session_scope() as db:
        db.add(BrowserDataPolicy(tenant_id=org["tenant"], rev="bdp-gravada-a-mao", document=doc))
    r = api.post("/api/ai/browser/artifact", json={"format": "linux_json"}, headers=auth(org["admin"]))
    assert r.status_code == 422 and "rules[0].extra" in r.text
    r = api.post("/api/ai/browser/policy", json={"document": doc}, headers=auth(org["admin"]))
    assert r.status_code == 422 and "rules[0].extra" in r.text


def test_cors_accepts_the_configured_extra_ids(api, monkeypatch, gw):
    from openedr.settings import get_settings

    lab = "b" * 32
    monkeypatch.setattr(get_settings(), "browser_extension_allowed_ids", [lab, "nao-e-um-id"])
    ok = gw.options("/api/ext/browser/events", headers={"origin": f"chrome-extension://{lab}"})
    assert ok.headers["access-control-allow-origin"] == f"chrome-extension://{lab}"
    assert ok.headers["access-control-allow-headers"] == "authorization, content-type"
    assert ok.headers["access-control-allow-methods"] == "POST"
    bad = gw.options("/api/ext/browser/events", headers={"origin": "chrome-extension://nao-e-um-id"})
    assert "access-control-allow-origin" not in bad.headers
    web = gw.options("/api/ext/browser/events", headers={"origin": "https://site.example"})
    assert "access-control-allow-origin" not in web.headers
