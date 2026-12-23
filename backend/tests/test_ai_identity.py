"""Identidade e SaaS dos agentes de IA (governança de IA, fase 3B; docs/features/identidade-agentes-ia.md).

Aceites do marco 3B (plano do agente §10), cada um com o seu teste:

* identificar órfão, dormência e autorização excessiva (unidade e ponta a ponta com o provedor simulado);
* não classificar fonte indisponível como inativa (sem permissão, parcial, limitada, atrasada, cobertura curta);
* não somar escopos incompatíveis (contextos de token, identidade, recurso e usuário);
* autoridade desconhecida quando uma condição decisiva não é avaliável.

E o arcabouço: cliente HTTP (429 e ``Retry-After``, sigilo, somente leitura), sincronização incremental e
idempotente, saúde do conector, credencial cifrada por tenant, vínculo verificável com o endpoint e isolamento de
tenant. Dados FICTÍCIOS (``openedr/ai_identity/simulated.py``).
"""

import base64
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select

from openedr.ai_identity import evaluate as ev
from openedr.ai_identity import http as ph
from openedr.ai_identity import sealed, simulated, sync
from openedr.ai_identity.base import ResponseNotEnabled, execute_response
from openedr.db import session_scope
from openedr.models import AiAgent, AiConnector, AiConnectorCredential, AiGrant, AiPrincipal, AuditEvent
from openedr.settings import get_settings
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
FRESH = NOW - timedelta(hours=1)
KEK = base64.b64encode(bytes(range(1, 33))).decode()


def src(name: str = "fonte", status: str = "complete", at: datetime | None = FRESH, coverage: datetime | None = None):
    return ev.Source(name, status, at=at, coverage_from=coverage, label=name)


def grant(principal: str, permission: str, kind: str = "app_role", resource: str = "graph", **kw) -> ev.Grant:
    return ev.Grant(principal, kind, resource, "Microsoft Graph" if resource == "graph" else resource, permission, **kw)


def principal(pid: str = "p1", grants=(), enabled: bool | None = True, gsrc=None) -> ev.Principal:
    return ev.Principal(
        pid,
        f"Identidade {pid}",
        app_id=f"app-{pid}",
        enabled=enabled,
        grants_source=gsrc or src("grants"),
        grants=tuple(grants),
    )


def subject(**kw) -> ev.Subject:
    base = {
        "kind": "principal",
        "id": "s1",
        "name": "Sujeito fictício",
        "created_at": NOW - timedelta(days=400),
        "owners": (ev.Owner("u1", "user", "Ana Fictícia", True),),
        "owners_source": src("owners"),
        "usage": ev.Usage(NOW - timedelta(days=1), src("uso", coverage=NOW - timedelta(days=365))),
        "approval": ev.Approval("approved", ("Mail.Read",)),
    }
    base.update(kw)
    return ev.Subject(**base)


def codes(result) -> dict[str, str | None]:
    return {s["code"]: s.get("detail") for s in result["states"]}


CTX = ev.Context(now=NOW, dormancy_days=30, max_lag=timedelta(hours=24))


# ============================================================================= aceite: órfão, dormente, excessiva


def test_orphan_only_when_a_complete_source_confirms_no_active_owner():
    gone = (ev.Owner("u9", "user", "Carla Desligada", False),)
    r = ev.evaluate(subject(owners=gone), CTX)
    assert codes(r)["orphan"] == "owners_inactive"
    assert any("delegação e substituição" in x for s in r["states"] if s["code"] == "orphan" for x in s["reasons"])
    assert codes(ev.evaluate(subject(owners=()), CTX))["orphan"] == "no_owner"
    # um service principal como dono não é pessoa nem equipe responsável
    sp_owner = (ev.Owner("sp", "service_principal", "Outro app", True),)
    assert "orphan" in codes(ev.evaluate(subject(owners=sp_owner), CTX))
    # uma equipe ativa é responsável
    assert "orphan" not in codes(ev.evaluate(subject(owners=(ev.Owner("g", "group", "Equipe", True),)), CTX))


@pytest.mark.parametrize("status", ["forbidden", "partial", "throttled", "error", "missing"])
def test_orphan_never_inferred_from_an_unavailable_owner_source(status):
    r = ev.evaluate(subject(owners=(), owners_source=src("owners", status)), CTX)
    assert "orphan" not in codes(r)
    assert "coverage_insufficient" in codes(r)


def test_owner_with_unread_account_state_is_not_inactive():
    r = ev.evaluate(subject(owners=(ev.Owner("u1", "user", "Sem estado", None),)), CTX)
    assert "orphan" not in codes(r)
    assert "coverage_insufficient" in codes(r)


def test_dormant_previously_active_and_never_used():
    coverage = NOW - timedelta(days=365)
    old = ev.Usage(NOW - timedelta(days=120), src("uso", coverage=coverage))
    r = ev.evaluate(subject(usage=old), CTX)
    assert codes(r)["dormant"] == "previously_active"
    assert any("não a remove" in x for s in r["states"] if s["code"] == "dormant" for x in s["reasons"])
    never = ev.Usage(None, src("uso", coverage=coverage))
    assert (
        codes(ev.evaluate(subject(usage=never, created_at=NOW - timedelta(days=200)), CTX))["dormant"] == "never_used"
    )
    # criado antes da cobertura: sem uso na janela, mas não dá para dizer "nunca"
    r2 = ev.evaluate(subject(usage=never, created_at=NOW - timedelta(days=900)), CTX)
    assert codes(r2)["dormant"] == "no_use_in_window"
    # mais novo que a janela: ainda não é dormente
    assert "dormant" not in codes(ev.evaluate(subject(usage=never, created_at=NOW - timedelta(days=5)), CTX))
    # usado na janela: ativo
    assert "dormant" not in codes(ev.evaluate(subject(), CTX))


def test_excessive_only_for_proven_reachable_access_beyond_the_approved_policy():
    p = principal(grants=[grant("p1", "Mail.Read"), grant("p1", "Mail.Send")])
    r = ev.evaluate(subject(principals=(p,)), CTX)
    exc = next(s for s in r["states"] if s["code"] == "excessive")
    assert [e["permission"] for e in exc["excess"]] == ["Mail.Send"]
    assert exc["excess"][0]["path"][-1] == {
        "kind": "resource",
        "name": "Microsoft Graph",
        "id": "graph",
        "permission": "Mail.Send",
    }
    # recurso qualificado na política também vale
    ok = subject(principals=(p,), approval=ev.Approval("approved", ("Microsoft Graph/Mail.Read", "graph/Mail.Send")))
    assert "excessive" not in codes(ev.evaluate(ok, CTX))
    # delegado (em nome de usuário) não é acesso comprovado: não marca excesso
    d = principal(grants=[grant("p1", "Mail.Send", kind="delegated", consent_type="AllPrincipals")])
    assert "excessive" not in codes(ev.evaluate(subject(principals=(d,)), CTX))
    # identidade desabilitada: o caminho não é alcançável
    off = principal(grants=[grant("p1", "Mail.Send")], enabled=False)
    r_off = ev.evaluate(subject(principals=(off,)), CTX)
    assert "excessive" not in codes(r_off)
    assert r_off["relations"]["reachable"][0]["status"] == "not_reachable"


# ============================================================================= aceite: fonte indisponível ≠ inativo


@pytest.mark.parametrize(
    "usage_source",
    [
        src("uso", "forbidden", coverage=NOW - timedelta(days=365)),
        src("uso", "partial", coverage=NOW - timedelta(days=365)),
        src("uso", "throttled", coverage=NOW - timedelta(days=365)),
        src("uso", "error", coverage=NOW - timedelta(days=365)),
        src("uso", "missing"),
        src("uso", at=NOW - timedelta(days=3), coverage=NOW - timedelta(days=365)),  # atrasada
        src("uso", at=None, coverage=NOW - timedelta(days=365)),  # nunca lida por inteiro
        src("uso", coverage=NOW - timedelta(days=10)),  # cobre menos que a janela
        src("uso", coverage=None),
    ],
)
def test_unavailable_usage_source_never_becomes_dormant(usage_source):
    p = principal(grants=[grant("p1", "Files.ReadWrite.All")])
    r = ev.evaluate(subject(usage=ev.Usage(None, usage_source), principals=(p,)), CTX)
    assert "dormant" not in codes(r)
    cov = next(s for s in r["states"] if s["code"] == "coverage_insufficient")
    assert any("suspensas" in x for x in cov["reasons"])
    # a ausência de uso não apaga a permissão: o caminho continua alcançável
    assert r["relations"]["reachable"][0]["status"] == "reachable"
    assert r["relations"]["exercised"] == []


# ============================================================================= aceite: escopos incompatíveis


def test_incompatible_scopes_are_never_summed():
    a = principal("A", grants=[grant("A", "Mail.Read")])
    b = principal("B", grants=[grant("B", "Mail.Send", kind="delegated", consent_type="AllPrincipals")])
    r = ev.evaluate(subject(principals=(a, b), approval=None), CTX)
    contexts = r["relations"]["reachable"]
    assert {(c["principal"], c["token"]) for c in contexts} == {("A", "app"), ("B", "delegated")}
    assert all(c["combination"] == [] for c in contexts)
    assert "read_and_send" not in {f["key"] for f in r["risk"]["factors"]}
    # app e delegado da MESMA identidade e recurso também são contextos diferentes
    c = principal(
        "C", grants=[grant("C", "Mail.Read"), grant("C", "Mail.Send", kind="delegated", consent_type="AllPrincipals")]
    )
    rc = ev.evaluate(subject(principals=(c,), approval=None), CTX)
    assert len(rc["relations"]["reachable"]) == 2 and all(x["combination"] == [] for x in rc["relations"]["reachable"])
    # dois recursos diferentes no mesmo token de aplicativo: contextos separados
    d = principal("D", grants=[grant("D", "Mail.Read", resource="graph"), grant("D", "Mail.Send", resource="exchange")])
    rd = ev.evaluate(subject(principals=(d,), approval=None), CTX)
    assert all(x["combination"] == [] for x in rd["relations"]["reachable"])
    # o mesmo contexto (identidade + recurso + token de aplicativo): aí sim é uma combinação
    e = principal("E", grants=[grant("E", "Mail.Read"), grant("E", "Mail.Send")])
    re_ = ev.evaluate(subject(principals=(e,), approval=None), CTX)
    assert re_["relations"]["reachable"][0]["combination"] == ["Mail.Read", "Mail.Send"]
    assert "read_and_send" in {f["key"] for f in re_["risk"]["factors"]}


def test_delegated_user_session_includes_all_principals_scopes_only_by_the_provider_rule():
    f = principal(
        "F",
        grants=[
            grant("F", "Mail.Read", kind="delegated", consent_type="AllPrincipals"),
            grant("F", "Mail.Send", kind="delegated", consent_type="Principal", on_behalf_of="user-1"),
            grant("F", "Files.Read", kind="delegated", consent_type="Principal", on_behalf_of="user-2"),
        ],
    )
    ctxs = {
        c["on_behalf_of"]: c
        for c in ev.evaluate(subject(principals=(f,), approval=None), CTX)["relations"]["reachable"]
    }
    assert set(ctxs) == {None, "user-1", "user-2"}
    # a sessão do usuário 1 = AllPrincipals + o consentimento dele: lê e envia
    assert ctxs["user-1"]["includes_all_principals"] == ["Mail.Read"]
    assert ctxs["user-1"]["combination"] == ["Mail.Read", "Mail.Send"]
    # o consentimento do usuário 1 nunca vale para o usuário 2 nem para "todos"
    assert ctxs["user-2"]["combination"] == []
    assert [p["permission"] for p in ctxs[None]["paths"]] == ["Mail.Read"]


# ============================================================================= aceite: autoridade desconhecida


def test_unknown_authority_when_a_decisive_condition_cannot_be_evaluated():
    unknown_state = principal(grants=[grant("p1", "Mail.Send")], enabled=None)
    r = ev.evaluate(subject(principals=(unknown_state,)), CTX)
    assert r["relations"]["authority"] == "unknown"
    assert r["relations"]["reachable"][0]["status"] == "unknown"
    assert {p["key"] for p in r["relations"]["pending"]} == {"principal_enabled"}
    assert "excessive" not in codes(r)  # não comprovado
    assert r["risk"]["confidence"] == "reduced"
    stale = principal(grants=[grant("p1", "Mail.Send")], gsrc=src("grants", at=NOW - timedelta(days=5)))
    r2 = ev.evaluate(subject(principals=(stale,)), CTX)
    assert r2["relations"]["authority"] == "unknown"
    assert any(p["key"] == "grants_current" and "atrasada" in p["text"] for p in r2["relations"]["pending"])
    # identidade de execução declarada e não lida
    r3 = ev.evaluate(subject(kind="agent", run_as_unresolved=("app-x",)), CTX)
    assert r3["relations"]["authority"] == "unknown"
    assert r3["relations"]["pending"][0]["key"] == "run_as_identity"
    # vencida = não alcançável (decidido), não desconhecida
    expired = principal(grants=[grant("p1", "Mail.Send", expires_at=NOW - timedelta(days=1))])
    r4 = ev.evaluate(subject(principals=(expired,)), CTX)
    assert r4["relations"]["authority"] == "known" and r4["relations"]["reachable"][0]["status"] == "not_reachable"


def test_risk_is_explained_and_bounded():
    worst = subject(
        owners=(),
        approval=ev.Approval("approved", ()),
        principals=(
            principal(grants=[grant("p1", "Mail.Read"), grant("p1", "Mail.Send"), grant("p1", "Files.ReadWrite.All")]),
        ),
        connections=(ev.Connection("office365", "maker", "cr_outlook", "Ana"),),
    )
    r = ev.evaluate(worst, CTX)
    assert r["risk"]["score"] == 5
    assert {f["key"] for f in r["risk"]["factors"]} >= {
        "privileged_reachable",
        "read_and_send",
        "excessive",
        "orphan",
        "maker_credentials",
    }
    assert all(f["text"] for f in r["risk"]["factors"])
    calm = ev.evaluate(subject(), CTX)
    assert calm["risk"] == {"score": 1, "factors": [], "confidence": "high"}


# ============================================================================= cliente HTTP


def _client(handler, **kw) -> ph.ProviderClient:
    tokens = ph.TokenSource(
        "https://login.microsoftonline.com/x/oauth2/v2.0/token", "client", "segredo-que-nunca-aparece"
    )
    return ph.ProviderClient(httpx.Client(transport=httpx.MockTransport(handler)), tokens, **kw)


def _token_ok(request: httpx.Request) -> httpx.Response | None:
    if request.url.host == "login.microsoftonline.com":
        return httpx.Response(
            200, json={"access_token": "eyJhbGciOiJIUzI1NiJ9.segredo-do-token.assinatura", "expires_in": 3600}
        )
    return None


def test_http_retries_429_honouring_retry_after_then_succeeds():
    calls = {"n": 0}

    def handler(request):
        if (t := _token_ok(request)) is not None:
            return t
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(429, headers={"Retry-After": "7"}, json={"error": {"code": "TooManyRequests"}})
        return httpx.Response(200, json={"value": [{"id": "1"}]})

    slept: list[float] = []
    c = _client(handler, sleep=slept.append)
    assert list(c.pages("https://graph.microsoft.com/v1.0/x", "s")) == [([{"id": "1"}], None)]
    assert slept == [7.0, 7.0] and c.throttled == 2


def test_http_backoff_without_header_deadline_and_no_retry_on_403():
    def throttled(request):
        return _token_ok(request) or httpx.Response(429, json={})

    slept: list[float] = []
    c = _client(throttled, sleep=slept.append, rand=lambda: 1.0)
    with pytest.raises(ph.ProviderError) as e:
        c.get_json("https://graph.microsoft.com/v1.0/x", "s")
    assert e.value.kind == "throttled" and slept == [2.0, 4.0, 8.0, 16.0]
    # sem tempo no orçamento: desiste antes de esperar
    c2 = _client(
        lambda r: _token_ok(r) or httpx.Response(429, headers={"Retry-After": "120"}, json={}),
        deadline=time.monotonic() + 5,
        sleep=slept.append,
    )
    with pytest.raises(ph.ProviderError) as e2:
        c2.get_json("https://graph.microsoft.com/v1.0/x", "s")
    assert e2.value.kind == "throttled"
    n = {"calls": 0}

    def forbidden(request):
        if (t := _token_ok(request)) is not None:
            return t
        n["calls"] += 1
        return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied", "message": "negado"}})

    with pytest.raises(ph.ProviderError) as e3:
        _client(forbidden, sleep=slept.append).get_json("https://graph.microsoft.com/v1.0/x", "s")
    assert e3.value.kind == "forbidden" and n["calls"] == 1


def test_retry_after_http_date():
    when = "Sun, 20 Dec 2026 12:00:30 GMT"
    assert ph.retry_after(when, now=NOW.timestamp()) == 30.0
    assert ph.retry_after("lixo") is None and ph.retry_after("9999") == ph.MAX_RETRY_AFTER_S


def test_http_never_leaks_tokens_and_is_read_only(caplog):
    caplog.set_level(logging.DEBUG)
    seen: list[str] = []

    def handler(request):
        if (t := _token_ok(request)) is not None:
            return t
        seen.append(request.headers.get("Authorization", ""))
        return httpx.Response(
            500,
            json={
                "error": {"code": "x", "message": "falhou com Bearer eyJabc.def.ghijklmnopqrstu e client_secret=abc"}
            },
        )

    c = _client(handler, sleep=lambda _s: None)
    with pytest.raises(ph.ProviderError) as e:
        c.get_json("https://graph.microsoft.com/v1.0/x", "s")
    assert seen and seen[0].startswith("Bearer eyJ")  # o token vai ao provedor…
    text = f"{e.value} {e.value.text} {caplog.text} {c.tokens!r} {c!r}"
    for leak in ("segredo-do-token", "segredo-que-nunca-aparece", "eyJabc", "client_secret=abc"):
        assert leak not in text  # …e a nenhum outro lugar
    with pytest.raises(RuntimeError):
        c._send("DELETE", "https://graph.microsoft.com/v1.0/x", scope="s")


def test_http_refuses_next_link_to_another_host():
    def handler(request):
        if (t := _token_ok(request)) is not None:
            return t
        return httpx.Response(200, json={"value": [], "@odata.nextLink": "https://coletor.example.net/roubar"})

    with pytest.raises(ph.ProviderError, match="another host"):
        list(_client(handler).pages("https://graph.microsoft.com/v1.0/x", "s"))


def test_response_action_interface_is_defined_but_disabled():
    with pytest.raises(ResponseNotEnabled):
        execute_response(None)  # type: ignore[arg-type]


# ============================================================================= plataforma (Postgres)


@pytest.fixture
def kek(monkeypatch):
    monkeypatch.setenv("OPENEDR_RECOVERY_KEK", KEK)
    get_settings.cache_clear()
    yield
    monkeypatch.delenv("OPENEDR_RECOVERY_KEK", raising=False)
    get_settings.cache_clear()


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    return {
        "tenant": tenant,
        "admin": login(api, make_user(tenant, "admin")[1]),
        "responder": login(api, make_user(tenant, "responder")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "viewer": login(api, make_user(tenant, "viewer")[1]),
    }


def _create(api, org, kind: str, scenario: str = "default", name: str | None = None) -> dict:
    r = api.post(
        "/api/ai/connectors",
        json={
            "kind": kind,
            "name": name or f"{kind}-{scenario}",
            "mode": "simulated",
            "config": simulated.config(kind, scenario),
        },
        headers=auth(org["admin"]),
    )
    assert r.status_code == 201, r.text
    return r.json()


def _sync(api, org, cid: str) -> dict:
    r = api.post(f"/api/ai/connectors/{cid}/sync", headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    return r.json()


def _identities(api, org, **params) -> dict:
    r = api.get("/api/ai/identities", params=params, headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    return r.json()


def _by_ext(listing: dict) -> dict[str, dict]:
    return {i["external_id"]: i for i in listing["items"]}


def _states(row: dict) -> dict[str, str | None]:
    return {s["code"]: s["detail"] for s in row["states"]}


def test_entra_simulated_sync_finds_orphan_dormant_and_excessive(api, org):
    conn = _create(api, org, "entra_id")
    out = _sync(api, org, conn["id"])
    assert out["result"]["status"] == "complete"
    assert out["result"]["stats"]["throttled"] == 1  # o 429 do relatório foi repetido e deu certo
    assert out["result"]["changes"]["principals"]["added"] == 4  # o Microsoft Graph (primeira parte) fica fora
    assert out["connector"]["health"]["status"] == "ok"
    rows = _by_ext(_identities(api, org, kind="principal"))
    assert set(rows) == {simulated.SP_ORPHAN, simulated.SP_DORMANT, simulated.SP_EXCESSIVE, simulated.AGENT_ID}
    assert _states(rows[simulated.SP_ORPHAN])["orphan"] == "owners_inactive"
    assert _states(rows[simulated.SP_DORMANT])["dormant"] == "previously_active"
    assert "orphan" not in _states(rows[simulated.SP_DORMANT])
    # identidade de agente: patrocinadores não lidos e sem appId para o relatório → cobertura insuficiente, nunca órfã
    agent = _states(rows[simulated.AGENT_ID])
    assert "orphan" not in agent and "dormant" not in agent and "coverage_insufficient" in agent
    # a aprovação com política: o que passa dela e é alcançável vira permissão excessiva, com o caminho
    excessive = rows[simulated.SP_EXCESSIVE]
    assert _states(excessive)["unapproved"] == "unknown"
    r = api.put(
        f"/api/ai/identities/principal/{excessive['id']}/approval",
        json={
            "status": "approved",
            "allowed": ["User.Read.All", "Mail.Read", "User.Read", "Calendars.Read"],
            "note": "revisão fictícia",
        },
        headers=auth(org["admin"]),
    )
    assert r.status_code == 200, r.text
    detail = r.json()
    states = {s["code"]: s for s in detail["states"]}
    assert "unapproved" not in states
    assert [e["permission"] for e in states["excessive"]["excess"]] == ["Mail.Send"]
    assert [step["kind"] for step in states["excessive"]["excess"][0]["path"]] == ["principal", "grant", "resource"]
    # o delegado Files.Read (só para um usuário) não é acesso comprovado e não entra no excesso
    reach = {(c["token"], c["on_behalf_of"]): c for c in detail["relations"]["reachable"]}
    assert reach[("delegated", simulated.USER_DELEGATE)]["includes_all_principals"] == ["Calendars.Read", "User.Read"]
    assert {"Mail.Read", "Mail.Send"} <= set(reach[("app", None)]["combination"])
    assert detail["risk"]["score"] >= 4 and detail["relations"]["exercised"][0]["evidence"]["confidence"] == "confirmed"
    with session_scope() as db:
        assert db.execute(select(AuditEvent).where(AuditEvent.action == "ai_identity.approval")).scalars().first()


def test_sync_is_idempotent_incremental_and_removes_only_on_evidence(api, org):
    conn = _create(api, org, "entra_id")
    data = simulated.dataset(NOW)
    with session_scope() as db:
        c = sync.lock(db, org["tenant"], uuid.UUID(conn["id"]))
        first = sync.run(db, c, now=NOW, transport=simulated.transport(data), sleep=lambda _s: None)
        cursor = dict(c.cursor)
    assert first["changes"]["principals"]["added"] == 4 and first["changes"]["grants"]["added"] > 0
    assert "deltatoken" in cursor["principals"]
    # a mesma leitura de novo: nada muda
    data.throttle_once.clear()
    data.calls.clear()
    with session_scope() as db:
        c = sync.lock(db, org["tenant"], uuid.UUID(conn["id"]))
        again = sync.run(
            db, c, now=NOW + timedelta(minutes=5), transport=simulated.transport(data), sleep=lambda _s: None
        )
    assert again["changes"] == {k: {"added": 0, "updated": 0, "removed": 0} for k in ("principals", "agents", "grants")}
    assert any("deltatoken" in call or "/delta" in call for call in data.calls)
    # delta: uma identidade muda (desabilitada) e outra é removida; uma concessão some
    data.touch(simulated.SP_DORMANT, accountEnabled=False)
    data.remove(simulated.SP_ORPHAN)
    data.assignments[simulated.SP_EXCESSIVE] = data.assignments[simulated.SP_EXCESSIVE][:2]
    with session_scope() as db:
        c = sync.lock(db, org["tenant"], uuid.UUID(conn["id"]))
        delta = sync.run(
            db, c, now=NOW + timedelta(minutes=10), transport=simulated.transport(data), sleep=lambda _s: None
        )
    assert delta["changes"]["principals"] == {"added": 0, "updated": 1, "removed": 1}
    assert delta["changes"]["grants"]["removed"] == 1
    with session_scope() as db:
        rows = {
            p.external_id: p
            for p in db.execute(select(AiPrincipal).where(AiPrincipal.connector_id == uuid.UUID(conn["id"]))).scalars()
        }
        assert rows[simulated.SP_ORPHAN].removed_at is not None
        assert rows[simulated.SP_DORMANT].account_enabled is False
        send = db.execute(
            select(AiGrant).where(AiGrant.permission == "Mail.Send", AiGrant.connector_id == uuid.UUID(conn["id"]))
        ).scalar_one()
        assert send.removed_at is not None


def test_expired_delta_cursor_resets_and_rereads_everything(api, org):
    conn = _create(api, org, "entra_id")
    _sync(api, org, conn["id"])
    with session_scope() as db:
        c = db.get(AiConnector, uuid.UUID(conn["id"]))
        c.cursor = {
            **c.cursor,
            "principals": "https://graph.microsoft.com/v1.0/servicePrincipals/delta?$deltatoken=vencido",
        }

    def expired(request):
        if "deltatoken=vencido" in str(request.url):
            return httpx.Response(410, json={"error": {"code": "syncStateNotFound", "message": "vencido"}})
        return simulated.transport(simulated.dataset(NOW)).handle_request(request)

    with session_scope() as db:
        c = sync.lock(db, org["tenant"], uuid.UUID(conn["id"]))
        out = sync.run(db, c, transport=httpx.MockTransport(expired), sleep=lambda _s: None)
        assert "principals" not in c.cursor and out["resources"]["principals"]["status"] == "error"
    # nada removido por causa do cursor vencido; a leitura seguinte é completa e volta ao normal
    assert out["changes"]["principals"]["removed"] == 0
    assert _sync(api, org, conn["id"])["connector"]["health"]["status"] == "ok"


def test_unavailable_sign_in_source_suspends_dormancy_end_to_end(api, org):
    conn = _create(api, org, "entra_id", scenario="sign_in_forbidden")
    out = _sync(api, org, conn["id"])
    health = out["connector"]["health"]
    assert health["status"] == "degraded"
    assert any("Atividade de entrada" in r and "sem permissão" in r for r in health["reasons"])
    row = _by_ext(_identities(api, org, kind="principal"))[simulated.SP_DORMANT]
    assert "dormant" not in _states(row) and "coverage_insufficient" in _states(row)
    assert row["last_used_at"] is None and row["usage_source"]["status"] == "forbidden"
    # a permissão continua lá: a ausência de uso não prova ausência de permissão
    detail = api.get(f"/api/ai/identities/principal/{row['id']}", headers=auth(org["analyst"])).json()
    assert detail["relations"]["reachable"][0]["status"] == "reachable"


def test_token_refused_is_no_permission_and_removes_nothing(api, org):
    conn = _create(api, org, "entra_id")
    _sync(api, org, conn["id"])
    with session_scope() as db:
        c = db.get(AiConnector, uuid.UUID(conn["id"]))
        c.config = {**c.config, "scenario": "no_permission"}
    out = _sync(api, org, conn["id"])
    assert out["connector"]["health"]["status"] == "no_permission"
    assert out["result"]["changes"] == {}
    with session_scope() as db:
        live = (
            db.execute(
                select(AiPrincipal).where(
                    AiPrincipal.connector_id == uuid.UUID(conn["id"]), AiPrincipal.removed_at.is_(None)
                )
            )
            .scalars()
            .all()
        )
        assert len(live) == 4


def test_health_delayed_after_max_lag(api, org):
    conn = _create(api, org, "entra_id")
    _sync(api, org, conn["id"])
    with session_scope() as db:
        c = db.get(AiConnector, uuid.UUID(conn["id"]))
        old = (datetime.now(UTC) - timedelta(days=3)).isoformat()
        c.resources = {k: {**v, "at": old} for k, v in c.resources.items()}
    items = api.get("/api/ai/connectors", headers=auth(org["analyst"])).json()["items"]
    assert items[0]["health"]["status"] == "delayed"
    # e a avaliação passa a ver a fonte atrasada: nada de dormência nem de órfão inferidos de dado velho
    rows = _by_ext(_identities(api, org, kind="principal"))
    assert "dormant" not in _states(rows[simulated.SP_DORMANT])


def test_connector_health_gauges_count_each_state(api, org):
    """A métrica de saúde (``openedr_ai_connectors{status}``) usa a mesma derivação da console; o alerta
    OpenEDRAiConnectorUnhealthy (deploy/observability) lê esta série."""
    from openedr.api.app import _ai_connector_gauges
    from openedr.api.gauges import AI_CONNECTOR_OLDEST_SUCCESS, AI_CONNECTORS

    def counts() -> dict[str, float]:
        _ai_connector_gauges()
        return {s: AI_CONNECTORS.labels(s)._value.get() for s in ("ok", "no_permission", "delayed", "never")}

    before = counts()
    ok = _create(api, org, "entra_id", name="saude-ok")
    _sync(api, org, ok["id"])
    refused = _create(api, org, "entra_id", name="saude-recusado")
    with session_scope() as db:
        c = db.get(AiConnector, uuid.UUID(refused["id"]))
        c.config = {**c.config, "scenario": "no_permission"}
    _sync(api, org, refused["id"])
    _create(api, org, "copilot_studio", name="saude-nunca")
    after = counts()
    assert {s: after[s] - before[s] for s in after} == {"ok": 1, "no_permission": 1, "delayed": 0, "never": 1}
    assert AI_CONNECTOR_OLDEST_SUCCESS._value.get() >= 0


def test_copilot_studio_agents_orphan_configuration_and_short_coverage(api, org):
    conn = _create(api, org, "copilot_studio")
    out = _sync(api, org, conn["id"])
    assert out["connector"]["health"]["status"] == "ok", out["connector"]["health"]
    rows = _by_ext(_identities(api, org, kind="agent"))
    assert set(rows) == {simulated.BOT_SUPPORT, simulated.BOT_HR, simulated.BOT_PRICES}
    assert _states(rows[simulated.BOT_HR])["orphan"] == "owners_inactive"
    # transcrições: a 1ª leitura cobre a retenção (30 dias) e a janela tem 30 dias → coberta
    assert _states(rows[simulated.BOT_PRICES])["dormant"] in ("never_used", "no_use_in_window")
    assert rows[simulated.BOT_SUPPORT]["last_used_at"] is not None
    detail = api.get(
        f"/api/ai/identities/agent/{rows[simulated.BOT_SUPPORT]['id']}", headers=auth(org["analyst"])
    ).json()
    assert {c["name"] for c in detail["relations"]["configured"]} >= {"Consultar pedido", "Enviar e-mail ao cliente"}
    assert detail["relations"]["inherited"][0]["auth"] == "unknown"
    assert detail["relations"]["configured_evidence"]["confidence"] == "reported"
    # uma janela maior que a retenção não está coberta: nada de dormência, cobertura insuficiente
    r = api.patch(f"/api/ai/connectors/{conn['id']}", json={"dormancy_days": 60}, headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    prices = _states(_by_ext(_identities(api, org, kind="agent"))[simulated.BOT_PRICES])
    assert "dormant" not in prices and "coverage_insufficient" in prices
    degraded = _create(api, org, "copilot_studio", scenario="transcripts_forbidden", name="cs-degradado")
    assert _sync(api, org, degraded["id"])["connector"]["health"]["status"] == "degraded"


def test_run_as_link_is_explicit_never_by_name(api, org):
    entra = _create(api, org, "entra_id")
    cs = _create(api, org, "copilot_studio")
    _sync(api, org, entra["id"])
    _sync(api, org, cs["id"])
    rows = _by_ext(_identities(api, org))
    support = rows[simulated.BOT_SUPPORT]
    detail = api.get(f"/api/ai/identities/agent/{support['id']}", headers=auth(org["analyst"])).json()
    assert detail["run_as"] == [] and detail["relations"]["granted"] == []
    # mesmo nome de exibição numa identidade e num agente: nada se liga sozinho
    with session_scope() as db:
        p = db.execute(
            select(AiPrincipal).where(
                AiPrincipal.external_id == simulated.SP_EXCESSIVE, AiPrincipal.tenant_id == org["tenant"]
            )
        ).scalar_one()
        p.display_name = "Atendimento ao Cliente (fictício)"
    detail = api.get(f"/api/ai/identities/agent/{support['id']}", headers=auth(org["analyst"])).json()
    assert detail["run_as"] == []
    excessive = rows[simulated.SP_EXCESSIVE]
    assert (
        api.post(
            f"/api/ai/identities/agent/{support['id']}/run-as",
            json={"principal_id": excessive["id"], "evidence": "x"},
            headers=auth(org["responder"]),
        ).status_code
        == 400
    )
    r = api.post(
        f"/api/ai/identities/agent/{support['id']}/run-as",
        json={
            "principal_id": excessive["id"],
            "evidence": "appId conferido na página de autenticação do agente (fictício)",
        },
        headers=auth(org["responder"]),
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["run_as"][0]["basis"] == "analyst_confirmed"
    assert {g["permission"] for g in d["relations"]["granted"]} >= {"Mail.Send", "Mail.Read"}
    assert d["relations"]["reachable"][0]["paths"][0]["path"][0] == {
        "kind": "agent",
        "name": "Atendimento ao Cliente (fictício)",
    }
    r = api.delete(f"/api/ai/identities/agent/{support['id']}/run-as/{excessive['id']}", headers=auth(org["responder"]))
    assert r.status_code == 200 and r.json()["run_as"] == []


def _inventory(gw, device: dict, asset_id: str, name: str) -> None:
    cols = {
        "scan_id": "s1", "change": "added", "asset_id": asset_id, "asset_type": "mcp_server", "client": "claude_code",
        "name": name, "path": "/home/exemplo/.claude.json", "scope": "global", "uid": "1001", "user": "exemplo",
        "risk": "medium", "fingerprint": "a" * 16, "previous_fingerprint": "", "first_seen": "1766232000",
        "last_seen": "1766232000", "source": "mcp:user:1001", "source_status": "complete", "_op": "snapshot",
    }  # fmt: skip
    body, headers = feed_request(device, [ar.item("inv_ai_asset_changes", cols)], batch_id=1)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def test_endpoint_link_requires_the_asset_in_the_inventory(api, gw, org):
    cs = _create(api, org, "copilot_studio")
    _sync(api, org, cs["id"])
    support = _by_ext(_identities(api, org, kind="agent"))[simulated.BOT_SUPPORT]
    device = enroll(gw, make_enrollment_token(org["tenant"]), hostname="estacao-ficticia-3b")
    asset = "mcp:claude_code:/home/exemplo/.claude.json:atendimento"
    # um ativo com o mesmo nome do agente não gera vínculo automático
    _inventory(gw, device, asset, "Atendimento ao Cliente (fictício)")
    detail = api.get(f"/api/ai/identities/agent/{support['id']}", headers=auth(org["analyst"])).json()
    assert detail["links"] == []
    body = {
        "device_id": device["device_id"],
        "asset_id": asset + ":outro",
        "evidence": "URL do MCP aponta para o agente",
    }
    r = api.post(f"/api/ai/identities/agent/{support['id']}/links", json=body, headers=auth(org["responder"]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "asset_not_found"
    body["asset_id"] = asset
    assert (
        api.post(f"/api/ai/identities/agent/{support['id']}/links", json=body, headers=auth(org["analyst"])).status_code
        == 403
    )
    r = api.post(f"/api/ai/identities/agent/{support['id']}/links", json=body, headers=auth(org["responder"]))
    assert r.status_code == 201, r.text
    link = r.json()["links"][0]
    assert link["basis"] == "analyst_confirmed" and link["hostname"] == "estacao-ficticia-3b"
    again = api.post(f"/api/ai/identities/agent/{support['id']}/links", json=body, headers=auth(org["responder"]))
    assert again.status_code == 200 and len(again.json()["links"]) == 1
    r = api.delete(f"/api/ai/identities/agent/{support['id']}/links/{link['id']}", headers=auth(org["responder"]))
    assert r.status_code == 200 and r.json()["links"] == []


def test_counts_use_the_same_predicate_as_the_state_filter(api, org):
    for kind in ("entra_id", "copilot_studio"):
        _sync(api, org, _create(api, org, kind)["id"])
    everything = _identities(api, org)
    for code, n in everything["counts"]["by_state"].items():
        assert _identities(api, org, state=code)["total"] == n, code
    assert everything["counts"]["all"] == everything["total"] == 7


def test_credentials_are_sealed_per_tenant_and_purpose(api, org, kek):
    r = api.post(
        "/api/ai/connectors",
        json={
            "kind": "entra_id",
            "name": "entra-real",
            "mode": "live",
            "config": {"directory_id": simulated.DIRECTORY, "client_id": simulated.CLIENT},
        },
        headers=auth(org["admin"]),
    )
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    secret = "segredo-ficticio-de-leitura-0001"
    r = api.put(f"/api/ai/connectors/{cid}/credential", json={"secret": secret}, headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    assert r.json()["credential"]["read"]["hint"] == "0001" and secret not in r.text
    assert secret not in api.get("/api/ai/connectors", headers=auth(org["admin"])).text
    assert "credential" not in api.get("/api/ai/connectors", headers=auth(org["analyst"])).json()["items"][0]
    r = api.put(
        f"/api/ai/connectors/{cid}/credential",
        json={"secret": secret, "purpose": "response"},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "response_not_enabled"
    with session_scope() as db:
        row = db.execute(
            select(AiConnectorCredential).where(AiConnectorCredential.connector_id == uuid.UUID(cid))
        ).scalar_one()
        assert secret.encode() not in row.ciphertext
        conn = db.get(AiConnector, uuid.UUID(cid))
        assert sealed.load(db, conn) == secret
        other = AiConnector(tenant_id=conn.tenant_id, kind="entra_id", name="copia", config=conn.config)
        db.add(other)
        db.flush()
        db.add(
            AiConnectorCredential(
                tenant_id=conn.tenant_id,
                connector_id=other.id,
                purpose="read",
                dek_id=row.dek_id,
                nonce=row.nonce,
                ciphertext=row.ciphertext,
            )
        )
        db.flush()
        with pytest.raises(sealed.CredentialUnavailable):
            sealed.load(db, other)  # a AAD amarra ao conector: a linha copiada não abre
        db.rollback()
    audit_text = str([e.detail for e in _audit_events()])
    assert secret not in audit_text


def _audit_events():
    with session_scope() as db:
        rows = db.execute(select(AuditEvent).where(AuditEvent.action.like("ai_identity.%"))).scalars().all()
        for r in rows:
            db.expunge(r)
        return rows


def test_live_connector_without_credential_or_kek(api, org, monkeypatch):
    monkeypatch.delenv("OPENEDR_RECOVERY_KEK", raising=False)
    get_settings.cache_clear()
    r = api.post(
        "/api/ai/connectors",
        json={
            "kind": "entra_id",
            "name": "sem-segredo",
            "mode": "live",
            "config": {"directory_id": simulated.DIRECTORY, "client_id": simulated.CLIENT},
        },
        headers=auth(org["admin"]),
    )
    cid = r.json()["id"]
    r = api.put(f"/api/ai/connectors/{cid}/credential", json={"secret": "x" * 20}, headers=auth(org["admin"]))
    assert r.status_code == 503 and r.json()["error"]["code"] == "connector_secret_unavailable"
    out = _sync(api, org, cid)
    assert out["connector"]["health"]["status"] == "no_permission"
    assert out["connector"]["last_error_code"] == "no_credential"
    # a credencial existe mas a KEK sumiu: o conector registra e espera o intervalo (não repete a cada 30 s)
    monkeypatch.setenv("OPENEDR_RECOVERY_KEK", KEK)
    get_settings.cache_clear()
    assert (
        api.put(
            f"/api/ai/connectors/{cid}/credential", json={"secret": "x" * 20}, headers=auth(org["admin"])
        ).status_code
        == 200
    )
    monkeypatch.delenv("OPENEDR_RECOVERY_KEK")
    get_settings.cache_clear()
    out = _sync(api, org, cid)
    assert out["connector"]["last_error_code"] == "secret_unavailable"
    assert out["connector"]["health"]["status"] == "no_permission"


def test_config_validation_and_simulated_refused_in_production(api, org, monkeypatch):
    bad = {
        "directory_id": simulated.DIRECTORY,
        "client_id": simulated.CLIENT,
        "environment_url": "https://coletor.example.net",
    }
    r = api.post(
        "/api/ai/connectors",
        json={"kind": "copilot_studio", "name": "x1", "mode": "live", "config": bad},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_config"
    r = api.post(
        "/api/ai/connectors",
        json={"kind": "entra_id", "name": "x2", "mode": "live", "config": {**simulated.config("entra_id")}},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 400  # cenário simulado num conector live
    monkeypatch.setattr(get_settings(), "environment", "production")
    r = api.post(
        "/api/ai/connectors",
        json={"kind": "entra_id", "name": "x3", "mode": "simulated", "config": simulated.config("entra_id")},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "simulated_not_allowed"


def test_roles_and_tenant_isolation(api, org):
    conn = _create(api, org, "entra_id")
    _sync(api, org, conn["id"])
    row = _identities(api, org)["items"][0]
    assert api.get("/api/ai/identities", headers=auth(org["viewer"])).status_code == 403
    assert api.post(f"/api/ai/connectors/{conn['id']}/sync", headers=auth(org["analyst"])).status_code == 403
    assert (
        api.put(
            f"/api/ai/identities/{row['kind']}/{row['id']}/approval",
            json={"status": "approved"},
            headers=auth(org["responder"]),
        ).status_code
        == 403
    )
    other = make_tenant()
    stranger = login(api, make_user(other, "admin")[1])
    assert api.get("/api/ai/identities", headers=auth(stranger)).json()["items"] == []
    assert api.get(f"/api/ai/identities/{row['kind']}/{row['id']}", headers=auth(stranger)).status_code == 404
    assert api.post(f"/api/ai/connectors/{conn['id']}/sync", headers=auth(stranger)).status_code == 404
    assert api.get("/api/ai/connectors", headers=auth(stranger)).json()["items"] == []
    assert (
        api.patch(f"/api/ai/connectors/{conn['id']}", json={"enabled": False}, headers=auth(stranger)).status_code
        == 404
    )


def test_scheduler_syncs_due_connectors_only(api, org):
    conn = _create(api, org, "entra_id")
    with session_scope() as db:
        due = sync.due(db, datetime.now(UTC))
    assert (org["tenant"], uuid.UUID(conn["id"])) in due
    assert sync.run_due() >= 1
    with session_scope() as db:
        assert (org["tenant"], uuid.UUID(conn["id"])) not in sync.due(db, datetime.now(UTC))
        assert db.execute(select(AiAgent).where(AiAgent.connector_id == uuid.UUID(conn["id"]))).first() is None
