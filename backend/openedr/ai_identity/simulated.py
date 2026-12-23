"""Provedor simulado (dados FICTÍCIOS) para a demo e os testes: responde no nível HTTP o que o Graph e o Dataverse
responderiam, com paginação (``@odata.nextLink``), delta (``@odata.deltaLink`` e ``@removed``), 403, 429 com
``Retry-After`` e o token do fluxo de credenciais do cliente. O código dos conectores é o mesmo do modo ``live``.

Nada aqui é de um tenant real: o diretório, os ids, os nomes e os domínios (``example.net``) são inventados.
Cenários (``config.scenario``):

* ``default``: um órfão, um dormente, um com permissão excessiva (quando a aprovação é gravada) e uma identidade de
  agente sem dono lido; a primeira leitura do relatório de entradas responde 429 com ``Retry-After: 0``;
* ``sign_in_forbidden``: o relatório de entradas responde 403 (sem AuditLog.Read.All ou sem licença);
* ``transcripts_forbidden``: as transcrições respondem 403 (sem o papel Bot Transcript Viewer): conector degradado;
* ``no_permission``: o token é recusado (``invalid_client``).

Resposta coordenada (fase 3C, ``config.response_scenario``), só no modo simulado: o provedor aceita as três escritas
do contrato (``PATCH`` de ``accountEnabled``, ``PATCH``/``DELETE`` de ``oauth2PermissionGrants`` e ``DELETE`` de
``appRoleAssignedTo``) e devolve ``request-id``. Os efeitos já aceitos voltam da plataforma (:func:`dataset` com
``effects``), para a releitura e a sincronização seguinte enxergarem o estado novo:

* ``default``: o efeito aparece na releitura logo depois da escrita (confirmado);
* ``lagged``: o provedor aceita (204), mas a releitura ainda mostra o estado antigo por um dia (aceito, sem
  confirmação: a camada fica pendente);
* ``forbidden``: a escrita responde 403 (a credencial ``response`` sem a permissão).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx

DIRECTORY = "0f1c2d3e-0000-4000-8000-00000000d1e0"
CLIENT = "0f1c2d3e-0000-4000-8000-0000000c11e7"
ENV_HOST = "org-ficticia.crm.dynamics.com"
ENV_URL = f"https://{ENV_HOST}"
GRAPH_APP = "00000003-0000-0000-c000-000000000000"  # o appId público do Microsoft Graph (identificador, não dado)
GRAPH_SP = "6a3d0000-0000-4000-8000-0000000a9a01"
ROLE = {  # ids de papel fictícios: o simulado resolve o nome pelo appRoles do recurso, como o Graph
    "Mail.Read": "e0e00000-0000-4000-8000-000000000001",
    "Mail.Send": "e0e00000-0000-4000-8000-000000000002",
    "Files.ReadWrite.All": "e0e00000-0000-4000-8000-000000000003",
    "User.Read.All": "e0e00000-0000-4000-8000-000000000004",
    "Sites.Read.All": "e0e00000-0000-4000-8000-000000000005",
}

# Identidades fictícias (ids e appIds inventados)
SP_ORPHAN = "5e0a0000-0000-4000-8000-00000000a001"
SP_DORMANT = "5e0a0000-0000-4000-8000-00000000a002"
SP_EXCESSIVE = "5e0a0000-0000-4000-8000-00000000a003"
AGENT_ID = "5e0a0000-0000-4000-8000-00000000a004"
APP_ORPHAN = "a9900000-0000-4000-8000-00000000b001"
APP_DORMANT = "a9900000-0000-4000-8000-00000000b002"
APP_EXCESSIVE = "a9900000-0000-4000-8000-00000000b003"
BLUEPRINT = "a9900000-0000-4000-8000-00000000b0b0"
USER_ACTIVE = "11110000-0000-4000-8000-00000000c001"
USER_DISABLED = "11110000-0000-4000-8000-00000000c002"
USER_DELEGATE = "11110000-0000-4000-8000-00000000c003"
BOT_SUPPORT = "b0700000-0000-4000-8000-00000000d001"
BOT_HR = "b0700000-0000-4000-8000-00000000d002"
BOT_PRICES = "b0700000-0000-4000-8000-00000000d003"
SYSUSER_ACTIVE = "5a500000-0000-4000-8000-00000000e001"
SYSUSER_DISABLED = "5a500000-0000-4000-8000-00000000e002"
CONNREF = "c0000000-0000-4000-8000-00000000f001"

PAGE = 2  # páginas pequenas para exercitar o nextLink


def _z(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Dataset:
    now: datetime
    scenario: str = "default"
    version: int = 1
    principals: dict[str, dict[str, Any]] = field(default_factory=dict)
    removed: dict[str, int] = field(default_factory=dict)  # id -> versão da remoção
    owners: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    assignments: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    delegated: list[dict[str, Any]] = field(default_factory=list)
    sign_ins: list[dict[str, Any]] = field(default_factory=list)
    bots: dict[str, dict[str, Any]] = field(default_factory=dict)
    sysusers: dict[str, dict[str, Any]] = field(default_factory=dict)
    components: list[dict[str, Any]] = field(default_factory=list)
    transcripts: list[dict[str, Any]] = field(default_factory=list)
    connrefs: dict[str, dict[str, Any]] = field(default_factory=dict)
    throttle_once: set[str] = field(default_factory=set)
    calls: list[str] = field(default_factory=list)
    response_scenario: str = "default"
    writes: list[dict[str, Any]] = field(default_factory=list)  # escritas aceitas neste conjunto (fase 3C)

    def touch(self, pid: str, **changes: Any) -> None:
        """Muda uma identidade: o próximo delta a devolve."""
        self.version += 1
        self.principals[pid].update(changes, _v=self.version)

    def remove(self, pid: str) -> None:
        self.version += 1
        self.principals.pop(pid, None)
        self.removed[pid] = self.version


RESPONSE_SCENARIOS = ("default", "lagged", "forbidden")
LAG = {"default": timedelta(0), "lagged": timedelta(days=1), "forbidden": timedelta(0)}


def dataset(
    now: datetime,
    scenario: str = "default",
    *,
    response_scenario: str = "default",
    effects: list[dict[str, Any]] | None = None,
) -> Dataset:
    d = _base(now, scenario)
    d.response_scenario = response_scenario if response_scenario in RESPONSE_SCENARIOS else "default"
    for effect in effects or ():
        at = effect.get("at")
        when = datetime.fromisoformat(at.replace("Z", "+00:00")) if isinstance(at, str) else now
        if when + LAG[d.response_scenario] <= now:
            apply_effect(d, effect)
    return d


def apply_effect(d: Dataset, effect: dict[str, Any]) -> bool:
    """Aplica uma escrita aceita (``op``: ``disable``, ``enable``, ``revoke_delegated`` ou ``remove_app_role``).
    False quando o alvo não existe mais (a escrita não teria efeito)."""
    op, pid = effect.get("op"), str(effect.get("principal") or "")
    if op in ("disable", "enable"):
        if pid not in d.principals:
            return False
        d.touch(pid, accountEnabled=op == "enable")
        return True
    if op == "revoke_delegated":
        grant = next((g for g in d.delegated if g["id"] == effect.get("grant")), None)
        if grant is None:
            return False
        scopes = [] if effect.get("all") else [x for x in str(grant["scope"]).split() if x != effect.get("permission")]
        if scopes:
            grant["scope"] = " ".join(scopes)
        else:
            d.delegated.remove(grant)
        return True
    if op == "remove_app_role":
        for rows in d.assignments.values():
            for a in list(rows):
                if a["id"] == effect.get("grant"):
                    rows.remove(a)
                    return True
        return False
    return False


def _base(now: datetime, scenario: str) -> Dataset:
    d = Dataset(now=now, scenario=scenario or "default")

    def sp(pid: str, app: str, name: str, kind: str = "Application", **extra: Any) -> None:
        d.principals[pid] = {
            "id": pid,
            "appId": app,
            "displayName": name,
            "accountEnabled": True,
            "servicePrincipalType": kind,
            "appOwnerOrganizationId": DIRECTORY,
            "tags": ["agente-ia"],
            "_v": 1,
            **extra,
        }

    sp(SP_ORPHAN, APP_ORPHAN, "Assistente de Faturas (fictício)")
    sp(SP_DORMANT, APP_DORMANT, "Robô de Conciliação (fictício)")
    sp(SP_EXCESSIVE, APP_EXCESSIVE, "Copiloto de Atendimento (fictício)")
    d.principals[AGENT_ID] = {
        "id": AGENT_ID,
        "displayName": "Agente de Triagem (fictício)",
        "accountEnabled": True,
        "servicePrincipalType": "ServiceIdentity",
        "agentIdentityBlueprintId": BLUEPRINT,
        "createdByAppId": BLUEPRINT,
        "createdDateTime": _z(now - timedelta(days=200)),
        "tags": [],
        "_v": 1,
        "_agent": True,
    }
    # o Microsoft Graph como recurso (primeira parte: fora do escopo do inventário)
    d.principals[GRAPH_SP] = {
        "id": GRAPH_SP,
        "appId": GRAPH_APP,
        "displayName": "Microsoft Graph",
        "accountEnabled": True,
        "servicePrincipalType": "Application",
        "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
        "tags": [],
        "_v": 1,
        "appRoles": [{"id": rid, "value": value} for value, rid in ROLE.items()],
    }
    user = "#microsoft.graph.user"
    d.owners = {
        SP_ORPHAN: [
            {
                "@odata.type": user,
                "id": USER_DISABLED,
                "displayName": "Carla Desligada (fictícia)",
                "accountEnabled": False,
            }
        ],
        SP_DORMANT: [{"@odata.type": user, "id": USER_ACTIVE, "displayName": "Ana Fictícia", "accountEnabled": True}],
        SP_EXCESSIVE: [{"@odata.type": user, "id": USER_ACTIVE, "displayName": "Ana Fictícia", "accountEnabled": True}],
        AGENT_ID: [],  # patrocinadores existem no provedor, mas não são lidos (exigem escrita)
    }

    def role(pid: str, n: int, value: str, days: int) -> dict[str, Any]:
        return {
            "id": f"ra-{pid[-4:]}-{n}",
            "appRoleId": ROLE[value],
            "resourceId": GRAPH_SP,
            "resourceDisplayName": "Microsoft Graph",
            "principalId": pid,
            "createdDateTime": _z(now - timedelta(days=days)),
        }

    d.assignments = {
        SP_ORPHAN: [role(SP_ORPHAN, 1, "Mail.Read", 300)],
        SP_DORMANT: [role(SP_DORMANT, 1, "Files.ReadWrite.All", 400)],
        SP_EXCESSIVE: [
            role(SP_EXCESSIVE, 1, "User.Read.All", 90),
            role(SP_EXCESSIVE, 2, "Mail.Read", 60),
            role(SP_EXCESSIVE, 3, "Mail.Send", 20),
        ],
        AGENT_ID: [role(AGENT_ID, 1, "Sites.Read.All", 100)],
    }
    d.delegated = [
        {
            "id": "dg-excessivo-todos",
            "clientId": SP_EXCESSIVE,
            "consentType": "AllPrincipals",
            "principalId": None,
            "resourceId": GRAPH_SP,
            "scope": "User.Read Calendars.Read",
        },
        {
            "id": "dg-excessivo-ana",
            "clientId": SP_EXCESSIVE,
            "consentType": "Principal",
            "principalId": USER_DELEGATE,
            "resourceId": GRAPH_SP,
            "scope": "Files.Read",
        },
    ]
    d.sign_ins = [
        {"appId": APP_ORPHAN, "lastSignInActivity": {"lastSignInDateTime": _z(now - timedelta(days=2))}},
        {"appId": APP_DORMANT, "lastSignInActivity": {"lastSignInDateTime": _z(now - timedelta(days=120))}},
        {"appId": APP_EXCESSIVE, "lastSignInActivity": {"lastSignInDateTime": _z(now - timedelta(hours=5))}},
    ]
    d.throttle_once = {"sign_in"} if d.scenario == "default" else set()

    # Copilot Studio (Dataverse)
    def bot(bid: str, name: str, owner: str, created_days: int, published_days: int) -> None:
        d.bots[bid] = {
            "botid": bid,
            "name": name,
            "schemaname": "cr_" + re.sub(r"[^a-z]", "", name.lower())[:24],
            "publishedon": _z(now - timedelta(days=published_days)),
            "statecode": 0,
            "statuscode": 1,
            "authenticationmode": 2,
            "accesscontrolpolicy": 0,
            "_ownerid_value": owner,
            "_ownerid_value@Microsoft.Dynamics.CRM.lookuplogicalname": "systemuser",
            "_providerconnectionreferenceid_value": CONNREF if bid == BOT_SUPPORT else None,
            "createdon": _z(now - timedelta(days=created_days)),
            "modifiedon": _z(now - timedelta(days=min(created_days, 10))),
        }

    bot(BOT_SUPPORT, "Atendimento ao Cliente (fictício)", SYSUSER_ACTIVE, 180, 7)
    bot(BOT_HR, "Agente de Férias RH (fictício)", SYSUSER_DISABLED, 250, 90)
    bot(BOT_PRICES, "Pesquisa de Preços (fictício)", SYSUSER_ACTIVE, 150, 60)
    d.sysusers = {
        SYSUSER_ACTIVE: {"fullname": "Bruno Fictício", "isdisabled": False},
        SYSUSER_DISABLED: {"fullname": "Diego Desligado (fictício)", "isdisabled": True},
    }
    for i, (parent, name, kind) in enumerate(
        [
            (BOT_SUPPORT, "Consultar pedido", "Topic"),
            (BOT_SUPPORT, "Enviar e-mail ao cliente", "Topic"),
            (BOT_SUPPORT, "Base de conhecimento (example.net)", "Knowledge Source"),
            (BOT_HR, "Saldo de férias", "Topic"),
            (BOT_PRICES, "Planilha de preços", "Knowledge Source"),
        ]
    ):
        d.components.append(
            {
                "botcomponentid": f"c0c00000-0000-4000-8000-0000000{i:05d}",
                "name": name,
                "componenttype": i,
                "componenttype@OData.Community.Display.V1.FormattedValue": kind,
                "_parentbotid_value": parent,
            }
        )
    d.connrefs = {
        CONNREF: {
            "connectionreferencelogicalname": "cr_outlook_ficticio",
            "connectorid": "/providers/Microsoft.PowerApps/apis/shared_office365",
        }
    }
    d.transcripts = [
        {"conversationstarttime": _z(now - timedelta(hours=h)), "_bot_conversationtranscriptid_value": BOT_SUPPORT}
        for h in (3, 30, 50)
    ] + [{"conversationstarttime": _z(now - timedelta(days=20)), "_bot_conversationtranscriptid_value": BOT_HR}]
    return d


# ----------------------------------------------------------------------------- servidor HTTP


def _json(status: int, body: Any, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(
        status, content=json.dumps(body).encode(), headers={"content-type": "application/json", **(headers or {})}
    )


def _error(status: int, code: str, message: str) -> httpx.Response:
    return _json(status, {"error": {"code": code, "message": message}})


def _paged(request: httpx.Request, items: list[dict[str, Any]], delta: str | None = None) -> httpx.Response:
    q = parse_qs(urlsplit(str(request.url)).query)
    skip = int(q.get("$skiptoken", ["0"])[0])
    page = items[skip : skip + PAGE]
    body: dict[str, Any] = {"value": page}
    if skip + PAGE < len(items):
        nxt = request.url.copy_merge_params({"$skiptoken": str(skip + PAGE)})
        body["@odata.nextLink"] = str(nxt)
    elif delta is not None:
        body["@odata.deltaLink"] = delta
    return _json(200, body)


def _public(p: dict[str, Any], select: list[str] | None) -> dict[str, Any]:
    out = {k: v for k, v in p.items() if not k.startswith("_")}
    if select:
        out = {k: v for k, v in out.items() if k in select or k == "id"}
    if p.get("_agent"):
        out["@odata.type"] = "#microsoft.graph.agentIdentity"
    return out


def transport(d: Dataset) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = urlsplit(str(request.url))
        path = unquote(url.path)
        q = parse_qs(url.query)
        select = q.get("$select", [""])[0].split(",") if q.get("$select") else None
        d.calls.append(f"{request.method} {url.hostname}{path}")
        if url.hostname == "login.microsoftonline.com":
            if d.scenario == "no_permission":
                return _json(401, {"error": "invalid_client", "error_description": "credencial recusada (simulado)"})
            return _json(200, {"access_token": "token-simulado-sem-valor", "expires_in": 3599, "token_type": "Bearer"})
        if request.headers.get("Authorization") != "Bearer token-simulado-sem-valor":
            return _error(401, "InvalidAuthenticationToken", "sem token")
        if url.hostname == "graph.microsoft.com":
            if request.method in ("PATCH", "DELETE"):
                return _graph_write(d, request, path)
            return _graph(d, request, path, q, select)
        if url.hostname == ENV_HOST:
            return _dataverse(d, request, path, q)
        return _error(404, "NotFound", "host desconhecido no provedor simulado")

    return httpx.MockTransport(handler)


def _graph(
    d: Dataset, request: httpx.Request, path: str, q: dict[str, list[str]], select: list[str] | None
) -> httpx.Response:
    if path == "/v1.0/servicePrincipals/delta":
        token = int(q.get("$deltatoken", ["0"])[0])
        items = [_public(p, select) for p in d.principals.values() if p["_v"] > token]
        items += [{"id": pid, "@removed": {"reason": "deleted"}} for pid, v in d.removed.items() if v > token and token]
        delta = f"https://graph.microsoft.com/v1.0/servicePrincipals/delta?$deltatoken={d.version}"
        return _paged(request, items, delta)
    if path == "/v1.0/servicePrincipals/microsoft.graph.agentIdentity":
        return _paged(request, [_public(p, select) for p in d.principals.values() if p.get("_agent")])
    m = re.fullmatch(r"/v1\.0/servicePrincipals/([^/]+)(/microsoft\.graph\.agentIdentity)?/owners", path)
    if m:
        return _paged(request, d.owners.get(m.group(1), []))
    m = re.fullmatch(r"/v1\.0/servicePrincipals/([^/]+)/appRoleAssignments", path)
    if m:
        return _paged(request, d.assignments.get(m.group(1), []))
    m = re.fullmatch(r"/v1\.0/servicePrincipals/([^/]+)", path)
    if m:
        p = d.principals.get(m.group(1))
        return _json(200, _public(p, None)) if p else _error(404, "Request_ResourceNotFound", "não existe")
    m = re.fullmatch(r"/v1\.0/oauth2PermissionGrants/([^/]+)", path)
    if m:
        g = next((g for g in d.delegated if g["id"] == m.group(1)), None)
        return _json(200, g) if g else _error(404, "Request_ResourceNotFound", "não existe")
    if path == "/v1.0/oauth2PermissionGrants":
        flt = q.get("$filter", [""])[0]
        m = re.fullmatch(r"clientId eq '([^']+)'", flt)
        return _paged(request, [g for g in d.delegated if m and g["clientId"] == m.group(1)])
    if path == "/beta/reports/servicePrincipalSignInActivities":
        if d.scenario == "sign_in_forbidden":
            return _error(403, "Authorization_RequestDenied", "sem AuditLog.Read.All ou sem licença P1/P2 (simulado)")
        if "sign_in" in d.throttle_once:
            d.throttle_once.discard("sign_in")
            return _json(
                429, {"error": {"code": "TooManyRequests", "message": "limitado (simulado)"}}, {"Retry-After": "0"}
            )
        return _paged(request, d.sign_ins)
    return _error(404, "NotFound", f"caminho sem simulação: {path}")


def _graph_write(d: Dataset, request: httpx.Request, path: str) -> httpx.Response:
    """As três escritas da resposta (contrato ``identidade-agentes-ia.md`` §7): 204 com ``request-id``. No cenário
    ``lagged`` o efeito não aparece na releitura (fica só em ``writes``); em ``forbidden``, 403."""
    if d.response_scenario == "forbidden":
        return _error(403, "Authorization_RequestDenied", "sem permissão de escrita (simulado)")
    try:
        body = json.loads(request.content or b"{}")
    except ValueError:
        return _error(400, "BadRequest", "corpo inválido")
    effect = _write_effect(d, request.method, path, body if isinstance(body, dict) else {})
    if isinstance(effect, httpx.Response):
        return effect
    d.writes.append(effect)
    if LAG[d.response_scenario] == timedelta(0):
        apply_effect(d, effect)
    return httpx.Response(204, headers={"request-id": f"sim-{len(d.calls):04d}-{len(d.writes):02d}"})


def _write_effect(d: Dataset, method: str, path: str, body: dict[str, Any]) -> dict[str, Any] | httpx.Response:
    gone = _error(404, "Request_ResourceNotFound", "não existe")
    m = re.fullmatch(r"/v1\.0/servicePrincipals/([^/]+)", path)
    if m and method == "PATCH" and isinstance(body.get("accountEnabled"), bool) and len(body) == 1:
        if m.group(1) not in d.principals:
            return gone
        return {"op": "enable" if body["accountEnabled"] else "disable", "principal": m.group(1)}
    m = re.fullmatch(r"/v1\.0/oauth2PermissionGrants/([^/]+)", path)
    if m:
        grant = next((g for g in d.delegated if g["id"] == m.group(1)), None)
        if grant is None:
            return gone
        if method == "DELETE":
            return {"op": "revoke_delegated", "grant": grant["id"], "all": True}
        if method == "PATCH" and isinstance(body.get("scope"), str) and len(body) == 1:
            kept = set(body["scope"].split())
            removed = [x for x in str(grant["scope"]).split() if x not in kept]
            if len(removed) == 1:
                return {"op": "revoke_delegated", "grant": grant["id"], "permission": removed[0]}
    m = re.fullmatch(r"/v1\.0/servicePrincipals/([^/]+)/appRoleAssignedTo/([^/]+)", path)
    if m and method == "DELETE":
        if not any(a["id"] == m.group(2) for rows in d.assignments.values() for a in rows):
            return gone
        return {"op": "remove_app_role", "grant": m.group(2)}
    return _error(400, "BadRequest", f"escrita sem simulação: {method} {path}")


def _dataverse(d: Dataset, request: httpx.Request, path: str, q: dict[str, list[str]]) -> httpx.Response:
    base = "/api/data/v9.2/"
    if not path.startswith(base):
        return _error(404, "0x80060888", "fora da Web API")
    rest = path[len(base) :]
    if rest == "bots":
        tracked = "odata.track-changes" in request.headers.get("Prefer", "")
        delta = f"{ENV_URL}/api/data/v9.2/bots?$deltatoken=sim-{d.version}" if tracked else None
        if "$deltatoken" in q:
            return _paged(request, [], delta)
        return _paged(request, list(d.bots.values()), delta)
    m = re.fullmatch(r"systemusers\(([^)]+)\)", rest)
    if m:
        u = d.sysusers.get(m.group(1))
        return _json(200, u) if u else _error(404, "0x80040217", "não existe")
    if rest == "botcomponents":
        return _paged(request, d.components)
    m = re.fullmatch(r"connectionreferences\(([^)]+)\)", rest)
    if m:
        c = d.connrefs.get(m.group(1))
        return _json(200, c) if c else _error(404, "0x80040217", "não existe")
    if rest == "conversationtranscripts":
        if d.scenario == "transcripts_forbidden":
            return _error(403, "0x80040220", "sem o papel Bot Transcript Viewer (simulado)")
        flt = q.get("$filter", [""])[0]
        m = re.search(r"conversationstarttime gt (\S+)", flt)
        since = datetime.fromisoformat(m.group(1).replace("Z", "+00:00")) if m else None
        rows = [
            t
            for t in d.transcripts
            if since is None or datetime.fromisoformat(t["conversationstarttime"].replace("Z", "+00:00")) > since
        ]
        return _paged(request, rows)
    return _error(404, "0x80060888", f"caminho sem simulação: {rest}")


def config(kind: str, scenario: str = "default") -> dict[str, Any]:
    """A configuração de um conector simulado (diretório e ambiente fictícios)."""
    base: dict[str, Any] = {"directory_id": DIRECTORY, "client_id": CLIENT, "scenario": scenario}
    if kind == "entra_id":
        return {**base, "tags": ["agente-ia"], "usage_coverage_from": "2026-01-01", "read_sign_in": True}
    return {**base, "environment_url": ENV_URL, "transcript_retention_days": 30, "read_usage": True}
