"""A camada "Identidade e SaaS" da resposta coordenada (fase 3C): suspender a identidade dedicada ou revogar uma
concessão específica no provedor, com a releitura que confirma (contrato ``docs/features/identidade-agentes-ia.md``
§7 e ``docs/features/resposta-coordenada-ia.md`` §6).

* **Atrás da opção.** Só executa com ``OPENEDR_AI_IDENTITY_RESPONSE_ENABLED`` ligada **e** com conector simulado
  (:func:`support`). O provedor real (Microsoft Graph) tem o cliente das três ações implementado aqui, mas fica
  desligado e marcado como não verificado (``response_provider_unverified``) até o roteiro de prova em tenant de
  homologação.
* **Credencial própria.** O modo real usa a credencial ``response`` (``sealed.load(..., "response")``), nunca a de
  leitura; o cliente de escrita (:class:`ResponseClient`) é outro objeto, e o de leitura continua só lendo.
* **Revalidar antes de agir.** Relê o alvo e compara com o que a ordem viu (``expected``): identidade removida,
  ``appId`` diferente, já desabilitada, concessão ausente ou com outro escopo recusam com ``target_changed``.
* **Aceito não é confirmado.** O 204 do provedor vira ``accepted``; ``confirmed`` só depois de reler o objeto e ver o
  efeito (``accountEnabled = false``, escopo ausente do ``oauth2PermissionGrant``, atribuição ausente de
  ``appRoleAssignments``). A releitura tardia é a reconciliação (:func:`check`).
* **Validade residual.** ``PT90M`` (tokens já emitidos valem até expirar, de 60 a 90 min) ou ``PT24H`` quando a
  identidade admite avaliação contínua de acesso (CAE) e a ação não é um evento de revogação dela (concessões).
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.ai_identity import entra, sealed, simulated
from openedr.ai_identity.base import RELEASE_ACTIONS, RESPONSE_ACTIONS
from openedr.ai_identity.http import ProviderClient, ProviderError, TokenSource
from openedr.models import AiConnector, AiGrant, AiPrincipal, AiResponseLayer
from openedr.timeutil import iso

GRAPH = entra.GRAPH
SCOPE = entra.SCOPE
BUDGET_S = 30.0
ACTIONS = RESPONSE_ACTIONS + RELEASE_ACTIONS
RESIDUAL_DEFAULT = "PT90M"
RESIDUAL_CAE = "PT24H"
_GRANT_KIND = {"revoke_delegated_grant": "delegated", "remove_app_role_assignment": "app_role"}
_EFFECT_OP = {
    "disable_identity": "disable",
    "enable_identity": "enable",
    "revoke_delegated_grant": "revoke_delegated",
    "remove_app_role_assignment": "remove_app_role",
}


class TargetChanged(Exception):
    """O alvo relido no provedor não é o que a ordem viu: nada foi escrito."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.text = text


@dataclass
class Target:
    """O alvo de uma ação (``external_id`` no provedor, nunca o nome)."""

    action: str
    principal: str
    app_id: str = ""
    grant: str | None = None
    resource: str | None = None
    permission: str | None = None


@dataclass
class Receipt:
    """O recibo por ação (contrato §7.2). ``state``: ``accepted``, ``confirmed``, ``failed`` ou ``unsupported``."""

    state: str
    provider_request_id: str | None = None
    confirmed_by: str | None = None
    error_code: str | None = None
    error: str | None = None
    observed: dict[str, Any] = field(default_factory=dict)


# ----------------------------------------------------------------------------- suporte


def support(conn: AiConnector | None, action: str, environment: str) -> dict[str, Any]:
    """Se a camada pode agir com este conector agora, e por quê não (``code`` + ``text`` em pt-BR)."""

    def no(code: str, text: str) -> dict[str, Any]:
        return {"supported": False, "code": code, "text": text}

    if action not in ACTIONS:
        return no("unsupported_action", "Ação de identidade desconhecida.")
    if not sealed.response_enabled():
        return no(
            "response_not_enabled",
            "A resposta na camada de identidade está desligada nesta instalação "
            "(OPENEDR_AI_IDENTITY_RESPONSE_ENABLED).",
        )
    if conn is None or not conn.enabled:
        return no("connector_unavailable", "O conector desta identidade não existe ou está desabilitado.")
    if conn.kind != "entra_id":
        return no(
            "unsupported_provider",
            "Só o Entra ID tem ação de resposta nesta fase; desativar um agente no Copilot Studio fica para depois.",
        )
    if conn.mode != "simulated":
        return no(
            "response_provider_unverified",
            "A ação no Microsoft Graph real está implementada, mas desligada até a prova em tenant de homologação.",
        )
    if environment == "production":
        return no("simulated_not_allowed", "Conector simulado não age em produção.")
    return {"supported": True, "code": None, "text": None}


def dedicated(conn: AiConnector, principal: AiPrincipal) -> bool:
    """Identidade dedicada: registrada no próprio diretório (não de terceiro, não primeira parte do provedor)."""
    directory = str((conn.config or {}).get("directory_id") or "")
    return (
        bool(directory) and principal.publisher_tenant == directory and principal.principal_type != "managed_identity"
    )


def cae_possible(conn: AiConnector, principal: AiPrincipal) -> bool:
    """A identidade pode receber tokens CAE de carga de trabalho: aplicativo de um só diretório (não identidade
    gerenciada). Na dúvida, a validade residual informada é a maior (``PT24H``), nunca a menor."""
    return dedicated(conn, principal) and principal.principal_type in ("service_principal", "agent_identity")


def residual_validity(action: str, cae: bool) -> str:
    """O teto da validade dos tokens já emitidos (contrato §7.3). Desabilitar é evento de revogação da CAE; tirar
    uma concessão não é, e um token CAE pode durar até 24 h sem evento."""
    if cae and action in _GRANT_KIND:
        return RESIDUAL_CAE
    return RESIDUAL_DEFAULT


def _human(duration: str) -> str:
    """``PT90M`` → ``90 min``; ``PT24H`` → ``24 h`` (o recibo guarda o ISO 8601; o texto é para o analista)."""
    return {RESIDUAL_DEFAULT: "90 min", RESIDUAL_CAE: "24 h"}.get(duration, duration)


def still_possible(
    action: str, residual: str, other_grants: list[str], shared_agents: list[str], *, release: bool = False
) -> list[str]:
    if release:
        return ["As concessões revogadas por outras ordens continuam revogadas: a reabilitação não as devolve."]
    out = [f"Tokens de acesso já emitidos continuam válidos até expirar (até {_human(residual)})."]
    if action == "disable_identity":
        out.append("As concessões continuam registradas e voltam a valer se a identidade for reabilitada.")
    elif other_grants:
        out.append("Continuam valendo as outras concessões desta identidade: " + ", ".join(other_grants[:8]) + ".")
    if shared_agents:
        out.append("Outros agentes que usam esta identidade: " + ", ".join(shared_agents[:8]) + ".")
    return out


# ----------------------------------------------------------------------------- cliente


@dataclass
class ResponseClient(ProviderClient):
    """O cliente de escrita (``PATCH`` e ``DELETE``) da resposta. Mesmo comportamento de repetição, sigilo e
    paginação do cliente de leitura; só ele escreve."""

    write_methods: frozenset[str] = frozenset({"PATCH", "DELETE"})

    def write(self, method: str, url: str, body: dict[str, Any] | None = None) -> str | None:
        response = self._send(method, url, scope=SCOPE, json_body=body)
        return (response.headers.get("request-id") or response.headers.get("client-request-id") or "")[:128] or None


def effects(db: Session, conn: AiConnector) -> list[dict[str, Any]]:
    """As escritas já aceitas neste conector simulado (o provedor simulado as reaplica na releitura)."""
    rows = db.execute(
        select(AiResponseLayer)
        .where(
            AiResponseLayer.connector_id == conn.id,
            AiResponseLayer.tenant_id == conn.tenant_id,
            AiResponseLayer.layer == "identity",
            AiResponseLayer.identity_state.in_(("accepted", "confirmed")),
            AiResponseLayer.accepted_at.is_not(None),
        )
        .order_by(AiResponseLayer.accepted_at)
    ).scalars()
    out = []
    for row in rows:
        t = row.target or {}
        out.append(
            {
                "op": _EFFECT_OP.get(str(t.get("action")), ""),
                "principal": t.get("principal_external_id"),
                "grant": t.get("grant_external_id"),
                "permission": t.get("permission"),
                "at": iso(row.accepted_at),
            }
        )
    return out


def client_for(
    db: Session, conn: AiConnector, now: datetime, transport: httpx.BaseTransport | None = None
) -> ResponseClient:
    """O cliente da camada: no modo simulado, o provedor simulado com as escritas já aceitas; no real, a credencial
    ``response`` (nunca a de leitura). Quem chama confere :func:`support` antes."""
    config = dict(conn.config or {})
    if conn.mode == "simulated":
        transport = transport or simulated.transport(
            simulated.dataset(
                now,
                str(config.get("scenario") or "default"),
                response_scenario=str(config.get("response_scenario") or "default"),
                effects=effects(db, conn),
            )
        )
        secret: str | None = "simulado"  # noqa: S105 - o provedor simulado não confere segredo
    else:
        secret = sealed.load(db, conn, "response")
        if secret is None:
            raise ProviderError("forbidden", 0, "sem credencial de resposta")
    http = httpx.Client(transport=transport, timeout=15.0, follow_redirects=False)
    tokens = TokenSource(entra.token_url(config), str(config.get("client_id")), secret or "")
    return ResponseClient(http, tokens, deadline=time.monotonic() + BUDGET_S)


# ----------------------------------------------------------------------------- Microsoft Graph


def _observe(client: ResponseClient, t: Target) -> dict[str, Any]:
    """Relê o alvo no provedor: a identidade (existe, ``appId``, ``accountEnabled``) e a concessão quando há uma."""
    out: dict[str, Any] = {"exists": False}
    try:
        sp = client.get_json(f"{GRAPH}/v1.0/servicePrincipals/{t.principal}?$select=id,appId,accountEnabled", SCOPE)
    except ProviderError as exc:
        if exc.kind != "not_found":
            raise
        return out
    out.update(exists=True, app_id=str(sp.get("appId") or ""), enabled=sp.get("accountEnabled"))
    if t.action == "revoke_delegated_grant":
        try:
            g = client.get_json(f"{GRAPH}/v1.0/oauth2PermissionGrants/{t.grant}", SCOPE)
        except ProviderError as exc:
            if exc.kind != "not_found":
                raise
            g = None
        scopes = str((g or {}).get("scope") or "").split()
        out.update(
            grant_exists=g is not None,
            grant_client=str((g or {}).get("clientId") or ""),
            scopes=scopes,
            has_permission=t.permission in scopes,
        )
    elif t.action == "remove_app_role_assignment":
        found = None
        for page, _ in client.pages(f"{GRAPH}/v1.0/servicePrincipals/{t.principal}/appRoleAssignments", SCOPE):
            found = found or next((a for a in page if a.get("id") == t.grant), None)
        out.update(grant_exists=found is not None, grant_resource=str((found or {}).get("resourceId") or ""))
    return out


def _effect_seen(t: Target, seen: dict[str, Any]) -> str | None:
    """A prova do efeito na releitura, ou None. Identidade removida também prova a suspensão."""
    if t.action == "disable_identity":
        if not seen.get("exists"):
            return "releitura: a identidade não existe mais no provedor"
        return "releitura: accountEnabled=false" if seen.get("enabled") is False else None
    if t.action == "enable_identity":
        return "releitura: accountEnabled=true" if seen.get("exists") and seen.get("enabled") is True else None
    if t.action == "revoke_delegated_grant":
        if not seen.get("grant_exists"):
            return "releitura: oauth2PermissionGrant ausente"
        if seen["has_permission"]:
            return None
        return f"releitura: escopo {t.permission} ausente do oauth2PermissionGrant"
    if t.action == "remove_app_role_assignment":
        return "releitura: atribuição ausente de appRoleAssignments" if not seen.get("grant_exists") else None
    return None


def _revalidate(t: Target, seen: dict[str, Any]) -> None:
    if not seen.get("exists"):
        raise TargetChanged("a identidade não existe mais no provedor")
    if t.app_id and seen.get("app_id") and seen["app_id"] != t.app_id:
        raise TargetChanged("o appId da identidade mudou: o id foi reaproveitado")
    if t.action == "disable_identity" and seen.get("enabled") is not True:
        raise TargetChanged("a identidade já está desabilitada no provedor")
    if t.action == "enable_identity" and seen.get("enabled") is not False:
        raise TargetChanged("a identidade já está habilitada no provedor")
    grant_ok = bool(seen.get("grant_exists"))
    if t.action == "revoke_delegated_grant" and not (
        grant_ok and seen.get("grant_client") == t.principal and seen.get("has_permission")
    ):
        raise TargetChanged("a concessão delegada não existe mais com este escopo para esta identidade")
    if t.action == "remove_app_role_assignment" and not (
        grant_ok and (not t.resource or seen.get("grant_resource") == t.resource)
    ):
        raise TargetChanged("a atribuição de papel não existe mais para esta identidade")


def _write(client: ResponseClient, t: Target, seen: dict[str, Any]) -> str | None:
    if t.action in ("disable_identity", "enable_identity"):
        body = {"accountEnabled": t.action == "enable_identity"}
        return client.write("PATCH", f"{GRAPH}/v1.0/servicePrincipals/{t.principal}", body)
    if t.action == "revoke_delegated_grant":
        kept = [s for s in seen.get("scopes", []) if s != t.permission]
        url = f"{GRAPH}/v1.0/oauth2PermissionGrants/{t.grant}"
        # Um escopo por linha no inventário: tirar só este; o último leva a concessão inteira.
        return client.write("PATCH", url, {"scope": " ".join(kept)}) if kept else client.write("DELETE", url)
    if t.action == "remove_app_role_assignment":
        return client.write("DELETE", f"{GRAPH}/v1.0/servicePrincipals/{t.resource}/appRoleAssignedTo/{t.grant}")
    raise ValueError(t.action)


def execute(client: ResponseClient, t: Target, *, repeat: bool = False) -> Receipt:
    """Relê (revalida), escreve e relê de novo. ``repeat``: a escrita desta ordem já foi aceita antes; se a releitura
    já mostra o efeito, nada é escrito de novo (repetição idempotente)."""
    try:
        seen = _observe(client, t)
        if repeat and (proof := _effect_seen(t, seen)):
            return Receipt("confirmed", confirmed_by=proof, observed=seen)
        _revalidate(t, seen)
        request_id = _write(client, t, seen)
        after = _observe(client, t)
    except TargetChanged as exc:
        return Receipt("failed", error_code="target_changed", error=exc.text)
    except ProviderError as exc:
        code = "provider_forbidden" if exc.kind == "forbidden" else f"provider_{exc.kind}"
        return Receipt("failed", error_code=code, error=exc.text)
    finally:
        client.http.close()
    proof = _effect_seen(t, after)
    return Receipt(
        "confirmed" if proof else "accepted", provider_request_id=request_id, confirmed_by=proof, observed=after
    )


def check(client: ResponseClient, t: Target) -> Receipt:
    """Só relê (reconciliação de uma escrita aceita): ``confirmed`` com a prova, ou continua ``accepted``."""
    try:
        seen = _observe(client, t)
    except ProviderError as exc:
        return Receipt("accepted", error_code=f"provider_{exc.kind}", error=exc.text)
    finally:
        client.http.close()
    proof = _effect_seen(t, seen)
    return Receipt("confirmed" if proof else "accepted", confirmed_by=proof, observed=seen)


# ----------------------------------------------------------------------------- alvo


def target_for(
    db: Session, tenant_id: uuid.UUID, principal: AiPrincipal, action: str, grant_id: uuid.UUID | None
) -> tuple[Target, AiGrant | None]:
    """O alvo de uma ação a partir das linhas do inventário (3B), do mesmo cliente."""
    from openedr.http import ApiError

    grant = None
    if action in _GRANT_KIND:
        if grant_id is None:
            raise ApiError(400, "grant_required", "this action names one grant (grant_id)")
        grant = db.execute(
            select(AiGrant).where(
                AiGrant.id == grant_id,
                AiGrant.tenant_id == tenant_id,
                AiGrant.connector_id == principal.connector_id,
                AiGrant.subject_external_id == principal.external_id,
                AiGrant.kind == _GRANT_KIND[action],
                AiGrant.removed_at.is_(None),
            )
        ).scalar_one_or_none()
        if grant is None:
            raise ApiError(404, "grant_not_found", "no such grant of this kind on this identity")
    elif grant_id is not None:
        raise ApiError(400, "invalid_request", "only grant actions take grant_id")
    t = Target(
        action=action,
        principal=principal.external_id,
        app_id=principal.app_id or "",
        grant=grant.external_id if grant else None,
        resource=grant.resource_id if grant else None,
        permission=grant.permission if grant else None,
    )
    return t, grant


def target_from_json(data: dict[str, Any]) -> Target:
    return Target(
        action=str(data.get("action")),
        principal=str(data.get("principal_external_id")),
        app_id=str(data.get("app_id") or ""),
        grant=data.get("grant_external_id"),
        resource=data.get("resource_id"),
        permission=data.get("permission"),
    )


def target_json(t: Target) -> dict[str, Any]:
    return {
        "action": t.action,
        "principal_external_id": t.principal,
        "app_id": t.app_id,
        "grant_external_id": t.grant,
        "resource_id": t.resource,
        "permission": t.permission,
    }
