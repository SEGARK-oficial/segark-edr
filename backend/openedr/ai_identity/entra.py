"""Conector do Entra ID pelo Microsoft Graph (contrato ``docs/features/identidade-agentes-ia.md`` §4.5).

Somente leitura. Cinco recursos, cada um com o seu estado:

* ``principals`` (core): ``GET /v1.0/servicePrincipals/delta`` com ``$select``; o deltaLink é o cursor (vence em 7
  dias: ``syncStateNotFound`` zera e a próxima leitura é completa). ``@removed`` remove. Uma atualização incremental
  pode trazer só parte das propriedades: o que não veio fica como estava.
* ``agent_identities`` (core): ``GET /v1.0/servicePrincipals/microsoft.graph.agentIdentity``, listagem completa.
* ``owners``: ``/servicePrincipals/{id}/owners`` (e a variante da identidade de agente), por identidade.
* ``grants``: ``appRoleAssignments`` e ``oauth2PermissionGrants?$filter=clientId eq '{id}'``, por identidade; o nome
  do papel vem do ``appRoles`` do service principal do recurso.
* ``sign_in`` (uso, beta): ``/beta/reports/servicePrincipalSignInActivities``, a última entrada por ``appId``.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from openedr.ai_identity.base import (
    Batch,
    ConfigField,
    ConnectorSpec,
    Permission,
    Resource,
    ResourceResult,
    ResponsePermission,
)
from openedr.ai_identity.http import ProviderClient, ProviderError

GRAPH = "https://graph.microsoft.com"
SCOPE = f"{GRAPH}/.default"
FIRST_PARTY_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
DEFAULT_ACCESS_ROLE = "00000000-0000-0000-0000-000000000000"
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SP_SELECT = "id,appId,displayName,accountEnabled,servicePrincipalType,appOwnerOrganizationId,tags"
_AGENT_SELECT = (
    "id,displayName,accountEnabled,agentIdentityBlueprintId,createdByAppId,createdDateTime,servicePrincipalType,tags"
)

SPEC = ConnectorSpec(
    kind="entra_id",
    title="Entra ID (Microsoft Graph)",
    native_scope=(
        "Identidades de agente (servicePrincipalType ServiceIdentity) e os service principals com appId na lista "
        "ou com uma das tags configuradas, num diretório."
    ),
    owners=(
        "Donos de cada identidade (/owners). Patrocinadores de identidade de agente não são lidos: a leitura exige "
        "AgentIdentity.ReadWrite.All. Sem dono ativo, a identidade de agente fica com cobertura insuficiente."
    ),
    execution_identity="A própria identidade; o agente se liga a ela pelo appId exato ou por vínculo confirmado.",
    linked_connectors="Não se aplica (as conexões vêm do conector de agentes).",
    usage_events=(
        "Última entrada por appId (relatório beta servicePrincipalSignInActivities; exige Entra ID P1 ou P2; dado "
        "preview, pode incluir entradas parciais). Atraso do relatório não documentado."
    ),
    usage_semantics="summary",
    pagination="@odata.nextLink opaco; páginas de até 100 objetos de diretório.",
    cursor="deltaLink de /servicePrincipals/delta, válido por 7 dias (syncStateNotFound reinicia a leitura completa).",
    rate_limits=(
        "429 com Retry-After. Identidade e diretório: 3.500 a 8.000 RU por 10 s por app e tenant; "
        "appRoleAssignments e oauth2PermissionGrants custam 2 RU; relatórios: 5 requisições por 10 s."
    ),
    exclusions=(
        "Aplicativos de primeira parte da Microsoft (appOwnerOrganizationId do tenant da Microsoft), salvo se "
        "listados por appId.",
        "Service principals fora da lista de appId e sem tag configurada.",
    ),
    read_permissions=(
        Permission("principals", "Application.Read.All"),
        Permission("agent_identities", "AgentIdentity.Read.All"),
        Permission("grants", "Directory.Read.All", note="mínimo documentado para oauth2PermissionGrants"),
        Permission("owners", "User.Read.All", optional=True, note="estado da conta (accountEnabled) dos donos"),
        Permission("sign_in", "AuditLog.Read.All", optional=True, note="exige licença Entra ID P1 ou P2"),
    ),
    response_permissions=(
        ResponsePermission("disable_identity (identidade de agente)", "AgentIdentity.EnableDisable.All"),
        ResponsePermission("disable_identity (service principal)", "Application.ReadWrite.OwnedBy"),
        ResponsePermission("revoke_delegated_grant", "DelegatedPermissionGrant.ReadWrite.All"),
        ResponsePermission("remove_app_role_assignment", "AppRoleAssignment.ReadWrite.All"),
    ),
    failures=(
        "Token recusado ou 401/403 em recurso core: sem permissão. 403 em donos, concessões ou entrada: degradado, e "
        "a inferência que depende da fonte fica suspensa. 429 sem tempo para esperar: limitado (degradado)."
    ),
    max_lag_default_min=1440,
    config_fields=(
        ConfigField("directory_id", "Id do diretório (tenant)", "text", True, "GUID do diretório no Entra ID"),
        ConfigField("client_id", "Id do aplicativo do conector", "text", True, "o app registration de leitura"),
        ConfigField("app_ids", "appIds no escopo", "list", False, "service principals além das identidades de agente"),
        ConfigField("tags", "Tags no escopo", "list", False, "service principals com uma destas tags"),
        ConfigField(
            "usage_coverage_from",
            "Relatório de entradas ativo desde",
            "date",
            False,
            "desde quando o relatório de atividade cobre o diretório; sem ela, a primeira leitura completa",
        ),
        ConfigField("read_sign_in", "Ler a atividade de entrada", "bool", False, "exige AuditLog.Read.All e P1/P2"),
    ),
    resources=(
        Resource("principals", "Service principals", True),
        Resource("agent_identities", "Identidades de agente", True),
        Resource("owners", "Donos", False),
        Resource("grants", "Concessões", False),
        Resource("sign_in", "Atividade de entrada", False),
    ),
)


def _guid(value: Any) -> str:
    return value.lower() if isinstance(value, str) and _GUID.match(value) else ""


def _text(value: Any, size: int = 256) -> str:
    return value[:size] if isinstance(value, str) else ""


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("directory_id", "client_id"):
        value = _guid(config.get(key))
        if not value:
            raise ValueError(f"{key} must be a GUID")
        out[key] = value
    app_ids = config.get("app_ids") or []
    if not isinstance(app_ids, list) or len(app_ids) > 500 or any(not _guid(a) for a in app_ids):
        raise ValueError("app_ids must be a list of up to 500 GUIDs")
    out["app_ids"] = sorted({_guid(a) for a in app_ids})
    tags = config.get("tags") or []
    if (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(t, str) or not 0 < len(t) <= 64 for t in tags)
    ):
        raise ValueError("tags must be a list of up to 50 strings (1..64)")
    out["tags"] = sorted(set(tags))
    since = config.get("usage_coverage_from")
    if since:
        if _when(since) is None and _when(f"{since}T00:00:00+00:00") is None:
            raise ValueError("usage_coverage_from must be an ISO date")
        out["usage_coverage_from"] = since
    out["read_sign_in"] = config.get("read_sign_in", True) is not False
    if "scenario" in config:  # só o modo simulado usa (rejeitado em live por routes)
        out["scenario"] = _text(config.get("scenario"), 32)
    return out


def token_url(config: dict[str, Any]) -> str:
    return f"https://login.microsoftonline.com/{config['directory_id']}/oauth2/v2.0/token"


class EntraConnector:
    spec = SPEC

    def scopes(self, config: dict[str, Any]) -> dict[str, str]:
        return {"graph.microsoft.com": SCOPE}

    # ------------------------------------------------------------------ normalização

    def _in_scope(self, sp: dict[str, Any], config: dict[str, Any]) -> bool:
        app_id = _guid(sp.get("appId"))
        if sp.get("servicePrincipalType") == "ServiceIdentity" or "agentIdentity" in str(sp.get("@odata.type", "")):
            return True
        if app_id and app_id in config.get("app_ids", []):
            return True
        if _guid(sp.get("appOwnerOrganizationId")) == FIRST_PARTY_TENANT:
            return False
        tags = sp.get("tags")
        return isinstance(tags, list) and bool(set(config.get("tags", [])) & {t for t in tags if isinstance(t, str)})

    @staticmethod
    def _principal(sp: dict[str, Any], agent: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if "appId" in sp:
            out["app_id"] = _guid(sp.get("appId"))
        if "displayName" in sp:
            out["display_name"] = _text(sp.get("displayName"))
        if "accountEnabled" in sp:
            enabled = sp.get("accountEnabled")
            out["account_enabled"] = enabled if isinstance(enabled, bool) else None
        if "appOwnerOrganizationId" in sp:
            out["publisher_tenant"] = _guid(sp.get("appOwnerOrganizationId"))
        if "tags" in sp and isinstance(sp.get("tags"), list):
            out["tags"] = sorted(t[:64] for t in sp["tags"] if isinstance(t, str))[:50]
        kind = sp.get("servicePrincipalType")
        if agent or kind == "ServiceIdentity":
            out["principal_type"] = "agent_identity"
        elif kind == "ManagedIdentity":
            out["principal_type"] = "managed_identity"
        elif isinstance(kind, str):
            out["principal_type"] = "service_principal"
        if "createdDateTime" in sp:
            out["provider_created_at"] = _when(sp.get("createdDateTime"))
        if agent and "agentIdentityBlueprintId" in sp:
            out["blueprint_app_id"] = _guid(sp.get("agentIdentityBlueprintId"))
        return out

    # ------------------------------------------------------------------ leitura

    def read(
        self,
        client: ProviderClient,
        config: dict[str, Any],
        cursor: dict[str, Any],
        now: datetime,
        known: dict[str, dict[str, Any]] | None = None,
    ) -> Batch:
        b = Batch()
        known_principals = dict((known or {}).get("principals", {}))
        self._read_principals(client, config, cursor, b, known_principals)
        self._read_agent_identities(client, b)
        subjects: dict[str, dict[str, Any]] = {
            k: v for k, v in known_principals.items() if k not in b.removed_principals
        }
        for pid, rec in b.principals.items():
            subjects[pid] = {**subjects.get(pid, {}), **rec}
        self._read_owners(client, subjects, b)
        self._read_grants(client, subjects, b)
        if config.get("read_sign_in", True):
            self._read_sign_in(client, subjects, b)
        else:
            b.resources["sign_in"] = ResourceResult("skipped", message="desligada na configuração")
        return b

    def _read_principals(
        self,
        client: ProviderClient,
        config: dict[str, Any],
        cursor: dict[str, Any],
        b: Batch,
        known: dict[str, dict[str, Any]],
    ) -> None:
        start = cursor.get("principals")
        url = (
            start if isinstance(start, str) and start else f"{GRAPH}/v1.0/servicePrincipals/delta?$select={_SP_SELECT}"
        )
        delta = None
        count = 0
        try:
            for page, link in client.pages(url, SCOPE):
                for sp in page:
                    sid = _guid(sp.get("id"))
                    if not sid:
                        continue
                    if "@removed" in sp:
                        b.removed_principals.add(sid)
                        continue
                    if sid not in known and not self._in_scope(sp, config):
                        continue
                    if sid in known and "servicePrincipalType" in sp and not self._in_scope(sp, config):
                        b.removed_principals.add(sid)  # saiu do escopo configurado
                        continue
                    b.principals[sid] = {**b.principals.get(sid, {}), **self._principal(sp)}
                    count += 1
                delta = link or delta
        except ProviderError as exc:
            if exc.code == "syncStateNotFound" or exc.status == 410:
                b.resources["principals"] = ResourceResult(
                    "error", message="cursor do delta vencido; a próxima leitura é completa", reset_cursor=True
                )
                return
            b.resources["principals"] = ResourceResult(exc.kind, message=exc.text)
            return
        full = not (isinstance(start, str) and start)
        if full:
            b.principals_full_types.update({"service_principal", "managed_identity"})
        b.resources["principals"] = ResourceResult("complete", count, cursor=delta, full=full)

    def _read_agent_identities(self, client: ProviderClient, b: Batch) -> None:
        url = f"{GRAPH}/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$select={_AGENT_SELECT}"
        count = 0
        try:
            for page, _ in client.pages(url, SCOPE):
                for sp in page:
                    sid = _guid(sp.get("id"))
                    if not sid:
                        continue
                    b.principals[sid] = {**b.principals.get(sid, {}), **self._principal(sp, agent=True)}
                    count += 1
        except ProviderError as exc:
            b.resources["agent_identities"] = ResourceResult(exc.kind, message=exc.text)
            return
        b.principals_full_types.add("agent_identity")
        b.resources["agent_identities"] = ResourceResult("complete", count, full=True)

    def _read_owners(self, client: ProviderClient, subjects: dict[str, dict[str, Any]], b: Batch) -> None:
        failed: list[str] = []
        forbidden = 0
        for sid, rec in subjects.items():
            agent = rec.get("principal_type") == "agent_identity"
            base = f"{GRAPH}/v1.0/servicePrincipals/{sid}"
            url = f"{base}/microsoft.graph.agentIdentity/owners" if agent else f"{base}/owners"
            owners: list[dict[str, Any]] = []
            try:
                for page, _ in client.pages(f"{url}?$select=id,displayName,accountEnabled", SCOPE):
                    owners.extend(self._owner(o) for o in page if _guid(o.get("id")))
            except ProviderError as exc:
                failed.append(sid)
                forbidden += exc.kind == "forbidden"
                continue
            b.owners[sid] = owners
        b.resources["owners"] = _per_subject(len(subjects), failed, forbidden)

    @staticmethod
    def _owner(o: dict[str, Any]) -> dict[str, Any]:
        kind_raw = str(o.get("@odata.type") or "")
        kind = (
            "user"
            if kind_raw.endswith(".user") or kind_raw.endswith(".agentUser")
            else "group"
            if kind_raw.endswith(".group")
            else "service_principal"
            if "servicePrincipal" in kind_raw
            else "unknown"
        )
        if kind_raw.endswith(".agentUser"):
            kind = "unknown"  # um usuário de agente não é pessoa responsável
        enabled = o.get("accountEnabled")
        active: bool | None = enabled if isinstance(enabled, bool) else None
        if kind == "group":
            active = True  # a equipe existe; os membros não são avaliados nesta fase
        return {"external_id": _guid(o.get("id")), "kind": kind, "name": _text(o.get("displayName")), "active": active}

    def _read_grants(self, client: ProviderClient, subjects: dict[str, dict[str, Any]], b: Batch) -> None:
        failed: list[str] = []
        forbidden = 0
        roles: dict[str, dict[str, str] | None] = {}
        names: dict[str, str] = {}
        for sid in subjects:
            rows: list[dict[str, Any]] = []
            try:
                for page, _ in client.pages(f"{GRAPH}/v1.0/servicePrincipals/{sid}/appRoleAssignments", SCOPE):
                    for a in page:
                        rid = _guid(a.get("resourceId"))
                        role = _guid(a.get("appRoleId"))
                        if not rid or not a.get("id"):
                            continue
                        values = self._roles(client, rid, roles, names)
                        if role == DEFAULT_ACCESS_ROLE:
                            permission = "(acesso padrão)"
                        else:
                            permission = (values or {}).get(role) or role
                        rows.append(
                            {
                                "kind": "app_role",
                                "external_id": _text(a.get("id"), 128),
                                "resource_id": rid,
                                "resource_name": _text(a.get("resourceDisplayName")) or names.get(rid, ""),
                                "permission": permission[:256],
                                "consent_type": None,
                                "on_behalf_of": None,
                                "granted_at": _when(a.get("createdDateTime")),
                            }
                        )
                url = f"{GRAPH}/v1.0/oauth2PermissionGrants?$filter=clientId eq '{sid}'"
                for page, _ in client.pages(url, SCOPE):
                    for g in page:
                        rid = _guid(g.get("resourceId"))
                        if not rid or not g.get("id"):
                            continue
                        if rid not in names:
                            self._roles(client, rid, roles, names)
                        consent = (
                            g.get("consentType") if g.get("consentType") in ("AllPrincipals", "Principal") else None
                        )
                        for scope in str(g.get("scope") or "").split():
                            rows.append(
                                {
                                    "kind": "delegated",
                                    "external_id": _text(g.get("id"), 128),
                                    "resource_id": rid,
                                    "resource_name": names.get(rid, ""),
                                    "permission": scope[:256],
                                    "consent_type": consent,
                                    "on_behalf_of": _guid(g.get("principalId")) if consent == "Principal" else None,
                                    "granted_at": None,
                                }
                            )
            except ProviderError as exc:
                failed.append(sid)
                forbidden += exc.kind == "forbidden"
                continue
            b.grants[sid] = rows
        b.resources["grants"] = _per_subject(len(subjects), failed, forbidden)

    @staticmethod
    def _roles(
        client: ProviderClient, rid: str, cache: dict[str, dict[str, str] | None], names: dict[str, str]
    ) -> dict[str, str] | None:
        if rid in cache:
            return cache[rid]
        try:
            sp = client.get_json(f"{GRAPH}/v1.0/servicePrincipals/{rid}?$select=id,displayName,appRoles", SCOPE)
        except ProviderError:
            cache[rid] = None  # o nome do papel fica como o id: a concessão continua valendo
            return None
        names[rid] = _text(sp.get("displayName"))
        roles = sp.get("appRoles") if isinstance(sp.get("appRoles"), list) else []
        cache[rid] = {
            _guid(r.get("id")): _text(r.get("value")) for r in roles if isinstance(r, dict) and r.get("value")
        }
        return cache[rid]

    def _read_sign_in(self, client: ProviderClient, subjects: dict[str, dict[str, Any]], b: Batch) -> None:
        by_app = {rec.get("app_id"): sid for sid, rec in subjects.items() if rec.get("app_id")}
        count = 0
        try:
            for page, _ in client.pages(f"{GRAPH}/beta/reports/servicePrincipalSignInActivities", SCOPE):
                for row in page:
                    sid = by_app.get(_guid(row.get("appId")))
                    if sid is None:
                        continue
                    last = row.get("lastSignInActivity") if isinstance(row.get("lastSignInActivity"), dict) else {}
                    at = _when(last.get("lastSignInDateTime"))
                    b.usage[sid] = {"last_at": at, "kind": "sign_in"}
                    count += 1
        except ProviderError as exc:
            b.resources["sign_in"] = ResourceResult(exc.kind, message=exc.text)
            return
        b.usage_full = True
        b.resources["sign_in"] = ResourceResult("complete", count, full=True)


def _per_subject(total: int, failed: list[str], forbidden: int) -> ResourceResult:
    if not failed:
        return ResourceResult("complete", total)
    if forbidden == len(failed) == total and total:
        return ResourceResult("forbidden", 0, message="o provedor recusou a leitura (401/403)")
    return ResourceResult("partial", total - len(failed), message=f"{len(failed)} de {total} identidades sem leitura")
