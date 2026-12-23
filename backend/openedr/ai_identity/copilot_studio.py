"""Conector do Copilot Studio pela Web API do Dataverse v9.2 (contrato ``docs/features/identidade-agentes-ia.md``
§4.6). Um conector lê um ambiente.

* ``agents`` (core): ``bots`` com ``Prefer: odata.track-changes``; o deltaLink é o cursor. Linha removida chega como
  ``$deletedEntity``. Se o ambiente recusar o controle de mudanças, a leitura cai para a listagem completa.
* ``owners``: o dono de cada agente (``systemusers`` com ``isdisabled``; equipe conta como responsável ativa).
* ``components``: ``botcomponents`` (a relação configurada), com o rótulo formatado do tipo.
* ``connections``: a ``connectionreference`` do agente. A credencial usada (do autor ou do usuário) não tem coluna
  documentada: fica ``unknown``.
* ``usage``: ``conversationtranscripts`` desde a última leitura; a última conversa por agente. A transcrição só existe
  30 min depois da conversa e é apagada em 30 dias por padrão.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from openedr.ai_identity.base import (
    Batch,
    ConfigField,
    ConnectorSpec,
    Permission,
    Resource,
    ResourceResult,
    ResponsePermission,
)
from openedr.ai_identity.entra import _guid, _per_subject, _text, _when
from openedr.ai_identity.http import ProviderClient, ProviderError

API = "/api/data/v9.2"
_BOT_SELECT = (
    "botid,name,schemaname,publishedon,statecode,statuscode,authenticationmode,accesscontrolpolicy,"
    "_ownerid_value,_providerconnectionreferenceid_value,createdon,modifiedon"
)
_FORMATTED = (
    'odata.include-annotations="OData.Community.Display.V1.FormattedValue,Microsoft.Dynamics.CRM.lookuplogicalname"'
)
_HOST = re.compile(r"^[a-z0-9-]{1,63}\.crm[0-9]{0,2}\.dynamics\.com$")
AUTH_MODES = {0: "unspecified", 1: "none", 2: "integrated", 3: "custom_entra_id", 4: "generic_oauth2"}
STATUS = {0: "active", 1: "inactive"}

SPEC = ConnectorSpec(
    kind="copilot_studio",
    title="Copilot Studio (Dataverse)",
    native_scope="Os agentes (tabela bot) de um ambiente do Power Platform, com componentes, conexões e transcrições.",
    owners=(
        "Dono da linha do agente (systemuser com isdisabled, ou equipe). Coproprietários por compartilhamento não são "
        "lidos."
    ),
    execution_identity=(
        "A tabela bot não tem coluna documentada com o Agent ID do Entra; o inventário do Power Platform, que tem, só "
        "aceita chamada delegada. Vínculo pelo appId exato quando houver, ou confirmado por analista."
    ),
    linked_connectors="connectionreference do agente; a credencial (autor ou usuário) não é documentada como coluna.",
    usage_events=(
        "Última conversa por agente (conversationtranscript). Gravada após 30 min de inatividade; retenção padrão de "
        "30 dias."
    ),
    usage_semantics="events",
    pagination="@odata.nextLink opaco com Prefer: odata.maxpagesize=500 (até 5.000).",
    cursor="deltaLink do controle de mudanças (Prefer: odata.track-changes), válido por 7 dias por padrão.",
    rate_limits=(
        "Por servidor web, numa janela deslizante de 5 min: 6.000 requisições, 20 min de execução e 52 "
        "concorrentes por usuário; 429 com Retry-After."
    ),
    exclusions=("Bots clássicos e outros ambientes: um conector por ambiente.",),
    read_permissions=(
        Permission(
            "agents",
            "Dataverse: application user com leitura de bot e botcomponent",
            note="papel mínimo não verificado",
        ),
        Permission("owners", "Dataverse: leitura de systemuser e team"),
        Permission("connections", "Dataverse: leitura de connectionreference"),
        Permission("usage", "Dataverse: papel Bot Transcript Viewer", optional=True),
    ),
    response_permissions=(ResponsePermission("desativar o agente (fora do escopo da 3C inicial)", "não definida"),),
    failures=(
        "Token recusado ou 401/403 em bots: sem permissão. Falha em donos, componentes, conexões ou transcrições: "
        "degradado, e a inferência que depende da fonte fica suspensa."
    ),
    max_lag_default_min=1440,
    config_fields=(
        ConfigField("directory_id", "Id do diretório (tenant)", "text", True, "GUID do diretório no Entra ID"),
        ConfigField("client_id", "Id do aplicativo do conector", "text", True, "o application user do Dataverse"),
        ConfigField("environment_url", "URL do ambiente", "text", True, "https://<org>.crm.dynamics.com"),
        ConfigField(
            "transcript_retention_days", "Retenção das transcrições (dias)", "number", False, "padrão do provedor: 30"
        ),
        ConfigField("read_usage", "Ler as transcrições", "bool", False, "exige o papel Bot Transcript Viewer"),
    ),
    resources=(
        Resource("agents", "Agentes", True),
        Resource("owners", "Donos", False),
        Resource("components", "Componentes", False),
        Resource("connections", "Conexões", False),
        Resource("usage", "Transcrições (uso)", False),
    ),
)


def validate_config(config: dict[str, Any], *, simulated: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("directory_id", "client_id"):
        value = _guid(config.get(key))
        if not value:
            raise ValueError(f"{key} must be a GUID")
        out[key] = value
    url = config.get("environment_url")
    parts = urlsplit(url) if isinstance(url, str) else None
    host = (parts.hostname or "") if parts else ""
    if not parts or parts.scheme != "https" or parts.path not in ("", "/") or parts.query or parts.port:
        raise ValueError("environment_url must be https://<org>.crm.dynamics.com")
    if not simulated and not _HOST.match(host):
        raise ValueError("environment_url must be a Dataverse host (*.crm*.dynamics.com)")
    out["environment_url"] = f"https://{host}"
    days = config.get("transcript_retention_days", 30)
    if not isinstance(days, int) or not 1 <= days <= 3650:
        raise ValueError("transcript_retention_days must be 1..3650")
    out["transcript_retention_days"] = days
    out["read_usage"] = config.get("read_usage", True) is not False
    if "scenario" in config:
        out["scenario"] = _text(config.get("scenario"), 32)
    return out


def token_url(config: dict[str, Any]) -> str:
    return f"https://login.microsoftonline.com/{config['directory_id']}/oauth2/v2.0/token"


class CopilotStudioConnector:
    spec = SPEC

    def scopes(self, config: dict[str, Any]) -> dict[str, str]:
        host = urlsplit(config["environment_url"]).hostname or ""
        return {host: f"{config['environment_url']}/.default"}

    def read(
        self,
        client: ProviderClient,
        config: dict[str, Any],
        cursor: dict[str, Any],
        now: datetime,
        known: dict[str, dict[str, Any]] | None = None,
    ) -> Batch:
        b = Batch()
        env = config["environment_url"]
        scope = f"{env}/.default"
        known_agents = dict((known or {}).get("agents", {}))
        self._read_agents(client, env, scope, cursor, b, known_agents)
        subjects = {k: v for k, v in known_agents.items() if k not in b.removed_agents}
        for aid, rec in b.agents.items():
            subjects[aid] = {**subjects.get(aid, {}), **rec}
        self._read_owners(client, env, scope, subjects, b)
        self._read_components(client, env, scope, subjects, b)
        self._read_connections(client, env, scope, subjects, b)
        if config.get("read_usage", True):
            self._read_usage(client, env, scope, config, cursor, now, subjects, b)
        else:
            b.resources["usage"] = ResourceResult("skipped", message="desligada na configuração")
        return b

    @staticmethod
    def _agent(row: dict[str, Any]) -> dict[str, Any]:
        state = row.get("statecode")
        auth = row.get("authenticationmode")
        owner_type = row.get("_ownerid_value@Microsoft.Dynamics.CRM.lookuplogicalname")
        return {
            "name": _text(row.get("name")),
            "schema_name": _text(row.get("schemaname")),
            "state": STATUS.get(state, "") if isinstance(state, int) else "",
            "published_at": _when(row.get("publishedon")),
            "auth_mode": AUTH_MODES.get(auth, "") if isinstance(auth, int) else "",
            "owner_ref": {
                "id": _guid(row.get("_ownerid_value")),
                "type": owner_type if owner_type in ("systemuser", "team") else "systemuser",
            },
            "connection_ref": _guid(row.get("_providerconnectionreferenceid_value")),
            "provider_created_at": _when(row.get("createdon")),
            "provider_modified_at": _when(row.get("modifiedon")),
        }

    def _read_agents(
        self,
        client: ProviderClient,
        env: str,
        scope: str,
        cursor: dict[str, Any],
        b: Batch,
        known: dict[str, dict[str, Any]],
    ) -> None:
        start = cursor.get("agents")
        tracked = True
        url = start if isinstance(start, str) and start else f"{env}{API}/bots?$select={_BOT_SELECT}"
        headers = {"Prefer": f"odata.track-changes,odata.maxpagesize=500,{_FORMATTED}"}
        for attempt in (1, 2):
            delta = None
            count = 0
            try:
                for page, link in client.pages(url, scope, headers):
                    for row in page:
                        if (
                            str(row.get("@odata.context", "")).endswith("$deletedEntity")
                            or row.get("reason") == "deleted"
                        ):
                            rid = _guid(row.get("id"))
                            if rid:
                                b.removed_agents.add(rid)
                            continue
                        aid = _guid(row.get("botid"))
                        if aid:
                            b.agents[aid] = self._agent(row)
                            count += 1
                    delta = link or delta
            except ProviderError as exc:
                if start and (exc.status == 410 or exc.code in ("0x80044352", "syncStateNotFound")):
                    b.resources["agents"] = ResourceResult(
                        "error", message="cursor vencido; a próxima leitura é completa", reset_cursor=True
                    )
                    return
                if attempt == 1 and not start and exc.status == 400:
                    # o ambiente não aceita o controle de mudanças nesta tabela: listagem completa sem cursor
                    tracked = False
                    headers = {"Prefer": f"odata.maxpagesize=500,{_FORMATTED}"}
                    b.agents.clear()
                    continue
                b.resources["agents"] = ResourceResult(exc.kind, message=exc.text)
                return
            break
        full = not (isinstance(start, str) and start)
        b.agents_full = full
        b.resources["agents"] = ResourceResult(
            "complete",
            count,
            cursor=delta if tracked else None,
            full=full,
            message="" if tracked else "sem controle de mudanças: listagem completa a cada leitura",
        )

    def _read_owners(
        self, client: ProviderClient, env: str, scope: str, subjects: dict[str, dict[str, Any]], b: Batch
    ) -> None:
        failed: list[str] = []
        forbidden = 0
        cache: dict[str, dict[str, Any]] = {}
        for aid, rec in subjects.items():
            ref = rec.get("owner_ref") or {}
            oid, kind = ref.get("id"), ref.get("type", "systemuser")
            if not oid:
                b.owners[aid] = []
                continue
            try:
                if oid not in cache:
                    if kind == "team":
                        row = client.get_json(f"{env}{API}/teams({oid})?$select=name", scope)
                        cache[oid] = {
                            "external_id": oid,
                            "kind": "group",
                            "name": _text(row.get("name")),
                            "active": True,
                        }
                    else:
                        row = client.get_json(f"{env}{API}/systemusers({oid})?$select=fullname,isdisabled", scope)
                        disabled = row.get("isdisabled")
                        cache[oid] = {
                            "external_id": oid,
                            "kind": "user",
                            "name": _text(row.get("fullname")),
                            "active": (not disabled) if isinstance(disabled, bool) else None,
                        }
            except ProviderError as exc:
                if exc.kind == "not_found":
                    b.owners[aid] = [{"external_id": oid, "kind": "user", "name": "", "active": False}]
                    continue
                failed.append(aid)
                forbidden += exc.kind == "forbidden"
                continue
            b.owners[aid] = [cache[oid]]
        b.resources["owners"] = _per_subject(len(subjects), failed, forbidden)

    def _read_components(
        self, client: ProviderClient, env: str, scope: str, subjects: dict[str, dict[str, Any]], b: Batch
    ) -> None:
        by_bot: dict[str, list[dict[str, Any]]] = {aid: [] for aid in subjects}
        headers = {"Prefer": f"odata.maxpagesize=500,{_FORMATTED}"}
        url = f"{env}{API}/botcomponents?$select=botcomponentid,name,componenttype,_parentbotid_value"
        count = 0
        try:
            for page, _ in client.pages(url, scope, headers):
                for row in page:
                    parent = _guid(row.get("_parentbotid_value"))
                    if parent not in by_bot:
                        continue
                    label = row.get("componenttype@OData.Community.Display.V1.FormattedValue")
                    by_bot[parent].append(
                        {
                            "kind": _text(label, 64) or f"componenttype {row.get('componenttype')}",
                            "name": _text(row.get("name")),
                            "ref": _guid(row.get("botcomponentid")),
                        }
                    )
                    count += 1
        except ProviderError as exc:
            b.resources["components"] = ResourceResult(exc.kind, message=exc.text)
            return
        for aid, items in by_bot.items():
            b.agents.setdefault(aid, {})["configured"] = sorted(items, key=lambda i: (i["kind"], i["name"]))[:200]
        b.resources["components"] = ResourceResult("complete", count)

    def _read_connections(
        self, client: ProviderClient, env: str, scope: str, subjects: dict[str, dict[str, Any]], b: Batch
    ) -> None:
        failed: list[str] = []
        forbidden = 0
        for aid, rec in subjects.items():
            ref = rec.get("connection_ref")
            if not ref:
                b.agents.setdefault(aid, {})["connections"] = []
                continue
            try:
                row = client.get_json(
                    f"{env}{API}/connectionreferences({ref})?$select=connectionreferencelogicalname,connectorid", scope
                )
            except ProviderError as exc:
                failed.append(aid)
                forbidden += exc.kind == "forbidden"
                continue
            connector = _text(row.get("connectorid"), 512).rsplit("/", 1)[-1]
            b.agents.setdefault(aid, {})["connections"] = [
                {
                    "connector": connector,
                    "name": _text(row.get("connectionreferencelogicalname")),
                    "auth": "unknown",
                    "owner": "",
                }
            ]
        b.resources["connections"] = _per_subject(len(subjects), failed, forbidden)

    def _read_usage(
        self,
        client: ProviderClient,
        env: str,
        scope: str,
        config: dict[str, Any],
        cursor: dict[str, Any],
        now: datetime,
        subjects: dict[str, dict[str, Any]],
        b: Batch,
    ) -> None:
        retention = timedelta(days=int(config.get("transcript_retention_days", 30)))
        since_raw = cursor.get("usage")
        since = _when(since_raw) if isinstance(since_raw, str) else None
        if since is None or since < now - retention:
            since = now - retention
        stamp = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        url = (
            f"{env}{API}/conversationtranscripts?$select=conversationstarttime,_bot_conversationtranscriptid_value"
            f"&$filter=conversationstarttime gt {stamp}"
        )
        count = 0
        last: dict[str, datetime] = {}
        try:
            for page, _ in client.pages(url, scope, {"Prefer": "odata.maxpagesize=500"}):
                for row in page:
                    bot = _guid(row.get("_bot_conversationtranscriptid_value"))
                    at = _when(row.get("conversationstarttime"))
                    if bot in subjects and at is not None:
                        last[bot] = max(at, last.get(bot, at))
                        count += 1
        except ProviderError as exc:
            b.resources["usage"] = ResourceResult(exc.kind, message=exc.text)
            return
        for bot, at in last.items():
            b.usage[bot] = {"last_at": at, "kind": "conversation"}
        b.usage_full = True
        # a próxima leitura volta 1 h para trás: a transcrição só é gravada 30 min depois da conversa
        b.resources["usage"] = ResourceResult(
            "complete", count, cursor=(now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), full=True
        )
