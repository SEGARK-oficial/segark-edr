"""Autoridade efetiva, estados de governança e risco explicável (contrato ``docs/features/identidade-agentes-ia.md``
§5 e §6; plano do agente §11.2 e §11.3).

Funções puras sobre os registros já normalizados: nada aqui lê banco ou rede, então os aceites da fase 3B são
testados com fixtures (``tests/test_ai_identity.py``). As regras que a avaliação nunca quebra:

1. **A ausência de uso não prova ausência de permissão.** A relação alcançável vem das concessões e das condições
   do provedor; o uso só alimenta a relação exercida e a dormência.
2. **Fonte indisponível nunca vira "inativo".** A dormência exige a fonte de uso completa, atual e cobrindo a janela
   inteira; sem isso o estado é ``coverage_insufficient`` e a dormência fica suspensa. O mesmo vale para o órfão
   (a fonte de responsáveis precisa estar completa e atual) e para a permissão excessiva (só com acesso comprovado).
3. **Escopos incompatíveis não se somam.** Cada caminho de autorização é avaliado no seu contexto: identidade, tipo
   de token (aplicativo ou delegado), recurso e, no delegado, o usuário em nome de quem. A combinação de permissões
   (ler e enviar, por exemplo) só é considerada dentro de um mesmo contexto. Única soma admitida, por ser a regra do
   provedor: numa sessão delegada de um usuário valem os escopos consentidos para todos (``AllPrincipals``) mais os
   consentidos só para ele (``Principal``), para o mesmo cliente e recurso.
4. **Condição decisiva não avaliável dá autoridade desconhecida**, com a condição pendente nomeada.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from openedr.timeutil import iso, to_utc

# ----------------------------------------------------------------------------- entradas

SOURCE_OK = "complete"
OWNER_TYPES_RESPONSIBLE = ("user", "group", "sponsor")


@dataclass(frozen=True)
class Source:
    """O estado de uma fonte de dados de um conector: a última leitura (``status``) e quando ela leu tudo pela última
    vez (``at``). ``coverage_from``: desde quando a fonte cobre o uso (só para as fontes de uso)."""

    name: str
    status: str  # complete | partial | forbidden | throttled | error | missing
    at: datetime | None = None
    coverage_from: datetime | None = None
    label: str = ""

    def usable(self, now: datetime, max_lag: timedelta) -> bool:
        return self.status == SOURCE_OK and self.at is not None and now - to_utc(self.at) <= max_lag

    def problem(self, now: datetime, max_lag: timedelta) -> str | None:
        """Por que a fonte não sustenta uma inferência (None quando sustenta)."""
        if self.status == "missing":
            return "não configurada"
        if self.status == "forbidden":
            return "sem permissão"
        if self.status in ("partial", "throttled", "error"):
            return {"partial": "leitura parcial", "throttled": "limitada pelo provedor", "error": "falhou"}[self.status]
        if self.at is None:
            return "nunca lida por inteiro"
        if now - to_utc(self.at) > max_lag:
            return "atrasada"
        return None


MISSING = Source("missing", "missing")


@dataclass(frozen=True)
class Owner:
    external_id: str
    kind: str  # user | group | sponsor | service_principal | application | unknown
    name: str = ""
    active: bool | None = None  # None = o estado da conta não foi lido


@dataclass(frozen=True)
class Grant:
    principal: str  # external id do objeto que recebeu a concessão
    kind: str  # app_role | delegated
    resource_id: str
    resource_name: str
    permission: str
    consent_type: str | None = None  # AllPrincipals | Principal (delegado)
    on_behalf_of: str | None = None  # o usuário do consentimento Principal
    expires_at: datetime | None = None
    observed_at: datetime | None = None
    external_id: str = ""


@dataclass(frozen=True)
class Principal:
    external_id: str
    name: str
    app_id: str = ""
    enabled: bool | None = None
    grants_source: Source = MISSING
    principal_source: Source = MISSING
    grants: tuple[Grant, ...] = ()
    removed: bool = False


@dataclass(frozen=True)
class Connection:
    connector: str  # o conector da plataforma de agentes (ex.: Office 365 Outlook)
    auth: str  # maker | user | unknown
    name: str = ""
    owner: str = ""  # quem é dono da credencial do autor (nome, sem segredo)


@dataclass(frozen=True)
class Usage:
    last_at: datetime | None
    source: Source = MISSING
    kind: str = ""  # o tipo de uso (entrada como aplicativo, conversa, ...)


@dataclass(frozen=True)
class Approval:
    status: str  # in_review | approved | prohibited
    allowed: tuple[str, ...] = ()
    decided_at: datetime | None = None


@dataclass(frozen=True)
class Subject:
    kind: str  # agent | principal
    id: str
    name: str
    created_at: datetime | None = None
    removed: bool = False
    owners: tuple[Owner, ...] = ()
    owners_source: Source = MISSING
    principals: tuple[Principal, ...] = ()
    run_as_unresolved: tuple[str, ...] = ()  # app ids declarados sem identidade lida
    configured: tuple[dict[str, Any], ...] = ()
    configured_source: Source | None = None
    connections: tuple[Connection, ...] = ()
    usage: Usage = field(default_factory=lambda: Usage(None))
    approval: Approval | None = None


@dataclass(frozen=True)
class Context:
    now: datetime
    dormancy_days: int = 30
    max_lag: timedelta = timedelta(hours=24)


# ----------------------------------------------------------------------------- classificação das permissões

# Permissões cujo alcance é o tenant inteiro ou que mudam identidade e acesso: o risco sobe por elas sozinhas.
_HIGH_EXACT = {
    "Mail.Send",
    "Sites.FullControl.All",
    "full_access_as_app",
    "Directory.AccessAsUser.All",
    "RoleManagement.ReadWrite.Directory",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "Application.ReadWrite.OwnedBy",
}
_SEND = {"Mail.Send", "ChannelMessage.Send", "Chat.ReadWrite", "Chat.ReadWrite.All", "Mail.ReadWrite"}


def privileged(permission: str) -> bool:
    return (
        permission in _HIGH_EXACT or permission.endswith(".ReadWrite.All") or permission.startswith("RoleManagement.")
    )


def broad_read(permission: str) -> bool:
    return (
        permission.endswith(".Read.All") or permission.endswith(".ReadWrite.All") or permission.startswith("Mail.Read")
    )


def sends(permission: str) -> bool:
    return permission in _SEND


# ----------------------------------------------------------------------------- autoridade


@dataclass
class Condition:
    key: str
    text: str
    status: str  # satisfied | unsatisfied | unknown
    source: str = ""

    def view(self) -> dict[str, Any]:
        return {"key": self.key, "text": self.text, "status": self.status, "source": self.source}


def _context_key(g: Grant) -> str:
    if g.kind == "app_role":
        return f"{g.principal}|app|{g.resource_id}"
    if g.consent_type == "Principal" and g.on_behalf_of:
        return f"{g.principal}|delegated|{g.resource_id}|{g.on_behalf_of}"
    return f"{g.principal}|delegated|{g.resource_id}|*"


def _grant_conditions(p: Principal, g: Grant, ctx: Context) -> list[Condition]:
    conds: list[Condition] = []
    problem = p.grants_source.problem(ctx.now, ctx.max_lag)
    source = p.grants_source.label or p.grants_source.name
    if problem is None:
        conds.append(
            Condition("grants_current", "Concessão confirmada numa leitura completa e atual", "satisfied", source)
        )
    else:
        conds.append(Condition("grants_current", f"Concessões da identidade: fonte {problem}", "unknown", source))
    if p.enabled is True:
        conds.append(Condition("principal_enabled", "Identidade habilitada no provedor", "satisfied", "principal"))
    elif p.enabled is False:
        conds.append(Condition("principal_enabled", "Identidade desabilitada no provedor", "unsatisfied", "principal"))
    else:
        conds.append(
            Condition("principal_enabled", "Estado da identidade (habilitada ou não) não lido", "unknown", "principal")
        )
    if p.removed:
        conds.append(Condition("principal_present", "Identidade removida no provedor", "unsatisfied", "principal"))
    if g.expires_at is not None:
        expired = to_utc(g.expires_at) <= ctx.now
        conds.append(
            Condition(
                "grant_valid",
                f"Concessão {'vencida' if expired else 'válida'} até {iso(g.expires_at)}",
                "unsatisfied" if expired else "satisfied",
                "grant",
            )
        )
    if g.kind == "delegated":
        who = "o usuário do consentimento" if g.consent_type == "Principal" else "qualquer usuário que use o agente"
        conds.append(
            Condition(
                "delegating_user",
                f"Só em nome de {who}, e limitado ao que essa pessoa pode fazer",
                "satisfied",
                "provider_rule",
            )
        )
    return conds


def _path_status(conds: list[Condition], delegated: bool) -> str:
    if any(c.status == "unsatisfied" for c in conds):
        return "not_reachable"
    if any(c.status == "unknown" for c in conds):
        return "unknown"
    return "conditional" if delegated else "reachable"


def authority(subject: Subject, ctx: Context) -> dict[str, Any]:
    """As cinco relações do §11.2. Os caminhos de autorização ficam agrupados por contexto (nunca somados entre
    contextos)."""
    granted: list[dict[str, Any]] = []
    contexts: dict[str, dict[str, Any]] = {}
    pending: list[dict[str, Any]] = []
    allprincipals: dict[tuple[str, str], list[str]] = {}
    for p in subject.principals:
        for g in p.grants:
            if g.kind == "delegated" and g.consent_type != "Principal":
                allprincipals.setdefault((g.principal, g.resource_id), []).append(g.permission)
    for p in subject.principals:
        for g in p.grants:
            conds = _grant_conditions(p, g, ctx)
            status = _path_status(conds, g.kind == "delegated")
            path = [
                *([{"kind": "agent", "name": subject.name}] if subject.kind == "agent" else []),
                {"kind": "principal", "name": p.name, "id": p.external_id, "app_id": p.app_id},
                {
                    "kind": "grant",
                    "grant": g.kind,
                    "consent_type": g.consent_type,
                    "on_behalf_of": g.on_behalf_of,
                    "id": g.external_id,
                },
                {"kind": "resource", "name": g.resource_name, "id": g.resource_id, "permission": g.permission},
            ]
            item = {
                "principal": p.external_id,
                "principal_name": p.name,
                "kind": g.kind,
                "resource_id": g.resource_id,
                "resource_name": g.resource_name,
                "permission": g.permission,
                "consent_type": g.consent_type,
                "on_behalf_of": g.on_behalf_of,
                "expires_at": iso(g.expires_at),
                "evidence": _evidence(p.grants_source, g.observed_at, "confirmed"),
                "path": path,
            }
            granted.append(item)
            key = _context_key(g)
            c = contexts.setdefault(
                key,
                {
                    "key": key,
                    "principal": p.external_id,
                    "principal_name": p.name,
                    "token": "app" if g.kind == "app_role" else "delegated",
                    "resource_id": g.resource_id,
                    "resource_name": g.resource_name,
                    "on_behalf_of": g.on_behalf_of if g.consent_type == "Principal" else None,
                    "paths": [],
                },
            )
            c["paths"].append(
                {"permission": g.permission, "status": status, "conditions": [x.view() for x in conds], "path": path}
            )
            for cond in conds:
                if cond.status == "unknown":
                    pending.append({"permission": g.permission, "principal": p.name, **cond.view()})
    # sessão delegada de um usuário: os escopos AllPrincipals do mesmo cliente e recurso também valem nela
    for c in contexts.values():
        if c["token"] == "delegated" and c["on_behalf_of"]:  # noqa: S105 - tipo de token, não segredo
            c["includes_all_principals"] = sorted(allprincipals.get((c["principal"], c["resource_id"]), []))
    for rid in subject.run_as_unresolved:
        pending.append(
            {
                "permission": None,
                "principal": rid,
                "key": "run_as_identity",
                "text": f"Identidade de execução {rid} declarada pelo agente e não lida por nenhum conector",
                "status": "unknown",
                "source": "run_as",
            }
        )
    reachable = []
    for c in contexts.values():
        statuses = {x["status"] for x in c["paths"]}
        c["status"] = (
            "unknown"
            if "unknown" in statuses
            else "reachable"
            if "reachable" in statuses
            else "conditional"
            if "conditional" in statuses
            else "not_reachable"
        )
        perms = [x["permission"] for x in c["paths"] if x["status"] in ("reachable", "conditional")]
        perms += c.get("includes_all_principals", [])
        c["combination"] = _combination(perms)
        reachable.append(c)
    reachable.sort(key=lambda c: (c["principal_name"], c["resource_name"], c["token"], c["on_behalf_of"] or ""))
    inherited = [
        {
            "connector": conn.connector,
            "name": conn.name,
            "auth": conn.auth,
            "owner": conn.owner,
            "text": (
                f"O conector {conn.connector} usa a credencial de {conn.owner or 'quem criou a conexão'}: o agente "
                "age com o acesso dessa pessoa, que precisa ser verificado no serviço de destino."
                if conn.auth == "maker"
                else f"O conector {conn.connector} pede a credencial de quem conversa (acesso limitado a essa pessoa)."
                if conn.auth == "user"
                else f"O conector {conn.connector} não informa que credencial usa."
            ),
        }
        for conn in subject.connections
    ]
    configured = [dict(x) for x in subject.configured]
    exercised = []
    if subject.usage.last_at is not None:
        exercised.append(
            {
                "kind": subject.usage.kind or "use",
                "at": iso(subject.usage.last_at),
                "evidence": _evidence(subject.usage.source, subject.usage.source.at, "confirmed"),
            }
        )
    return {
        "configured": configured,
        "configured_evidence": _evidence(subject.configured_source, None, "reported")
        if subject.configured_source
        else None,
        "granted": granted,
        "inherited": inherited,
        "reachable": reachable,
        "exercised": exercised,
        "authority": "unknown" if pending else "known",
        "pending": pending,
    }


def _combination(perms: list[str]) -> list[str]:
    reads = sorted({p for p in perms if broad_read(p)})
    out = sorted({p for p in perms if sends(p)})
    return reads + [p for p in out if p not in reads] if reads and out else []


def _evidence(source: Source | None, observed_at: datetime | None, confidence: str) -> dict[str, Any]:
    if source is None:
        return {"source": None, "observed_at": iso(observed_at), "confidence": "unknown"}
    usable = source.status == SOURCE_OK
    return {
        "source": source.label or source.name,
        "observed_at": iso(observed_at or source.at),
        "source_status": source.status,
        "confidence": confidence if usable else "unknown",
    }


# ----------------------------------------------------------------------------- estados


def _allowed(approval: Approval, path_permission: str, resource_name: str, resource_id: str) -> bool:
    keys = {path_permission, f"{resource_name}/{path_permission}", f"{resource_id}/{path_permission}"}
    return any(a in keys for a in approval.allowed)


def states(subject: Subject, auth: dict[str, Any], ctx: Context) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []

    # IA não aprovada ou em análise
    approval = subject.approval
    if approval is None or approval.status != "approved":
        sub = "unknown" if approval is None else approval.status
        out.append(
            {
                "code": "unapproved",
                "detail": sub,
                "reasons": [
                    {
                        "unknown": "Descoberto sem decisão de governança no escopo (desconhecido).",
                        "in_review": "Em análise: a decisão ainda não foi tomada.",
                        "prohibited": "Explicitamente proibido pela governança.",
                    }[sub]
                ],
            }
        )

    if subject.removed:
        return [*out, {"code": "removed", "detail": None, "reasons": ["Removido no provedor."]}]

    # Órfão: a fonte de responsáveis precisa estar completa e atual
    owners_problem = subject.owners_source.problem(ctx.now, ctx.max_lag)
    if owners_problem is not None:
        coverage.append({"source": subject.owners_source.label or "responsáveis", "reason": owners_problem})
    else:
        responsible = [o for o in subject.owners if o.kind in OWNER_TYPES_RESPONSIBLE]
        active = [o for o in responsible if o.active is True]
        unknown = [o for o in responsible if o.active is None]
        if active:
            pass
        elif unknown:
            coverage.append(
                {
                    "source": subject.owners_source.label or "responsáveis",
                    "reason": "estado da conta de " + ", ".join(o.name or o.external_id for o in unknown) + " não lido",
                }
            )
        else:
            gone = [o.name or o.external_id for o in responsible]
            out.append(
                {
                    "code": "orphan",
                    "detail": "no_owner" if not responsible else "owners_inactive",
                    "reasons": [
                        "Nenhum responsável cadastrado no provedor."
                        if not responsible
                        else "Todos os responsáveis estão inativos: " + ", ".join(gone) + ".",
                        "Verificar delegação e substituição antes de abrir incidente.",
                    ],
                    "evidence": _evidence(subject.owners_source, None, "confirmed"),
                }
            )

    # Dormência: fonte de uso completa, atual e cobrindo a janela inteira
    window_start = ctx.now - timedelta(days=ctx.dormancy_days)
    usage = subject.usage
    usage_problem = usage.source.problem(ctx.now, ctx.max_lag)
    if usage_problem is not None:
        coverage.append({"source": usage.source.label or "uso", "reason": usage_problem})
    elif usage.source.coverage_from is None or to_utc(usage.source.coverage_from) > window_start:
        since = iso(usage.source.coverage_from) if usage.source.coverage_from else "sem data"
        coverage.append(
            {
                "source": usage.source.label or "uso",
                "reason": f"cobre o uso só desde {since}, menos que a janela de {ctx.dormancy_days} dias",
            }
        )
    elif subject.created_at is not None and to_utc(subject.created_at) > window_start:
        pass  # mais novo que a janela: ainda não dá para dizer
    elif usage.last_at is None or to_utc(usage.last_at) < window_start:
        if usage.last_at is not None:
            detail, reason = "previously_active", f"Sem uso desde {iso(usage.last_at)} (já foi usado)."
        elif subject.created_at is not None and to_utc(subject.created_at) >= to_utc(usage.source.coverage_from):
            detail, reason = "never_used", "Nunca usado desde a criação (a fonte cobre o período inteiro)."
        else:
            detail = "no_use_in_window"
            reason = f"Sem uso confirmado desde {iso(usage.source.coverage_from)}, o início da cobertura da fonte."
        out.append(
            {
                "code": "dormant",
                "detail": detail,
                "reasons": [
                    reason,
                    f"Janela de {ctx.dormancy_days} dias coberta pela fonte {usage.source.label or 'de uso'}.",
                    "A permissão continua alcançável: a ausência de uso não a remove.",
                ],
                "evidence": _evidence(usage.source, None, "confirmed"),
            }
        )

    # Cobertura das concessões e das identidades de execução
    for p in subject.principals:
        problem = p.grants_source.problem(ctx.now, ctx.max_lag)
        if problem is not None:
            coverage.append({"source": p.grants_source.label or "concessões", "reason": f"{problem} ({p.name})"})
    for rid in subject.run_as_unresolved:
        coverage.append({"source": "identidade de execução", "reason": f"{rid} sem conector de identidade que a leia"})

    # Permissão excessiva: só acesso comprovadamente alcançável além da política aprovada
    if approval is not None and approval.status == "approved":
        excess = []
        for c in auth["reachable"]:
            for path in c["paths"]:
                if path["status"] != "reachable":
                    continue
                if not _allowed(approval, path["permission"], c["resource_name"], c["resource_id"]):
                    excess.append({"context": c["key"], "permission": path["permission"], "path": path["path"]})
        if excess:
            out.append(
                {
                    "code": "excessive",
                    "detail": None,
                    "reasons": [
                        "Alcançável além da política aprovada: "
                        + ", ".join(sorted({e["permission"] for e in excess}))
                        + ". Encaminhar para revisão."
                    ],
                    "excess": excess,
                }
            )

    if coverage:
        out.append(
            {
                "code": "coverage_insufficient",
                "detail": None,
                "reasons": [f"{c['source']}: {c['reason']}" for c in coverage]
                + ["Dormência e remoção automática ficam suspensas até a fonte voltar."],
                "sources": coverage,
            }
        )
    return out


# ----------------------------------------------------------------------------- risco


def risk(subject: Subject, auth: dict[str, Any], found: list[dict[str, Any]]) -> dict[str, Any]:
    """Risco do ativo de 1 a 5, com os fatores que o explicam. A confiança da classificação fica à parte
    (``confidence``) e a ameaça de uma sessão não entra aqui (plano §11.1)."""
    codes = {s["code"]: s for s in found}
    factors: list[dict[str, Any]] = []
    live = [c for c in auth["reachable"] if c["status"] in ("reachable", "conditional")]
    high = sorted({p["permission"] for c in live for p in c["paths"] if privileged(p["permission"])})
    reach_high = sorted(
        {
            p["permission"]
            for c in live
            for p in c["paths"]
            if p["status"] == "reachable" and privileged(p["permission"])
        }
    )
    if reach_high:
        factors.append(
            {"key": "privileged_reachable", "points": 2, "text": "Permissão ampla alcançável: " + ", ".join(reach_high)}
        )
    elif high:
        factors.append(
            {
                "key": "privileged_conditional",
                "points": 1,
                "text": "Permissão ampla em nome de usuário: " + ", ".join(high),
            }
        )
    combos = [c for c in live if c["combination"]]
    if combos:
        factors.append(
            {
                "key": "read_and_send",
                "points": 1,
                "text": "Lê e envia no mesmo contexto: "
                + "; ".join(
                    f"{c['principal_name']} → {c['resource_name']} ({', '.join(c['combination'])})" for c in combos
                ),
            }
        )
    if "excessive" in codes:
        factors.append({"key": "excessive", "points": 1, "text": codes["excessive"]["reasons"][0]})
    if "orphan" in codes:
        factors.append({"key": "orphan", "points": 1, "text": "Sem responsável ativo."})
    if "unapproved" in codes and codes["unapproved"]["detail"] in ("unknown", "prohibited"):
        factors.append(
            {
                "key": "unapproved",
                "points": 1,
                "text": "Proibido pela governança."
                if codes["unapproved"]["detail"] == "prohibited"
                else "Sem decisão de governança.",
            }
        )
    if any(c.auth == "maker" for c in subject.connections):
        factors.append(
            {
                "key": "maker_credentials",
                "points": 1,
                "text": "Usa a credencial do autor em conectores (acesso herdado).",
            }
        )
    if "dormant" in codes and (reach_high or high):
        factors.append({"key": "dormant_privileged", "points": 1, "text": "Parado com acesso amplo ainda concedido."})
    score = max(1, min(5, 1 + sum(f["points"] for f in factors)))
    return {
        "score": score,
        "factors": factors,
        "confidence": "reduced" if "coverage_insufficient" in codes or auth["authority"] == "unknown" else "high",
    }


def evaluate(subject: Subject, ctx: Context) -> dict[str, Any]:
    auth = authority(subject, ctx)
    found = states(subject, auth, ctx)
    return {"relations": auth, "states": found, "risk": risk(subject, auth, found)}
