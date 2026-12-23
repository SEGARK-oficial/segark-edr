"""Visão geral da governança de IA (contrato C4 de 22/12/2026; ``docs/features/visao-geral-ia.md``).

Responde o que a primeira tela pergunta: o que espera uma pessoa, que agentes de IA há e quais olhar primeiro, onde a
organização está coberta e o que mudou. Regras:

* **cada número abre a lista que ele conta.** A contagem sai da mesma função (ou do mesmo predicado) da lista, e os
  testes comparam cada número com o ``total`` dela;
* ``null`` é "não medido", nunca zero: a parte que o data lake não respondeu fica ``null`` e o nome dela entra em
  ``unavailable``; o resto da resposta continua;
* o número de consultas é fixo: não cresce com hosts, agentes, sessões nem ordens.

**Risco de um agente** (:func:`agent_risk`): só destes motivos, sem peso nem nota.

* fortes: ``detections`` (o motor comportamental viu a instância do agente agir), ``injection_signals``,
  ``destructive_calls``, ``denied_calls`` e ``high_risk_assets``;
* fraco: ``sensitive_data``.

``high`` = dois ou mais motivos fortes diferentes; ``medium`` = um motivo forte; ``low`` = só o fraco;
``none`` = nenhum. É a ordem de quem olhar primeiro, não um veredito: nada é bloqueado por ele.

**Estado de um host**: ``not_reporting`` (nada de IA chegou dele na janela, e o agente dele não
anuncia que relata ou não falou com a plataforma); ``governed`` (relata, e a política de ferramentas vigente impõe
nele agora: ``ai_governance.enforcing_hosts``); ``observed_only`` (relata, e nada é imposto).
"""

import logging
import time
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, TypeVar

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import ai_containment, ai_governance, ai_inventory, ai_response, ai_supply_chain, browser_data
from openedr import ai_conversations as conv
from openedr.http import ApiError
from openedr.models import Device, ExecTrustException, ExecTrustProposal
from openedr.policy import pack
from openedr.policy.compiler import CONVERSATION_POLICY_ATTR
from openedr.timeutil import iso, to_utc, utc_now

log = logging.getLogger("openedr.ai_overview")
T = TypeVar("T")

DAYS = (1, 7, 30)
ITEMS_MAX = 8
# Depois disto gasto numa resposta, as partes do data lake que faltam são dadas por não medidas.
LAKE_BUDGET_S = 20.0
RISKS = ("high", "medium", "low", "none")
STRONG = ("detections", "injection_signals", "destructive_calls", "denied_calls", "high_risk_assets")
REASONS = (*STRONG, "sensitive_data")
# o motivo e o sinal da lista de sessões (``sessions?risk=``) que o conta
_SESSION_REASONS = {
    "denied_calls": "denied",
    "destructive_calls": "destructive",
    "sensitive_data": "sensitive",
    "injection_signals": "injection_signals",
}
_NAMES = {
    "aider": "Aider",
    "amazon_q": "Amazon Q Developer",
    "arena_web": "Arena (web)",
    "blackbox_web": "Blackbox AI (web)",
    "bolt_web": "Bolt (web)",
    "character_ai_web": "Character.AI (web)",
    "chatbox_web": "Chatbox (web)",
    "chatgpt_web": "ChatGPT (web)",
    "claude_code": "Claude Code",
    "claude_desktop": "Claude Desktop",
    "claude_platform_web": "Claude Platform (web)",
    "claude_web": "Claude (web)",
    "cline": "Cline",
    "codex": "Codex",
    "continue": "Continue",
    "copilot_cli": "Copilot CLI",
    "copilot_studio_web": "Copilot Studio (web)",
    "copilot_vscode": "Copilot Chat (VS Code)",
    "copilot_web": "Microsoft Copilot (web)",
    "cursor": "Cursor",
    "deepseek_web": "DeepSeek (web)",
    "devin_web": "Devin (web)",
    "doubao_web": "Doubao (web)",
    "duck_ai_web": "Duck.ai (web)",
    "gemini_cli": "Gemini CLI",
    "gemini_web": "Gemini (web)",
    "genspark_web": "Genspark (web)",
    "google_ai_studio_web": "Google AI Studio (web)",
    "grok_web": "Grok (web)",
    "groq_web": "GroqCloud (web)",
    "jules_web": "Jules (web)",
    "kimi_web": "Kimi (web)",
    "kiro": "Kiro",
    "lovable_web": "Lovable (web)",
    "m365_copilot_web": "Microsoft 365 Copilot (web)",
    "manus_web": "Manus (web)",
    "mcp": "Cliente MCP não identificado",
    "mcp_gateway": "Gateway MCP",
    "meta_ai_web": "Meta AI (web)",
    "mistral_web": "Le Chat (web)",
    "notebooklm_web": "NotebookLM (web)",
    "openai_platform_web": "OpenAI Platform (web)",
    "opencode": "OpenCode",
    "openrouter_web": "OpenRouter (web)",
    "perplexity_web": "Perplexity (web)",
    "phind_web": "Phind (web)",
    "pi_web": "Pi (web)",
    "poe_web": "Poe (web)",
    "qwen_code": "Qwen Code",
    "qwen_web": "Qwen (web)",
    "roo": "Roo Code",
    "roo_code": "Roo Code",
    "v0_web": "v0 (web)",
    "venice_web": "Venice (web)",
    "vscode": "VS Code",
    "vscode_insiders": "VS Code Insiders",
    "windsurf": "Windsurf",
    "you_web": "You.com (web)",
    "zai_web": "Z.ai (web)",
    "zed": "Zed",
}


class _Lake:
    """As leituras do data lake de uma resposta: a que falha vira ``None`` e as outras seguem, até o orçamento."""

    def __init__(self) -> None:
        self.deadline = time.monotonic() + LAKE_BUDGET_S

    def read(self, fn: Callable[[], T]) -> T | None:
        if time.monotonic() > self.deadline:
            return None
        try:
            return fn()
        except ApiError as exc:
            if exc.status != 503:
                raise
            log.warning("ai overview: a part could not be read (%s)", exc.code)
            return None


def _aware(at: datetime) -> datetime:
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def agent_name(key: str) -> str:
    if key in _NAMES:
        return _NAMES[key]
    web = key.endswith("_web")
    words = (key[:-4] if web else key).replace("_", " ").replace("-", " ").split()
    return " ".join(w[:1].upper() + w[1:] for w in words) + (" (web)" if web else "") or key


def agent_risk(counts: dict[str, int]) -> str:
    """A regra do módulo, sobre a contagem de cada motivo."""
    strong = sum(1 for r in STRONG if counts.get(r, 0) > 0)
    if strong >= 2:
        return "high"
    if strong == 1:
        return "medium"
    return "low" if counts.get("sensitive_data", 0) > 0 else "none"


# ----------------------------------------------------------------------------- agentes


def _agents(db: Session, tenant_id: uuid.UUID, days: int, visible: set[str], assets: list[dict[str, Any]]) -> Any:
    """Os agentes de IA: os clientes com sessão na janela ou com ativo no inventário agora."""
    since = utc_now() - timedelta(days=days)
    found: dict[str, dict[str, Any]] = {}

    def agent(key: str) -> dict[str, Any]:
        return found.setdefault(
            key, {"hosts": set(), "users": set(), "sessions": 0, "counts": Counter(), "first": None, "last": None}
        )

    def saw(a: dict[str, Any], first: datetime | None, last: datetime) -> None:
        first = _aware(first or last)
        a["first"] = first if a["first"] is None else min(a["first"], first)
        a["last"] = _aware(last) if a["last"] is None else max(a["last"], _aware(last))

    for row in conv.client_sessions(tenant_id, conv.SessionFilter(days=days)):
        a = agent(row["client"])
        a["sessions"] = row["sessions"]
        a["hosts"] |= set(row["devices"]) & visible
        a["users"] |= set(row["users"])
        for reason, risk in _SESSION_REASONS.items():
            a["counts"][reason] = row["risks"][risk]
        saw(a, row["first"], row["last"])
    for row in assets:
        if not row["client"]:
            continue
        a = agent(row["client"])
        a["hosts"].add(row["device_id"])
        a["users"] |= set(row["users"])
        a["counts"]["high_risk_assets"] += row["high"]
        saw(a, row["first"], row["last"])
    # a detecção diz a instância; o cliente dela, a conversa da mesma instância. Sem conversa, não é de nenhum agente
    # aqui (continua na lista das instâncias)
    seen = ai_inventory.instances(db, tenant_id, days)
    clients = conv.instance_clients(tenant_id, sorted({i["instance"] for i in seen}))
    for i in seen:
        key = clients.get((i["device_id"], i["instance"]))
        if key in found:
            found[key]["counts"]["detections"] += i["detections"]

    items = []
    for key, a in found.items():
        reasons = [{"code": r, "count": a["counts"][r]} for r in REASONS if a["counts"][r] > 0]
        items.append(
            {
                "key": key,
                "name": agent_name(key),
                "hosts": len(a["hosts"]),
                "users": len(a["users"]),
                "sessions": a["sessions"],
                "risk": agent_risk(a["counts"]),
                "reasons": reasons,
                "last_seen": iso(a["last"]),
                "_new": a["first"] >= since,
                "_strong": sum(1 for r in reasons if r["code"] in STRONG),
            }
        )
    items.sort(key=lambda x: (RISKS.index(x["risk"]), -x["_strong"], -x["sessions"], x["key"]))
    return {
        "total": len(items),
        "new": sum(1 for x in items if x["_new"]),
        "by_risk": {r: sum(1 for x in items if x["risk"] == r) for r in RISKS},
        "items": [{k: v for k, v in x.items() if not k.startswith("_")} for x in items[:ITEMS_MAX]],
    }


def _visible_assets(visible: set[str], tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    return [a for a in ai_inventory.clients_by_host(str(tenant_id)) if a["device_id"] in visible]


def _incomplete(visible: set[str], tenant_id: uuid.UUID) -> dict[str, int]:
    return {d: n for d, n in ai_inventory.incomplete_by_host(str(tenant_id)).items() if d in visible}


# ----------------------------------------------------------------------------- hosts


def _devices(db: Session, tenant_id: uuid.UUID) -> tuple[list[Any], set[str]]:
    """Os hosts da organização e os ids que as listas de ativos e de saúde mostram: elas contam também o registro
    antigo de um host cadastrado de novo, que não é outro host."""
    rows = db.execute(
        select(
            Device.id,
            Device.hostname,
            Device.os,
            Device.is_server,
            Device.last_seen_at,
            Device.status_snapshot,
            Device.superseded_by,
        ).where(Device.tenant_id == tenant_id, Device.visible())
    ).all()
    return [SimpleNamespace(**r._mapping) for r in rows if r.superseded_by is None], {str(r.id) for r in rows}


def _announces(device: Any) -> bool:
    """O agente deste host relata IA por conta própria: o inventário contínuo, a governança ativa ou as conversas."""
    snap = device.status_snapshot or {}
    if device.os != "windows" and pack.GATE_AI_INVENTORY in pack.pack_gates(snap):
        return True
    return (
        ai_governance._attr_int(device, ai_governance.GOVERNANCE_ATTR) >= 1
        or ai_governance._attr_int(device, CONVERSATION_POLICY_ATTR) >= 1
    )


def _last_reports(tenant_id: uuid.UUID, days: int, talked: dict[str, datetime]) -> dict[str, datetime]:
    """O último dado de IA de cada host na janela: inventário, saúde, cobertura, chamadas e conversas (``talked``)."""
    from openedr import clickhouse
    from openedr.search import Query, clickhouse_db

    tenant = str(tenant_id)
    q = Query(tenant)
    feeds = [
        ai_inventory.CHANGES_FEED,
        ai_inventory.HEALTH_FEED,
        ai_governance.COVERAGE_FEED,
        ai_governance.CALLS_FEED,
    ]
    q.where += [
        f"feed IN {q.bind(feeds, 'Array(String)')}",
        f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}",
    ]
    sql = (
        f"SELECT device_id, max(observed_at) FROM {clickhouse_db()}.events "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} GROUP BY device_id"
    )
    out = {str(d): _aware(at) for d, at in clickhouse.tenant_query(tenant, sql, q.params).result_rows}
    for device, at in talked.items():
        out[device] = max(_aware(at), out.get(device, _aware(at)))
    return out


def _hosts(
    db: Session,
    tenant_id: uuid.UUID,
    days: int,
    devices: list[Any],
    assets: list[dict[str, Any]],
    incomplete: dict[str, int],
) -> list[dict[str, Any]]:
    """Cada host da organização, com o estado (levanta ``ApiError`` 503 quando o data lake falha)."""
    talked = conv.devices_seen(tenant_id, days)
    reports = _last_reports(tenant_id, days, talked)
    enforcing = ai_governance.enforcing_hosts(db, tenant_id, devices)
    with_assets = {a["device_id"] for a in assets}
    since = utc_now() - timedelta(days=days)
    out = []
    for d in devices:
        key = str(d.id)
        alive = d.last_seen_at is not None and to_utc(d.last_seen_at) >= since
        reporting = key in reports or (alive and _announces(d))
        state = "not_reporting" if not reporting else "governed" if key in enforcing else "observed_only"
        out.append(
            {
                "device_id": key,
                "hostname": d.hostname,
                "os": d.os or "linux",
                "state": state,
                "with_ai": key in with_assets or key in talked,
                "sources_incomplete": incomplete.get(key, 0),
                "last_report_at": iso(reports.get(key)),
            }
        )
    out.sort(key=lambda h: ((h["hostname"] or "").lower(), h["device_id"]))
    return out


def _coverage(
    hosts: list[dict[str, Any]] | None,
    hosts_total: int,
    incomplete: dict[str, int] | None,
    browsers: dict[str, Any] | None,
) -> dict[str, int | None]:
    by_state = Counter(h["state"] for h in hosts or [])

    def measured(n: int) -> int | None:
        return n if hosts is not None else None

    return {
        "hosts_total": hosts_total,
        "hosts_with_ai": measured(sum(1 for h in hosts or [] if h["with_ai"])),
        "hosts_reporting": measured(by_state["governed"] + by_state["observed_only"]),
        "hosts_governed": measured(by_state["governed"]),
        "hosts_observed_only": measured(by_state["observed_only"]),
        "sources_incomplete": sum(incomplete.values()) if incomplete is not None else None,
        "browsers_uncovered": browsers["not_covered"] if browsers and browsers["inventory_available"] else None,
    }


def hosts_page(
    db: Session, tenant_id: uuid.UUID, days: int, state: str | None, limit: int, offset: int
) -> dict[str, Any]:
    """Os hosts por trás de ``coverage``; levanta ``ApiError`` 503 quando o data lake falha."""
    _check(days)
    devices, visible = _devices(db, tenant_id)
    assets, incomplete = _visible_assets(visible, tenant_id), _incomplete(visible, tenant_id)
    hosts = _hosts(db, tenant_id, days, devices, assets, incomplete)
    items = [h for h in hosts if state is None or h["state"] == state]
    return {
        "available": True,
        "total": len(items),
        "limit": limit,
        "offset": offset,
        "items": items[offset : offset + limit],
    }


# ----------------------------------------------------------------------------- pendências


def _pending(db: Session, tenant_id: uuid.UUID, lake: _Lake) -> dict[str, Any]:
    approvals = lake.read(lambda: ai_governance.pending_summary(db, tenant_id))
    contain = ai_containment.in_state(db, tenant_id, "awaiting_approval")
    responses = ai_response.open_orders(db, tenant_id)
    waiting: dict[str, tuple[int, datetime | None]] = {}
    for name, model in (("exceptions", ExecTrustException), ("proposals", ExecTrustProposal)):
        n, oldest = db.execute(
            select(func.count(), func.min(model.created_at)).where(
                model.tenant_id == tenant_id, model.status == "pending"
            )
        ).one()
        waiting[name] = (int(n), oldest)
    # abre antes as reavaliações das mudanças novas, como a lista faz
    supply = lake.read(lambda: ai_supply_chain.open_summary(db, tenant_id))
    ages = [
        *([datetime.fromisoformat(approvals[1])] if approvals and approvals[1] else []),
        *(o.created_at for o, _host in contain),
        *(o.created_at for o in responses),
        *(at for _n, at in waiting.values() if at is not None),
        *([supply[1]] if supply and supply[1] else []),
    ]
    return {
        "approvals": approvals[0] if approvals is not None else None,
        "containments_to_authorize": len(contain),
        "responses_open": len(responses),
        "exceptions": waiting["exceptions"][0],
        "profile_proposals": waiting["proposals"][0],
        "reassessments": supply[0] if supply is not None else None,
        "oldest_at": iso(min(_aware(a) for a in ages)) if ages else None,
    }


# ----------------------------------------------------------------------------- respostas


def _check(days: int) -> None:
    if days not in DAYS:
        raise ApiError(400, "invalid_request", "days must be 1, 7 or 30")


def overview(db: Session, tenant_id: uuid.UUID, days: int = 7) -> dict[str, Any]:
    """``GET /api/ai/overview``."""
    _check(days)
    lake = _Lake()
    now = utc_now()
    devices, visible = _devices(db, tenant_id)
    pending = _pending(db, tenant_id, lake)
    assets = lake.read(lambda: _visible_assets(visible, tenant_id))
    incomplete = lake.read(lambda: _incomplete(visible, tenant_id))
    agents = hosts = None
    if assets is not None:
        agents = lake.read(lambda: _agents(db, tenant_id, days, visible, assets))
    if assets is not None and incomplete is not None:
        hosts = lake.read(lambda: _hosts(db, tenant_id, days, devices, assets, incomplete))
    browsers = lake.read(lambda: browser_data.coverage(db, tenant_id))
    changes = lake.read(lambda: ai_inventory.changes_summary(db, tenant_id, days))
    counts = lake.read(lambda: conv.session_counts(tenant_id, conv.SessionFilter(days=days)))
    coverage = _coverage(hosts, len(devices), incomplete, browsers)
    parts = {
        "pending": {k: v for k, v in pending.items() if k != "oldest_at"},
        "agents": agents,
        "coverage": coverage,
        "changes": changes,
        "sessions": counts,
    }
    return {
        "available": any(p is not None for p in (agents, hosts, changes, counts)),
        "generated_at": iso(now),
        "window_days": days,
        "unavailable": [k for k, v in parts.items() if v is None or None in v.values()],
        "pending": pending,
        "agents": agents or {"total": None, "new": None, "by_risk": dict.fromkeys(RISKS), "items": []},
        "coverage": coverage,
        "changes": changes or {**dict.fromkeys(("added", "changed", "removed", "high_risk")), "series": []},
        "sessions": {k: counts[k] if counts else None for k in ("total", "sensitive", "destructive", "denied")},
    }


def dashboard(db: Session, tenant_id: uuid.UUID, days: int) -> dict[str, int] | None:
    """``ai`` do painel: as pendências que não podem esperar e os agentes de risco alto, com os números da visão geral;
    ``None`` quando não deu para medir todos."""
    lake = _Lake()
    approvals = lake.read(lambda: ai_governance.pending_summary(db, tenant_id))
    if approvals is None:
        return None
    visible = {
        str(i) for i in db.execute(select(Device.id).where(Device.tenant_id == tenant_id, Device.visible())).scalars()
    }
    agents = lake.read(lambda: _agents(db, tenant_id, days, visible, _visible_assets(visible, tenant_id)))
    if agents is None:
        return None
    return {
        "approvals": approvals[0],
        "containments_to_authorize": len(ai_containment.in_state(db, tenant_id, "awaiting_approval")),
        "agents_high_risk": agents["by_risk"]["high"],
    }
