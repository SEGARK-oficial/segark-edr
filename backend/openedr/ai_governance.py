"""Governança ativa de IA na plataforma (fase 3A): política v2, caixa de aprovações, trava da camada gateway,
registro das chamadas e cobertura.

Contrato do agente ``docs/contratos/governanca-ativa.md`` (segark-edr-agent, branch ``feat/governanca-ia-3a``). A parte
pura (esquema, decisor, vínculo, recibos) está em :mod:`openedr.ai_governance_policy`; aqui ficam o banco, o data lake
e as ações assinadas, no mesmo padrão da contenção (``ai_containment.py``): estado derivado das ações e das datas,
quatro olhos por :func:`openedr.api.security.require_independent_approver`, auditoria de cada passo.

* **Política** (§2, §13). Cada revisão salva passa pelo esquema estrito do agente; ``rev`` é única no cliente (o broker
  vincula a aprovação à revisão). :func:`delivery_view` diz, por host, o que ele receberia: a v2 a quem anuncia ``2``
  em ``appControlPolicyVersions``; a projeção v1 (sem ``governance``) e a governança **não aplicável neste host** aos
  demais. O compilador de políticas (``policy/compiler.py``, ``_app_control_ref``) põe o chunk ``app_control`` dessa
  versão no manifesto de quem anuncia o tipo, o assinador o valida com o parser do agente e assina; salvar uma revisão
  recompila o cliente. :func:`delivery_view` mostra também o estado real por host: o que está no manifesto, se foi
  assinado e se o agente já aplicou a revisão assinada (``revApplied``).
* **Aprovações** (§6). A caixa lista as chamadas retidas (``decision = ask`` com ``pending_id``) do registro
  ``ev_ai_tool_calls``. Aprovar monta o vínculo (§6.1) da própria linha da pendência e confere o ``binding_hash`` que o
  broker gravou; a regra (pela revisão da política) diz a validade e se pede quatro olhos. Com quatro olhos, o primeiro
  operador aprova e um segundo, independente, confirma; só então vai a ação ``CORE/AiToolApproval`` (uso único, o broker
  revalida tudo). A chamada que subiu a ``ask`` pelo risco (§15) usa a aprovação da governança. A ferramenta que mudou
  e a política recusa ou observa não deixa pendência: :func:`changed_tools` e :func:`approve_tool`. Recusar
  (``verdict: deny``) basta um operador. Nunca há argumento: só ``tool``, ``action``, ``arg_keys`` e ``arg_bytes``.
* **Trava** (§12, interface da 3C). Travar é imediato, um responder; liberar exige dois operadores. A trava não expira.
  O recibo (``applied``, ``probe``, chamadas em voo sem resultado) fica no resultado da ação. A trava de uma ordem
  central da resposta coordenada (``order_id`` ``rco-…``, fase 3C, ``openedr/ai_response.py``) leva os dois operadores
  da ordem e só é liberada por uma nova ordem autorizada (:func:`unlock_for_order`), nunca pelo pedido avulso.
  A trava automática (§15.4) é do próprio agente e acaba sozinha: a plataforma a lê do registro
  (:func:`auto_locks`) e, para soltá-la antes, usa o mesmo pedido de dois operadores (:func:`request_auto_unlock`).
* **Registro e cobertura** (§10, §11). As chamadas com decisão, razão, ``forward_state`` e ``result`` (inclusive
  ``unknown``); a cobertura por host (``mediated``/``unmediated``/``observed``, ``hook_managed``/``hook_absent``),
  nunca contada como bloqueio.

Data lake fora do ar: as leituras respondem ``available: false`` (nas rotas), nunca erro.
"""

import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from openedr import ai_governance_policy as gp
from openedr import ai_governance_risk as risk
from openedr import app_control_native, audit, terminal
from openedr.actions import ACTION_ENVELOPE_TTL, notify_signer, require_supported, validate_payload
from openedr.ai_inventory import _CONTROL, hostnames
from openedr.device_health import responder_check
from openedr.http import ApiError
from openedr.models import (
    TERMINAL_ACTION_STATES,
    Action,
    ActionEvent,
    ActionState,
    AiGatewayLock,
    AiGovernancePolicy,
    AiToolApproval,
    Device,
    DevicePolicy,
    DeviceState,
    PolicyChunk,
)
from openedr.policy.compiler import (
    announced_kinds,
    compile_tenant,
    conversation_policy_only,
    risk_announced,
)
from openedr.timeutil import iso, to_utc, utc_now

CALLS_FEED = "exec_ai_tool_calls"
_AGGREGATED = re.compile(r"agregado:([0-9]{1,9})")
COVERAGE_FEED = "inv_ai_governance_coverage"
CALLS_TABLE = "ev_ai_tool_calls"
SCAN_MAX = 20_000
PAGE_MAX = 500
NOTE_MIN = 4  # a justificativa de quem aprova uma chamada destrutiva
# A pendência vive no broker até o ``ttl_s`` da regra (até 3600 s); a caixa olha um pouco além.
PENDING_WINDOW = timedelta(seconds=gp.MAX_APPROVAL_TTL_S + gp.MAX_HOLD_S + 300)
COVERAGE_WINDOW_DAYS = 30
GOVERNANCE_ATTR = "aiGovernance"
LOCK_ATTR = "aiGatewayLock"
CHANNELS_ATTR = "aiGovernanceChannels"
VERSIONS_ATTR = "appControlPolicyVersions"
FOUR_EYES_UNKNOWN_RULE = True  # regra que a plataforma não conhece (outra revisão): pede quatro olhos
_PENDING = frozenset(
    {ActionState.REQUESTED.value, ActionState.QUEUED.value, ActionState.DELIVERED.value, ActionState.ACCEPTED.value}
)
_TERMINAL = frozenset(s.value for s in TERMINAL_ACTION_STATES)
_CALL_TEXT = (
    "consumer",
    "call_id",
    "channel",
    "client",
    "client_version",
    "session",
    "instance",
    "uid",
    "server",
    "server_version",
    "tool",
    "tool_identity",
    "action",
    "params_hash",
    "resource_hash",
    "decision",
    "effective",
    "reason",
    "rule_id",
    "policy_rev",
    "pending_id",
    "approval_id",
    "binding_hash",
    "forward_state",
    "result",
    "unknown_fields",
    "arg_keys",
    "changed_fields",
)
_CALL_COLUMNS = (*_CALL_TEXT, "seq", "at", "contingency", "arg_bytes", "latency_ms")
# ``invalidated`` não é uma chamada: a identidade da ferramenta mudou (``tool_identity_changed``) e o broker invalidou
# as aprovações e as pendências dela.
FORWARD_STATES = (
    "refused",
    "pending",
    "released",
    "forwarded",
    "completed",
    "failed",
    "unknown",
    "audited",
    "invalidated",
)
EFFECTIVE = ("allow", "audit", "ask", "deny", "would_ask", "would_deny", "invalidated")


# ----------------------------------------------------------------------------- capacidade


def _attr_int(device: Device, name: str) -> int:
    snap = device.status_snapshot or {}
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    try:
        return int(str(policy.get(name) or "0").strip())
    except ValueError:
        return 0


def announcement(device: Device) -> dict[str, Any]:
    """O que o agente anuncia em ``<policy>`` (§13)."""
    snap = device.status_snapshot or {}
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    channels = [c.strip() for c in str(policy.get(CHANNELS_ATTR) or "").split(",") if c.strip()]
    return {
        "app_control_versions": sorted(
            gp.announced_versions(policy.get(VERSIONS_ATTR)) & app_control_native.VERSIONS
            if app_control_native.announced(device)
            else gp.announced_versions(policy.get(VERSIONS_ATTR))
        ),
        "ai_governance": _attr_int(device, GOVERNANCE_ATTR),
        "channels": [c[:32] for c in channels if not _CONTROL.search(c)][:8],
        "gateway_lock": _attr_int(device, LOCK_ATTR),
        "risk": risk_announced(device),
    }


def capability(device: Device, kind: str) -> dict[str, Any]:
    """Se a console pode oferecer ``AiToolApproval`` (``kind = approval``) ou ``AiGatewayLock`` (``lock``) aqui."""

    def no(code: str, text: str) -> dict[str, Any]:
        return {"supported": False, "code": code, "text": text}

    if (device.os or "linux") != "linux":
        return no(
            "unsupported_os",
            "Os ganchos, o gateway e a trava de IA só existem no agente Linux nesta versão. No Windows a plataforma "
            "observa as conversas e o inventário e, se o agente anunciar, contém a instância.",
        )
    if device.state != DeviceState.ACTIVE.value:
        return no("inactive", "O dispositivo não está ativo.")
    attr, label = (GOVERNANCE_ATTR, "aprovações de chamadas") if kind == "approval" else (LOCK_ATTR, "a trava")
    if _attr_int(device, attr) < 1:
        return no(
            "agent_too_old",
            f"O agente deste host não anuncia {label} da governança de IA ({attr}). Atualize o agente.",
        )
    if responder_check(device).state == "bad":
        return no("agent_unavailable", "O agente deste host está indisponível: a ação falharia.")
    return {"supported": True, "code": None, "text": None}


def require_capability(device: Device, kind: str) -> None:
    cap = capability(device, kind)
    if not cap["supported"]:
        prefix = "ai_approval" if kind == "approval" else "ai_lock"
        raise ApiError(409, f"{prefix}_{cap['code']}", cap["text"])


# ----------------------------------------------------------------------------- política


def current_policy(db: Session, tenant_id: uuid.UUID) -> AiGovernancePolicy | None:
    return (
        db.execute(
            select(AiGovernancePolicy)
            .where(AiGovernancePolicy.tenant_id == tenant_id)
            .order_by(AiGovernancePolicy.created_at.desc(), AiGovernancePolicy.id.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )


def policy_by_rev(db: Session, tenant_id: uuid.UUID, rev: str | None) -> gp.Policy | None:
    if not rev:
        return None
    row = db.execute(
        select(AiGovernancePolicy).where(AiGovernancePolicy.tenant_id == tenant_id, AiGovernancePolicy.rev == rev)
    ).scalar_one_or_none()
    if row is None:
        return None
    try:
        return gp.validate(row.document)
    except gp.PolicyError:
        return None


def check_document(document: Any) -> gp.Policy:
    try:
        return gp.validate(document)
    except gp.PolicyError as exc:
        raise ApiError(422, "invalid_policy", f"{exc.path}: {exc.message}") from exc


def save_policy(
    db: Session, principal: Any, document: dict[str, Any], comment: str | None, ip: str | None
) -> AiGovernancePolicy:
    from openedr import exec_trust

    policy = check_document(document)
    # Exceções temporárias (fase 4B): só as aprovadas por outra pessoa, como foram aprovadas.
    exec_trust.check_document_exceptions(db, principal.tenant_id, policy)
    exists = db.execute(
        select(AiGovernancePolicy.id).where(
            AiGovernancePolicy.tenant_id == principal.tenant_id, AiGovernancePolicy.rev == policy.rev
        )
    ).first()
    if exists is not None:
        raise ApiError(
            409,
            "rev_exists",
            "this rev was already saved: every change needs a new rev (approvals are bound to it)",
        )
    row = AiGovernancePolicy(
        tenant_id=principal.tenant_id,
        rev=policy.rev,
        document=document,
        comment=(comment or "").strip()[:500] or None,
        created_by=principal.user.id,
    )
    db.add(row)
    db.flush()
    # A nova revisão vai aos hosts: o manifesto de cada dispositivo que anuncia o chunk muda e volta ao assinador.
    queued = compile_tenant(db, principal.tenant_id)
    audit.record(
        db,
        action="ai_governance.policy_save",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_governance_policy",
        target_id=str(row.id),
        ip=ip,
        detail={
            "rev": policy.rev,
            "version": policy.version,
            "mode": (policy.governance or {}).get("mode"),
            "rules": len((policy.governance or {}).get("rules", [])),
            "exec_trust_profile": (policy.exec_trust or {}).get("profile"),
            "exceptions": len((policy.exec_trust or {}).get("exceptions", [])),
            "manifests_queued": queued,
        },
    )
    return row


def policy_view(row: AiGovernancePolicy | None, names: dict[str, str], now: int | None = None) -> dict[str, Any] | None:
    if row is None:
        return None
    now = now if now is not None else int(utc_now().timestamp())
    try:
        policy = gp.validate(row.document)
    except gp.PolicyError:  # salva por uma versão anterior do esquema: mostra, não decide
        policy = None
    gov = policy.governance if policy else None
    return {
        "id": str(row.id),
        "rev": row.rev,
        "version": policy.version if policy else None,
        "valid": policy is not None,
        "document": row.document,
        "comment": row.comment,
        "created_at": iso(row.created_at),
        "created_by": {"id": str(row.created_by), "name": names.get(str(row.created_by))} if row.created_by else None,
        "governance": None
        if gov is None
        else {
            "mode": gov["mode"],
            "unknown": gov["unknown"],
            "contingency": gov["contingency"],
            "hold_s": gov["hold_s"],
            "approval": gov["approval"],
            "servers": len(gov["servers"]),
            "tools": len(gov["tools"]),
            "rules": gp.rules_view(policy, now) if policy else [],
        },
        "exec_trust": gp.exec_trust_view(policy, now) if policy else None,
    }


# Estado da entrega por host (``delivery_view``), do mais urgente ao esperado.
DELIVERY_STATES = (
    "failed",  # o assinador recusou o manifesto (``error``)
    "not_announced",  # o agente não conhece o chunk app_control: nada vai
    "outdated",  # o manifesto ainda leva outra revisão (recompilação pendente)
    "signing",  # no manifesto, esperando o assinador
    "waiting_agent",  # assinado, o agente ainda não aplicou a revisão assinada
    "applied",  # o agente aplicou a revisão assinada que leva este chunk
    "no_policy",  # nada salvo ainda
)


def _delivery(document: dict[str, Any], device: Device) -> dict[str, Any]:
    ann = announcement(device)
    out = gp.delivery_for(document, frozenset(ann["app_control_versions"]), ann["risk"])
    if app_control_native.announced(device) and out["governance"] == "applies":
        # o Windows recebe a v2 inteira e impõe a parte de aplicativos: gancho, gateway e broker só existem no Linux
        out["governance"] = "not_applicable"
    return out


def _chunk_document(db: Session, sha256: str | None) -> dict[str, Any] | None:
    if not sha256:
        return None
    row = db.get(PolicyChunk, sha256)
    return None if row is None else _chunk_json(row)


def _chunk_json(row: PolicyChunk) -> dict[str, Any] | None:
    if row.kind != "app_control":
        return None
    try:
        doc = json.loads(bytes(row.content))
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _delivery_state(
    document: dict[str, Any] | None,
    delivery: dict[str, Any] | None,
    device: Device,
    manifest: DevicePolicy | None,
    sent: dict[str, Any] | None,
) -> str:
    """O estado real da entrega da política vigente a um host (:data:`DELIVERY_STATES`)."""
    if document is None:
        return "no_policy"
    if delivery is None or delivery["version"] is None or "app_control" not in announced_kinds(device):
        return "not_announced"
    if manifest is not None and manifest.status == "failed":
        return "failed"
    # uma v1 vira v2 para levar a captura das conversas ao Windows (``compiler._with_capture``)
    versions = {delivery["version"], 2} if app_control_native.announced(device) else {delivery["version"]}
    if sent is None or sent.get("rev") != document.get("rev") or sent.get("v") not in versions:
        return "outdated"
    if manifest is None or manifest.status != "signed":
        return "signing"
    return "applied" if _applied_rev(device) == manifest.rev else "waiting_agent"


def _applied_rev(device: Device) -> str | None:
    return str(((device.status_snapshot or {}).get("policy") or {}).get("revApplied") or "") or None


def _app_control_sha(manifest: DevicePolicy | None) -> str | None:
    chunks = (manifest.chunks if manifest else []) or []
    return next((c.get("sha256") for c in chunks if c.get("kind") == "app_control"), None)


def enforcing_hosts(db: Session, tenant_id: uuid.UUID, devices: list[Any]) -> set[str]:
    """Os hosts onde a política de ferramentas vigente impõe agora: ela está em ``enforce``, o agente anuncia a
    governança ativa e já aplicou a revisão assinada, e ao menos um cliente dele passa pelo gancho gerenciado ou pelo
    gateway. ``devices`` são os da organização; duas consultas ao Postgres e uma ao data lake, qualquer que seja o
    parque. Levanta ``ApiError`` 503 quando o data lake falha."""
    row = current_policy(db, tenant_id)
    document = row.document if row else None
    governance = (document or {}).get("governance")
    if not isinstance(governance, dict) or governance.get("mode") != "enforce":
        return set()
    candidates = {}
    for d in devices:
        if _attr_int(d, GOVERNANCE_ATTR) >= 1:
            delivery = _delivery(document, d)
            if delivery["governance"] == "applies":
                candidates[d.id] = (d, delivery)
    if not candidates:
        return set()
    manifests = {
        m.device_id: m
        for m in db.execute(
            select(DevicePolicy)
            .join(Device, Device.id == DevicePolicy.device_id)
            .where(Device.tenant_id == tenant_id, Device.visible())
            .options(load_only(DevicePolicy.device_id, DevicePolicy.status, DevicePolicy.rev, DevicePolicy.chunks))
        ).scalars()
        if m.device_id in candidates
    }
    shas = {sha for m in manifests.values() if (sha := _app_control_sha(m))}
    sent = {
        c.sha256: _chunk_json(c) for c in db.execute(select(PolicyChunk).where(PolicyChunk.sha256.in_(shas))).scalars()
    }
    applied = {
        str(key)
        for key, (d, delivery) in candidates.items()
        if _delivery_state(document, delivery, d, m := manifests.get(key), sent.get(_app_control_sha(m) or ""))
        == "applied"
    }
    return applied & _routed_hosts(str(tenant_id)) if applied else set()


def _routed_hosts(tenant: str) -> set[str]:
    """Os hosts com ao menos uma rota governada agora (a dobra de :func:`coverage`, feita no ClickHouse)."""
    from openedr.search import Query, clickhouse_db

    q = Query(tenant)
    q.where += [
        f"feed = '{COVERAGE_FEED}'",
        f"observed_at >= {q.bind(utc_now() - timedelta(days=COVERAGE_WINDOW_DAYS), 'DateTime')}",
        # o contorno tem a chave da rota do cliente: na dobra, a esconderia
        f"columns['route'] NOT IN {q.bind(list(BYPASS_ROUTES), 'Array(String)')}",
    ]
    keys = ", ".join(f"columns['{c}']" for c in ("kind", "client", "name", "scope", "config_path", "uid"))
    sql = (
        "SELECT DISTINCT device_id FROM (SELECT device_id, op, route, at, "  # noqa: S608
        "max(snap) OVER (PARTITION BY device_id) AS last_snap FROM (SELECT device_id, "
        "argMax(columns['_op'], (observed_at, event_id)) AS op, "
        "argMax(columns['route'], (observed_at, event_id)) AS route, max(observed_at) AS at, "
        "maxIf(observed_at, columns['_op'] = 'snapshot') AS snap "
        f"FROM {clickhouse_db()}.events WHERE {' AND '.join(q.where)} GROUP BY device_id, {keys})) "
        "WHERE op != 'removed' AND at >= last_snap AND route IN ('mediated', 'hook_managed')"
    )
    return {str(r[0]) for r in _lake(tenant, sql, q.params)}


def delivery_view(db: Session, tenant_id: uuid.UUID, document: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Por host: o que anuncia, o que deveria receber desta política (v2, projeção v1 ou nada) e o estado real da
    entrega (``state``, :data:`DELIVERY_STATES`): o chunk ``app_control`` que está no manifesto do dispositivo (versão e
    revisão), se o manifesto foi assinado e se o agente já aplicou a revisão assinada."""
    rows = (
        db.execute(
            select(Device)
            .where(Device.tenant_id == tenant_id, Device.visible())
            .order_by(Device.hostname)
            .limit(PAGE_MAX)
        )
        .scalars()
        .all()
    )
    manifests = {
        m.device_id: m
        for m in db.execute(select(DevicePolicy).where(DevicePolicy.device_id.in_([d.id for d in rows])))
        .scalars()
        .all()
    }
    chunks: dict[str, dict[str, Any] | None] = {}
    out = []
    for device in rows:
        ann = announcement(device)
        delivery = _delivery(document, device) if document else None
        kind_announced = "app_control" in announced_kinds(device)
        manifest = manifests.get(device.id)
        sha = _app_control_sha(manifest)
        if sha not in chunks:
            chunks[sha] = _chunk_document(db, sha)
        sent = chunks[sha]
        applied_rev = _applied_rev(device)
        state = _delivery_state(document, delivery, device, manifest, sent)
        out.append(
            {
                "device_id": str(device.id),
                "hostname": device.hostname,
                "os": device.os or "linux",
                "announcement": ann,
                "chunk_announced": kind_announced,
                "delivers": None if delivery is None or not kind_announced else delivery["version"],
                # o agente que só lê a captura das conversas (C1): recebe o chunk, e nada nele impõe
                "conversation_only": conversation_policy_only(device),
                "governance": None if delivery is None else delivery["governance"],
                "exec_trust": None if delivery is None else delivery["exec_trust"],
                # prevenção com risco (§15): ``not_applicable`` = a política a tem e este agente não a conhece
                "risk": None if delivery is None else delivery["risk"],
                "dropped_rules": [] if delivery is None else delivery["dropped_rules"],
                "app_control_native": app_control_native.report(device),
                "state": state,
                "sent": None if sent is None else {"version": sent.get("v"), "rev": sent.get("rev"), "sha256": sha},
                "manifest": None
                if manifest is None
                else {
                    "status": manifest.status,
                    "rev": manifest.rev,
                    "signed_at": iso(manifest.signed_at),
                    "error": (manifest.error or "")[:300] or None,
                },
                "applied_rev": applied_rev,
            }
        )
    return out


def simulate(
    policy: gp.Policy | None,
    call: dict[str, Any],
    locks: list[dict[str, Any]],
    now: int,
    exposure: risk.Exposure | None = None,
) -> dict[str, Any]:
    """Uma chamada fictícia pelo mesmo decisor do broker: decisão, regra, razão e o resumo normalizado. ``exposure`` é o
    risco suposto (§15): no host, quem sabe da janela de injeção e da ferramenta alterada é o broker. ``auto_lock``
    diz o que a trava automática faria; quando ela travaria, a decisão devolvida já é a da trava, como no broker."""
    tc = gp.ToolCall(
        channel=call["channel"],
        client=call["client"],
        # como o gateway: um servidor MCP não toma o nome reservado das ferramentas nativas
        server=gp.mcp_server_name(call["server"]) if call["channel"] == "mcp_gateway" else call["server"],
        tool=call["tool"],
        args=call.get("args") if call.get("args") is not None else {},
        session=call.get("session"),
        instance=call.get("instance"),
        server_version=call.get("server_version"),
        tool_identity=call.get("tool_identity"),
        read_only_hint=call.get("read_only_hint"),
        destructive_hint=call.get("destructive_hint"),
    )
    lock_objs = [gp.Lock(lock_id=x["lock_id"], scope=x["scope"], target=x.get("target")) for x in locks]
    v, cause = gp.decide_at_risk(policy, tc, now, lock_objs, exposure or risk.Exposure())
    auto = None
    if cause is not None and policy and policy.governance:
        ttl = policy.governance["risk"]["auto_lock"]["ttl_s"]
        locks_now = policy.governance["mode"] == policy.governance["risk"]["auto_lock"]["mode"] == "enforce"
        auto = {"locks": locks_now, "cause": cause, "ttl_s": ttl}
        if locks_now:
            v = gp.decide(policy, tc, now, [gp.Lock(lock_id="auto-simulada", scope="host", expires_at=now + ttl)])
    n = v.get("normalized") or None
    rule = None
    if v["rule_id"] and policy and policy.governance:
        rule = next((r for r in gp.rules_view(policy, now) if r["id"] == v["rule_id"]), None)
    return {
        "decision": v["decision"],
        "effective": v["effective"],
        "reason": v["reason"],
        "rule_id": v["rule_id"],
        "rule": rule,
        "lock_id": v["lock_id"],
        "unknown_fields": v["unknown_fields"],
        "approval": v["approval"],
        "policy_rev": v["policy_rev"],
        "forwards": v["forwards"],
        "auto_lock": auto,
        # o resumo redigido, como o broker grava: nunca os argumentos
        "normalized": None
        if n is None
        else {
            "action": n["action"],
            "params_hash": n["params_hash"],
            "resource_hash": n["resource_hash"],
            "arg_keys": n["arg_keys"],
            "arg_bytes": n["arg_bytes"],
        },
    }


# ----------------------------------------------------------------------------- registro das chamadas (data lake)


def _lake(tenant_id: str, sql: str, params: dict[str, Any]) -> Any:
    from openedr import clickhouse

    return clickhouse.tenant_query(tenant_id, sql, params).result_rows


def _clean(value: Any, limit: int = 128) -> str:
    text = value if isinstance(value, str) else ""
    return "" if _CONTROL.search(text) else text[:limit]


def _names(value: str, limit: int) -> list[str]:
    """``arg_keys``/``unknown_fields``: o agente manda um vetor JSON de nomes (``["file_path"]``); aceita também a
    lista separada por vírgula. Só nomes curtos e sem controle (nunca valores)."""
    items: Any = None
    if value.startswith("["):
        try:
            items = json.loads(value)
        except ValueError:
            items = None
    if not isinstance(items, list):
        items = value.split(",")
    return [i for i in items if isinstance(i, str) and i and len(i) <= 64 and not _CONTROL.search(i)][:limit]


def _epoch(value: int, fallback: datetime) -> datetime:
    """``at`` do broker (segundos Unix; milissegundos também são aceitos)."""
    if value <= 0:
        return fallback
    seconds = value / 1000 if value > 10**12 else value
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return fallback


def _call_row(device: str, observed_at: datetime, values: tuple[Any, ...]) -> dict[str, Any]:
    row = dict(zip(_CALL_COLUMNS, values, strict=True))
    out: dict[str, Any] = {
        k: _clean(row[k], 1024 if k in ("unknown_fields", "arg_keys", "changed_fields") else 128) for k in _CALL_TEXT
    }
    out["device_id"] = device
    out["seq"] = int(row["seq"] or 0)
    observed = observed_at.replace(tzinfo=UTC) if observed_at.tzinfo is None else observed_at
    out["at"] = iso(_epoch(int(row["at"] or 0), observed))
    out["contingency"] = bool(row["contingency"])
    # o broker saturado junta chamadas iguais numa linha de contingência (governanca-ativa.md do agente, §12)
    many = _AGGREGATED.fullmatch(out["result"]) if out["contingency"] else None
    out["represents"] = max(1, int(many[1])) if many else 1
    # trava automática (§15.4): o texto cru, antes do corte; malformado é só um ``result`` qualquer
    out["auto_lock"] = risk.result_of(row["result"])
    out["arg_bytes"] = int(row["arg_bytes"] or 0)
    out["latency_ms"] = int(row["latency_ms"] or 0)
    out["arg_keys"] = _names(out["arg_keys"], gp.MAX_ARG_KEYS)
    out["unknown_fields"] = _names(out["unknown_fields"], 16)
    out["changed_fields"] = _names(out["changed_fields"], 8)  # fase 5: só em ``invalidated``
    if out["forward_state"] not in FORWARD_STATES:
        out["forward_state"] = out["forward_state"][:16]
    return out


def _call_rows(tenant_id: str, where: list[str], params: dict[str, Any], limit: int) -> list[dict[str, Any]]:
    from openedr.search import clickhouse_db

    cols = ", ".join(_CALL_COLUMNS)
    sql = (
        f"SELECT device_id, observed_at, {cols} FROM {clickhouse_db()}.{CALLS_TABLE} FINAL "  # noqa: S608
        f"WHERE {' AND '.join(where)} ORDER BY observed_at DESC, seq DESC LIMIT {int(limit)}"
    )
    return [_call_row(r[0], r[1], tuple(r[2:])) for r in _lake(tenant_id, sql, params)]


def calls(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    days: int = 7,
    device_id: str | None = None,
    effective: str | None = None,
    reason: str | None = None,
    forward_state: str | None = None,
    channel: str | None = None,
    tool: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """As chamadas (o último estado de cada ``call_id``), mais novas primeiro, com o histórico dos estados."""
    from openedr.search import Query

    q = Query(str(tenant_id))
    q.where.append(f"observed_at >= {q.bind(utc_now() - timedelta(days=days), 'DateTime')}")
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    if channel:
        q.where.append(f"channel = {q.bind(channel, 'String')}")
    if tool:
        q.where.append(f"tool = {q.bind(tool, 'String')}")
    rows = _call_rows(str(tenant_id), q.where, q.params, SCAN_MAX)
    # a mesma call_id volta a cada passo (forwarded, depois completed, failed ou unknown): vale a de maior seq
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows:
        grouped.setdefault((r["device_id"], r["call_id"] or f"seq:{r['seq']}"), []).append(r)
    items = []
    for group in grouped.values():
        group.sort(key=lambda r: r["seq"])
        items.append({**group[-1], "states": [r["forward_state"] for r in group][-8:]})
    items.sort(key=lambda i: (i["at"], i["seq"]), reverse=True)
    counts: dict[str, dict[str, int]] = {"effective": {}, "forward_state": {}, "reason": {}}
    represented: dict[str, int] = {}
    for item in items:
        represented[item["effective"]] = represented.get(item["effective"], 0) + item["represents"]
        for k in counts:
            counts[k][item[k]] = counts[k].get(item[k], 0) + 1
    if effective:
        items = [i for i in items if i["effective"] == effective]
    if reason:
        items = [i for i in items if i["reason"] == reason]
    if forward_state:
        items = [i for i in items if i["forward_state"] == forward_state]
    names = hostnames(db, tenant_id, {i["device_id"] for i in items})
    page = items[offset : offset + limit]
    for i in page:
        i["hostname"] = names.get(i["device_id"])
    return {
        "available": True,
        "items": page,
        "total": len(items),
        "counts": counts,
        # ``counts`` são linhas (o que a lista abre); aqui, chamadas: uma linha agregada vale por várias
        "calls_by_effective": represented,
        "truncated": len(rows) >= SCAN_MAX,
        "days": days,
        "limit": limit,
        "offset": offset,
    }


def _pending_rows(tenant_id: uuid.UUID, device_id: str | None, pending_id: str | None) -> list[dict[str, Any]]:
    from openedr.search import Query

    q = Query(str(tenant_id))
    q.where += [
        f"observed_at >= {q.bind(utc_now() - PENDING_WINDOW, 'DateTime')}",
        "(pending_id != '' OR approval_id != '' OR forward_state = 'invalidated')",
    ]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    if pending_id:
        # e as invalidações (sem pending_id) que podem tê-la derrubado
        q.where.append(f"(pending_id = {q.bind(pending_id, 'String')} OR forward_state = 'invalidated')")
    return _call_rows(str(tenant_id), q.where, q.params, SCAN_MAX)


def _pendings(rows: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Por (host, pendência): a primeira linha ``ask`` (o vínculo e o início) e o que veio depois."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    consumed: dict[tuple[str, str], dict[str, Any]] = {}
    # identidade da ferramenta mudou: o broker invalidou as pendências dela (seq do registro do host, monotônico)
    invalidated: dict[tuple[str, str, str], int] = {}
    for r in rows:
        if r["forward_state"] == "invalidated":
            key3 = (r["device_id"], r["server"], r["tool"])
            invalidated[key3] = max(invalidated.get(key3, 0), r["seq"])
    for r in reversed(rows):  # mais antigas primeiro
        if r["forward_state"] == "invalidated":
            continue
        if r["approval_id"]:
            consumed.setdefault((r["device_id"], r["approval_id"]), r)
        if not r["pending_id"] or r["decision"] != "ask":
            continue
        key = (r["device_id"], r["pending_id"])
        if key not in out:
            out[key] = {"first": r, "last": r}
        else:
            out[key]["last"] = r
    for p in out.values():
        p["consumed_by"] = consumed
        first = p["first"]
        p["invalidated"] = invalidated.get((first["device_id"], first["server"], first["tool"]), -1) > first["seq"]
    return out


def binding_from_row(tenant_id: uuid.UUID, row: dict[str, Any]) -> dict[str, Any]:
    """O vínculo (§6.1) da pendência, montado da própria linha do registro: desconhecido (vazio) = ``null``."""

    def v(key: str) -> str | None:
        return row.get(key) or None

    return {
        "org": str(tenant_id),
        "device": row["device_id"],
        "instance": v("instance"),
        "session": v("session"),
        "channel": v("channel"),
        "client": v("client"),
        "server": v("server"),
        "serverVersion": v("server_version"),
        "tool": v("tool"),
        "toolIdentity": v("tool_identity"),
        "paramsHash": v("params_hash"),
        "target": v("resource_hash"),
        "policyRev": v("policy_rev"),
        "ruleId": v("rule_id"),
    }


def _requirements(
    db: Session, tenant_id: uuid.UUID, row: dict[str, Any], policies: dict[str, gp.Policy | None] | None = None
) -> dict[str, Any]:
    """Validade e quatro olhos da regra que reteve a chamada, pela revisão da política que o broker usou.
    ``policies`` guarda as revisões já lidas: uma lista de pendências lê cada uma uma vez."""
    rev = row.get("policy_rev") or ""
    policies = {} if policies is None else policies
    if rev not in policies:
        policies[rev] = policy_by_rev(db, tenant_id, rev)
    policy = policies[rev]
    req = gp.rule_approval(policy, row.get("rule_id") or None) if policy else None
    if req is None:
        return {
            "ttl_s": gp.DEFAULT_APPROVAL_TTL_S,
            "four_eyes": FOUR_EYES_UNKNOWN_RULE,
            "rule_known": False,
            "note": "Revisão ou regra desconhecida na plataforma: a aprovação pede dois operadores.",
        }
    return {**req, "rule_known": True, "note": None}


def _summary(row: dict[str, Any]) -> dict[str, Any]:
    """O resumo redigido mostrado ao aprovador (nunca argumentos)."""
    return {
        "tool": row["tool"],
        "server": row["server"],
        "server_version": row["server_version"] or None,
        "client": row["client"],
        "channel": row["channel"],
        "action": row["action"],
        "arg_keys": row["arg_keys"],
        "arg_bytes": row["arg_bytes"],
        "rule_id": row["rule_id"] or None,
        "policy_rev": row["policy_rev"] or None,
        "params_hash": row["params_hash"] or None,
        "instance": row["instance"] or None,
        "session": row["session"] or None,
        "unknown_fields": row["unknown_fields"],
        "at": row["at"],
    }


def _pending_at(row: dict[str, Any]) -> datetime:
    return to_utc(datetime.fromisoformat(row["at"].replace("Z", "+00:00")))


# ----------------------------------------------------------------------------- aprovações


def _load(db: Session, action_id: uuid.UUID | None) -> Action | None:
    return db.get(Action, action_id) if action_id else None


def _receipt(action: Action | None) -> dict[str, Any] | None:
    r = (action.result or {}).get("ai_governance") if action is not None else None
    return r if isinstance(r, dict) else None


def approval_state(
    approval: AiToolApproval, action: Action | None, consumed: dict[str, Any] | None, now: datetime | None = None
) -> str:
    """O estado da decisão, das ações, das datas e do registro de chamadas."""
    now = now or utc_now()
    if approval.invalidated_at is not None and consumed is None:
        return "invalidated"  # fase 5: a ferramenta ou o servidor mudou (ai_supply_chain)
    if action is None:
        if to_utc(approval.pending_expires_at) <= now:
            return "expired"
        return "awaiting_second"
    if action.state in _PENDING:
        return "sending"
    receipt = _receipt(action)
    if action.state == ActionState.SUCCEEDED.value:
        if receipt is not None and receipt.get("accepted") is False:
            return "refused_by_host"
        if approval.verdict == "deny":
            return "denied"
        if consumed is not None:
            return "consumed"
        if approval.expires_at is not None and to_utc(approval.expires_at) <= now:
            return "expired"
        return "stored"
    if action.state == ActionState.EXPIRED.value and action.delivered_at is None:
        return "not_delivered"
    return "failed"


def _who(names: dict[str, str], user_id: uuid.UUID | None) -> dict[str, Any] | None:
    return {"id": str(user_id), "name": names.get(str(user_id))} if user_id else None


def _action_brief(action: Action | None) -> dict[str, Any] | None:
    if action is None:
        return None
    r = action.result or {}
    return {
        "id": str(action.id),
        "state": action.state,
        "created_at": iso(action.created_at),
        "delivered_at": iso(action.delivered_at) if action.delivered_at else None,
        "completed_at": iso(action.completed_at) if action.completed_at else None,
        "error": (r.get("message") or r.get("reason") or None) if action.state not in _PENDING else None,
        "receipt": _receipt(action),
    }


def approval_view(
    db: Session,
    approval: AiToolApproval,
    names: dict[str, str],
    me: uuid.UUID | None,
    consumed: dict[str, Any] | None = None,
) -> dict[str, Any]:
    action = _load(db, approval.action_id)
    state = approval_state(approval, action, consumed)
    return {
        "id": str(approval.id),
        "approval_id": approval.approval_id,
        "pending_id": approval.pending_id,
        "device_id": str(approval.device_id),
        "verdict": approval.verdict,
        "state": state,
        "four_eyes": approval.four_eyes,
        "ttl_s": approval.ttl_s,
        "binding": approval.binding,
        "binding_hash": approval.binding_hash,
        "summary": approval.summary,
        "note": approval.note,
        "first": {"by": _who(names, approval.first_by), "at": iso(approval.first_at)},
        "second": {"by": _who(names, approval.second_by), "at": iso(approval.second_at)}
        if approval.second_by
        else None,
        "expires_at": iso(approval.expires_at) if approval.expires_at else None,
        "pending_expires_at": iso(approval.pending_expires_at),
        "action": _action_brief(action),
        "consumed_call": consumed,
        "invalidated": {
            "at": iso(approval.invalidated_at),
            "reason": approval.invalidated_reason,
            "assessment_id": str(approval.invalidated_by) if approval.invalidated_by else None,
        }
        if approval.invalidated_at
        else None,
        "can_confirm": state == "awaiting_second" and me is not None and me != approval.first_by,
        "is_first": me is not None and me == approval.first_by,
    }


def _audit(db: Session, principal: Any, ip: str | None, what: str, target_type: str, target_id: str, **detail: Any):
    audit.record(
        db,
        action=f"ai_governance.{what}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type=target_type,
        target_id=target_id,
        ip=ip,
        detail=detail,
    )


def _queue(
    db: Session,
    device: Device,
    principal: Any,
    kind: str,
    raw: dict[str, Any],
    *,
    requested_by: uuid.UUID | None,
    approved_by: uuid.UUID | None,
    reason: str,
    ttl: timedelta = ACTION_ENVELOPE_TTL,
    detail: dict[str, Any] | None = None,
) -> Action:
    require_supported(device.os, "CORE", kind, (device.status_snapshot or {}).get("capabilities") or {})
    payload, _role, _approval = validate_payload("CORE", kind, raw, internal=True)
    now = utc_now()
    action = Action(
        tenant_id=device.tenant_id,
        device_id=device.id,
        app_id="CORE",
        kind=kind,
        payload=payload,
        reason=reason[:500],
        requested_by=requested_by,
        approved_by=approved_by,
        approved_at=now if approved_by else None,
        state=ActionState.QUEUED.value,
        expires_at=now + min(ttl, ACTION_ENVELOPE_TTL),
    )
    db.add(action)
    db.flush()
    db.add(
        ActionEvent(
            action_id=action.id,
            tenant_id=action.tenant_id,
            from_state=None,
            to_state=action.state,
            actor=principal.actor,
            detail={"reason": action.reason, **(detail or {})},
        )
    )
    notify_signer(db)
    return action


def _waiting(db: Session, tenant_id: uuid.UUID, device_id: str | None = None) -> list[dict[str, Any]]:
    """As chamadas retidas que ainda esperam decisão (e as que esperam o segundo operador), mais novas primeiro, só
    dos hosts visíveis da organização: o universo da lista e da contagem da visão geral."""
    pendings = _pendings(_pending_rows(tenant_id, device_id, None))
    if not pendings:
        return []
    now = utc_now()
    known = {
        (str(a.device_id), a.pending_id): a
        for a in db.execute(
            select(AiToolApproval).where(
                AiToolApproval.tenant_id == tenant_id,
                AiToolApproval.created_at >= now - PENDING_WINDOW - timedelta(hours=1),
            )
        )
        .scalars()
        .all()
    }
    hosts = hostnames(db, tenant_id, {device for device, _ in pendings})
    policies: dict[str, gp.Policy | None] = {}
    items = []
    for (device, pending_id), p in pendings.items():
        if p["invalidated"] or device not in hosts:
            continue  # a identidade da ferramenta mudou (o broker já não aceita aprovação) ou o host foi excluído
        decided = known.get((device, pending_id))
        if decided is not None and decided.action_id is not None:
            continue  # já decidida: aparece no histórico
        req = _requirements(db, tenant_id, p["first"], policies)
        expires = _pending_at(p["first"]) + timedelta(seconds=req["ttl_s"])
        if expires <= now:
            continue
        items.append(
            {
                "device": device,
                "hostname": hosts[device],
                "pending_id": pending_id,
                "first": p["first"],
                "last": p["last"],
                "requirements": req,
                "expires": expires,
                "decided": decided,
            }
        )
    items.sort(key=lambda x: x["first"]["at"], reverse=True)
    return items


def pending_summary(db: Session, tenant_id: uuid.UUID) -> tuple[int, str | None]:
    """Quantas chamadas esperam decisão (o ``total`` de :func:`inbox`) e desde quando a mais antiga."""
    items = _waiting(db, tenant_id)
    return len(items), min((i["first"]["at"] for i in items), default=None)


def _conversations(tenant_id: uuid.UUID, items: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]] | None:
    """A conversa de cada chamada retida, por ``governance_call_id`` no mesmo host, em duas consultas para a lista
    inteira; ``None`` = o armazenamento das conversas não respondeu. Só chaves e a existência do texto."""
    from openedr import ai_conversations as conv

    wanted = {(i["device"], i["first"]["call_id"]) for i in items if i["first"]["call_id"]}
    if not wanted:
        return {}
    tenant, table = str(tenant_id), conv._table()
    params: dict[str, Any] = {
        "t": tenant,
        "d": sorted({d for d, _ in wanted}),
        "c": sorted({c for _, c in wanted}),
        "since": utc_now() - PENDING_WINDOW - timedelta(hours=1),
    }
    # a sessão do cliente antes da sessão própria do gateway; o pedido antes do resultado
    sql = (
        f"SELECT device_id, governance_call_id, session_key, event_id FROM {table} FINAL "  # noqa: S608
        "WHERE tenant_id = {t:String} AND device_id IN {d:Array(String)} AND governance_call_id IN {c:Array(String)} "
        "AND observed_at >= {since:DateTime64(3)} ORDER BY source = 'gateway', role != 'tool_call', observed_at, "
        "event_id LIMIT 1 BY device_id, governance_call_id"
    )
    # o texto é a coluna pesada: a existência dele só é lida nos eventos achados, pela chave da tabela
    has_sql = (
        f"SELECT event_id FROM {table} FINAL WHERE tenant_id = {{t:String}} "  # noqa: S608
        "AND session_key IN {k:Array(String)} AND toString(event_id) IN {e:Array(String)} AND notEmpty(content)"
    )
    try:
        found = [
            ((str(d), str(c)), str(k), conv.event_ref(e))
            for d, c, k, e in conv._q(tenant, sql, params)
            if (str(d), str(c)) in wanted
        ]
        if not found:
            return {}
        keys = {"t": tenant, "k": sorted({k for _, k, _ in found}), "e": sorted({e for _, _, e in found})}
        with_text = {conv.event_ref(e) for (e,) in conv._q(tenant, has_sql, keys)}
    except ApiError as exc:
        if exc.status != 503:
            raise
        return None
    return {key: {"session_key": k, "event_id": e, "has_content": e in with_text} for key, k, e in found}


def inbox(db: Session, principal: Any, device_id: str | None = None) -> dict[str, Any]:
    """As chamadas retidas à espera de decisão (e as que esperam o segundo operador), a que vence antes primeiro (a
    página cortada fica com as urgentes), com o elo para a conversa em que cada uma foi pedida. Nenhum valor de
    argumento: só o resumo redigido e as chaves. ``now`` é a hora do servidor, a que vale para o prazo."""
    tenant_id = principal.tenant_id
    waiting = sorted(_waiting(db, tenant_id, device_id), key=lambda i: (i["expires"], i["pending_id"]))
    page = waiting[:PAGE_MAX]
    linked = _conversations(tenant_id, page)
    from openedr.api.people import user_names

    names = user_names(db, tenant_id, [i["decided"].first_by for i in page if i["decided"] is not None])
    me = principal.user.id
    items = []
    for i in page:
        first, decided = i["first"], i["decided"]
        binding = binding_from_row(tenant_id, first)
        computed = gp.binding_hash(binding)
        broker_hash = first["binding_hash"] or None
        items.append(
            {
                "device_id": i["device"],
                "hostname": i["hostname"],
                "pending_id": i["pending_id"],
                "call_id": first["call_id"] or None,
                "summary": _summary(first),
                "binding": binding,
                "binding_hash": computed,
                "broker_binding_hash": broker_hash,
                "binding_matches": broker_hash == computed,
                "params_hash": first["params_hash"] or None,
                "requirements": i["requirements"],
                "note_required": first["action"] == "destructive",
                "conversation": (linked or {}).get((i["device"], first["call_id"])),
                "pending_at": first["at"],
                "expires_at": iso(i["expires"]),
                "last_state": i["last"]["forward_state"],
                "last_reason": i["last"]["reason"],
                "awaiting_second": None
                if decided is None
                else {
                    "by": _who(names, decided.first_by),
                    "at": iso(decided.first_at),
                    "id": str(decided.id),
                    "mine": decided.first_by == me,
                },
            }
        )
    return {
        "available": True,
        "items": items,
        "total": len(waiting),
        "now": iso(utc_now()),
        # falso: ``conversation`` nulo não quer dizer que a chamada não tem conversa
        "conversations_available": linked is not None,
    }


def history(db: Session, principal: Any, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    from sqlalchemy import func

    from openedr.api.people import user_names

    base = select(AiToolApproval).where(AiToolApproval.tenant_id == principal.tenant_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(AiToolApproval.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    names = user_names(db, principal.tenant_id, [u for a in rows for u in (a.first_by, a.second_by)])
    consumed = _consumed(principal.tenant_id, [a.approval_id for a in rows if a.verdict == "approve"])
    hosts = hostnames(db, principal.tenant_id, {str(a.device_id) for a in rows})
    items = []
    for a in rows:
        view = approval_view(db, a, names, principal.user.id, consumed.get((str(a.device_id), a.approval_id)))
        view["hostname"] = hosts.get(str(a.device_id))
        items.append(view)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def _consumed(tenant_id: uuid.UUID, approval_ids: list[str]) -> dict[tuple[str, str], dict[str, Any]]:
    """A chamada que consumiu cada aprovação (linha do registro com ``approval_id``), quando o data lake responde."""
    if not approval_ids:
        return {}
    from openedr.search import Query

    q = Query(str(tenant_id))
    q.where += [
        f"observed_at >= {q.bind(utc_now() - timedelta(days=7), 'DateTime')}",
        f"approval_id IN {q.bind(approval_ids[:500], 'Array(String)')}",
    ]
    try:
        rows = _call_rows(str(tenant_id), q.where, q.params, 2000)
    except ApiError:
        return {}
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        out.setdefault((r["device_id"], r["approval_id"]), r)
    return out


def _new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(12)}"


def _note_required() -> ApiError:
    return ApiError(422, "note_required", f"esta aprovação exige justificativa (mínimo de {NOTE_MIN} caracteres)")


def decide_pending(
    db: Session,
    principal: Any,
    device: Device,
    pending_id: str,
    *,
    verdict: str,
    binding_hash: str,
    note: str | None,
    ip: str | None,
) -> AiToolApproval:
    """Aprovar (``approve``) ou recusar (``deny``) uma chamada retida. ``binding_hash`` é o que o operador viu: outro
    vínculo é recusado. Com quatro olhos, a primeira aprovação espera um segundo operador independente."""
    require_capability(device, "approval")
    rows = _pending_rows(device.tenant_id, str(device.id), pending_id)
    p = _pendings(rows).get((str(device.id), pending_id))
    if p is None:
        raise ApiError(404, "pending_not_found", "no held call with this pendingId on this device")
    first = p["first"]
    if p["invalidated"]:
        raise ApiError(
            409,
            "pending_invalidated",
            "the tool identity changed after this call was held: the broker invalidated its pendings",
        )
    binding = binding_from_row(device.tenant_id, first)
    computed = gp.binding_hash(binding)
    if not gp.binding_valid(binding) or not binding["paramsHash"]:
        raise ApiError(409, "binding_invalid", "the held call has no complete binding: it cannot be approved")
    if first["binding_hash"] and first["binding_hash"] != computed:
        raise ApiError(
            409, "binding_mismatch", "the broker recorded another bindingHash for this call: it cannot be approved"
        )
    if binding_hash != computed:
        raise ApiError(409, "binding_changed", "the decision is for another binding than this held call's")
    req = _requirements(db, device.tenant_id, first)
    pending_expires = _pending_at(first) + timedelta(seconds=req["ttl_s"])
    if pending_expires <= utc_now():
        raise ApiError(409, "pending_expired", "the held call is older than the rule's approval validity")
    existing = db.execute(
        select(AiToolApproval)
        .where(AiToolApproval.device_id == device.id, AiToolApproval.pending_id == pending_id)
        .with_for_update()
    ).scalar_one_or_none()
    return _decide(
        db,
        principal,
        device,
        existing,
        first=first,
        pending_id=pending_id,
        verdict=verdict,
        binding=binding,
        req=req,
        pending_expires=pending_expires,
        justify=first["action"] == "destructive",
        note=note,
        ip=ip,
    )


def _decide(
    db: Session,
    principal: Any,
    device: Device,
    existing: AiToolApproval | None,
    *,
    first: dict[str, Any],
    pending_id: str,
    verdict: str,
    binding: dict[str, Any],
    req: dict[str, Any],
    pending_expires: datetime,
    justify: bool,
    note: str | None,
    ip: str | None,
    subject: str = "chamada de ferramenta de IA retida",
) -> AiToolApproval:
    """Grava a decisão (a primeira, ou a do segundo operador sobre ``existing``) e emite a ação quando ela está
    completa. ``justify``: aprovar exige a justificativa de cada operador."""
    from openedr.api.security import require_independent_approver

    now = utc_now()
    me = principal.user
    operator = terminal.operator_name(me)
    clean_note = (note or "").strip()[:500] or None
    # cada aprovador justifica a sua: a do primeiro fica também na trilha de auditoria (``approval_first``)
    needs_note = verdict == "approve" and justify and len(clean_note or "") < NOTE_MIN
    if existing is not None and existing.action_id is not None:
        raise ApiError(409, "already_decided", "this held call was already decided")
    if existing is not None and existing.invalidated_at is not None:
        raise ApiError(
            409, "approval_invalidated", "the tool or its server changed after the first approval: it was invalidated"
        )
    if existing is None:
        if needs_note:
            raise _note_required()
        approval = AiToolApproval(
            tenant_id=device.tenant_id,
            device_id=device.id,
            approval_id=_new_id("apv"),
            pending_id=pending_id,
            call_id=first["call_id"] or None,
            verdict=verdict,
            binding=binding,
            binding_hash=gp.binding_hash(binding),
            summary=_summary(first),
            four_eyes=bool(req["four_eyes"]) and verdict == "approve",
            ttl_s=int(req["ttl_s"]),
            pending_expires_at=pending_expires,
            note=clean_note,
            first_by=me.id,
            first_at=now,
        )
        db.add(approval)
        db.flush()
        if approval.four_eyes:
            _audit(
                db,
                principal,
                ip,
                "approval_first",
                "ai_tool_approval",
                str(approval.id),
                pending_id=pending_id,
                note=clean_note,
            )
            return approval
        approvers = [operator]
        requested_by, approved_by = me.id, None
    else:
        approval = existing
        if verdict == "deny":
            # um operador basta para recusar (nada é liberado)
            approval.verdict = "deny"
            approval.four_eyes = False
            approval.second_by, approval.second_at = me.id, now
            approvers = [operator]
            requested_by, approved_by = me.id, None
        else:
            require_independent_approver(db, me, approval.first_by, approval.first_at)
            if needs_note:
                raise _note_required()
            first_user = db.get(type(me), approval.first_by) if approval.first_by else None
            if first_user is None:
                raise ApiError(409, "author_unknown", "the first approver's account no longer exists")
            approval.second_by, approval.second_at = me.id, now
            approvers = [terminal.operator_name(first_user), operator]
            if len(set(approvers)) < 2:
                raise ApiError(409, "four_eyes", "the two approvers must have distinct operator names")
            requested_by, approved_by = approval.first_by, me.id
        if clean_note:
            approval.note = clean_note
    expires = now + timedelta(seconds=approval.ttl_s)
    approval.expires_at = expires
    payload = {
        "approvalId": approval.approval_id,
        "pendingId": pending_id,
        "verdict": approval.verdict,
        "binding": approval.binding,
        "bindingHash": approval.binding_hash,
        "expiresAt": int(expires.timestamp()),
        "fourEyes": approval.four_eyes,
        "approvers": approvers,
        "operator": operator,
    }
    what = "Aprovação" if approval.verdict == "approve" else "Recusa"
    action = _queue(
        db,
        device,
        principal,
        "AiToolApproval",
        payload,
        requested_by=requested_by,
        approved_by=approved_by,
        reason=f"{what} de {subject} ({approval.summary.get('tool')}): {pending_id}",
        ttl=timedelta(seconds=approval.ttl_s),
        detail={"ai_tool_approval": str(approval.id), "pending_id": pending_id},
    )
    approval.action_id = action.id
    _audit(
        db,
        principal,
        ip,
        "approval_issue" if approval.verdict == "approve" else "approval_deny",
        "ai_tool_approval",
        str(approval.id),
        pending_id=pending_id,
        approval_id=approval.approval_id,
        binding_hash=approval.binding_hash,
        four_eyes=approval.four_eyes,
        action=str(action.id),
        note=clean_note,
    )
    return approval


# ----------------------------------------------------------------------------- ferramenta alterada (§15.3)

# Com ``tool_change`` em ``ask``, a chamada fica retida e a caixa de aprovações a mostra. Com ``deny`` ou ``audit`` não
# há pendência: a console aprova a identidade nova a partir da linha ``tool_changed``, com um ``pendingId`` próprio (o
# broker aceita o que não conhece). Aprovar vale para a ferramenta naquele host; a chamada recusada não volta sozinha.
TOOL_CHANGE_DAYS = 7
# Quanto a primeira aprovação espera o segundo operador: aqui não há chamada retida com prazo correndo.
TOOL_CHANGE_WAIT = timedelta(hours=24)


def _tool_key(row: dict[str, Any]) -> str:
    """O começo do ``pendingId`` das aprovações desta identidade de ferramenta; o fim conta as rodadas."""
    raw = "\0".join((row["server"], row["tool"], row["tool_identity"]))
    return f"tool-{hashlib.sha256(raw.encode()).hexdigest()[:24]}-"


def _changed_rows(tenant_id: uuid.UUID, device_id: str | None) -> dict[tuple[str, str], dict[str, Any]]:
    """Por host e identidade nova de ferramenta, a chamada mais recente que subiu porque a ferramenta mudou."""
    from openedr.search import Query

    q = Query(str(tenant_id))
    q.where += [
        f"observed_at >= {q.bind(utc_now() - timedelta(days=TOOL_CHANGE_DAYS), 'DateTime')}",
        f"reason = {q.bind(risk.TOOL_CHANGED, 'String')}",
        "tool_identity != ''",
    ]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r in _call_rows(str(tenant_id), q.where, q.params, SCAN_MAX):
        out.setdefault((r["device_id"], _tool_key(r)), r)
    return out


def _tool_rounds(
    db: Session, tenant_id: uuid.UUID, keys: list[tuple[str, str]], lock: bool = False
) -> dict[tuple[str, str], list[AiToolApproval]]:
    """As aprovações já dadas a cada identidade, a mais recente por último."""
    if not keys:
        return {}
    query = (
        select(AiToolApproval)
        .where(
            AiToolApproval.tenant_id == tenant_id,
            AiToolApproval.device_id.in_({uuid.UUID(d) for d, _ in keys}),
            AiToolApproval.pending_id.startswith("tool-", autoescape=True),
        )
        .order_by(AiToolApproval.created_at)
    )
    wanted = set(keys)
    out: dict[tuple[str, str], list[AiToolApproval]] = {}
    for a in db.execute(query.with_for_update() if lock else query).scalars():
        key = (str(a.device_id), a.pending_id.rpartition("-")[0] + "-")
        if key in wanted:
            out.setdefault(key, []).append(a)
    return out


def _tool_open(db: Session, row: dict[str, Any], rounds: list[AiToolApproval]) -> tuple[bool, AiToolApproval | None]:
    """(a identidade ainda espera decisão?, a aprovação que espera o segundo operador)."""
    last = rounds[-1] if rounds else None
    if last is None:
        return True, None
    action = _load(db, last.action_id)
    state = approval_state(last, action, None)
    if state == "awaiting_second":
        return True, last
    if state == "sending":
        return False, None
    accepted = action is not None and state in ("stored", "consumed", "expired")
    # aceita no host: só volta se a ferramenta foi marcada de novo depois disso
    done = to_utc(action.completed_at or action.created_at) if accepted and action is not None else None
    return done is None or _pending_at(row) > done, None


def changed_tools(db: Session, principal: Any, device_id: str | None = None) -> dict[str, Any]:
    """As ferramentas cuja definição mudou e que ninguém aprovou de novo, uma por host e identidade, a mais recente
    primeiro. As retidas (``ask``) estão na caixa de aprovações."""
    from openedr.api.people import user_names

    tenant_id = principal.tenant_id
    rows = {k: r for k, r in _changed_rows(tenant_id, device_id).items() if not r["pending_id"]}
    hosts = hostnames(db, tenant_id, {d for d, _ in rows})
    rounds = _tool_rounds(db, tenant_id, [k for k in rows if k[0] in hosts])
    policies: dict[str, gp.Policy | None] = {}
    found = []
    for key, row in rows.items():
        if key[0] not in hosts:
            continue
        waits, first = _tool_open(db, row, rounds.get(key, []))
        if waits:
            found.append((key, row, first))
    names = user_names(db, tenant_id, [f.first_by for _, _, f in found if f is not None])
    items = []
    for (device, key), row, first in found[:PAGE_MAX]:
        # o segundo operador confirma o que o primeiro viu, ainda que outra chamada tenha chegado
        binding = binding_from_row(tenant_id, row) if first is None else first.binding
        items.append(
            {
                "device_id": device,
                "hostname": hosts[device],
                "tool_key": key,
                "summary": _summary(row) if first is None else first.summary,
                "binding_hash": gp.binding_hash(binding),
                "tool_identity": row["tool_identity"],
                "effective": row["effective"],
                "requirements": _requirements(db, tenant_id, row, policies),
                "at": row["at"],
                "awaiting_second": None
                if first is None
                else {
                    "by": _who(names, first.first_by),
                    "at": iso(first.first_at),
                    "id": str(first.id),
                    "mine": first.first_by == principal.user.id,
                },
            }
        )
    return {"available": True, "items": items, "total": len(found)}


def approve_tool(
    db: Session,
    principal: Any,
    device: Device,
    tool_key: str,
    *,
    binding_hash: str,
    note: str | None,
    ip: str | None,
) -> AiToolApproval:
    """Aprova a identidade nova de uma ferramenta que a política recusa ou observa (``tool_change``), com as mesmas
    exigências da chamada: a justificativa e, se a política pede, um segundo operador independente."""
    require_capability(device, "approval")
    key = (str(device.id), tool_key)
    row = _changed_rows(device.tenant_id, str(device.id)).get(key)
    if row is None:
        raise ApiError(404, "tool_change_not_found", "no recent call changed to this tool identity on this device")
    if row["pending_id"]:
        raise ApiError(409, "tool_change_held", "the call is held: decide it in the approvals inbox")
    rounds = _tool_rounds(db, device.tenant_id, [key], lock=True).get(key, [])
    waits, first = _tool_open(db, row, rounds)
    if not waits:
        raise ApiError(409, "already_decided", "this tool identity was already approved")
    binding = binding_from_row(device.tenant_id, row) if first is None else first.binding
    if not gp.binding_valid(binding) or not binding["paramsHash"]:
        raise ApiError(409, "binding_invalid", "the call has no complete binding: it cannot be approved")
    if binding_hash != gp.binding_hash(binding):
        raise ApiError(409, "binding_changed", "the decision is for another call of this tool: reload the list")
    return _decide(
        db,
        principal,
        device,
        first,
        first=row,
        pending_id=first.pending_id if first is not None else f"{tool_key}{len(rounds) + 1}",
        verdict="approve",
        binding=binding,
        req=_requirements(db, device.tenant_id, row),
        pending_expires=utc_now() + TOOL_CHANGE_WAIT,
        justify=True,
        note=note,
        ip=ip,
        subject="ferramenta de IA alterada",
    )


# ----------------------------------------------------------------------------- trava


def automatic(lock: AiGatewayLock) -> dict[str, Any] | None:
    """A trava automática (§15.4) que alguém pediu para liberar: a causa e o fim, do texto do agente guardado em
    ``reason``. ``None`` = trava pedida na console ou por uma ordem."""
    parsed = risk.result_of(lock.reason) if lock.lock_id.startswith("auto-") else None
    return parsed if parsed and parsed["lock_id"] == lock.lock_id else None


def lock_state(lock: AiGatewayLock, lock_action: Action | None, unlock_action: Action | None) -> str:
    """O estado da trava, das ações: a trava só vale quando o agente confirmou ``applied``. A automática
    (:func:`automatic`) já nasceu aplicada, pelo próprio agente, e acaba sozinha (``expired``)."""
    auto = automatic(lock)
    if auto is None:
        if lock_action is None or lock_action.state in _PENDING:
            return "locking"
        receipt = _receipt(lock_action)
        if lock_action.state != ActionState.SUCCEEDED.value or (
            receipt is not None and receipt.get("applied") is False
        ):
            return "lock_failed"
    ended = auto is not None and auto["until"] <= utc_now().timestamp()
    if unlock_action is not None:
        if unlock_action.state in _PENDING:
            return "unlocking"
        u = _receipt(unlock_action)
        if unlock_action.state == ActionState.SUCCEEDED.value and (u is None or u.get("applied") is not False):
            return "released"
        return "expired" if ended else "unlock_failed"
    if ended:
        return "expired"
    if lock.unlock_requested_at is not None:
        return "unlock_requested"
    return "active"


ACTIVE_LOCK_STATES = frozenset({"locking", "active", "unlock_requested", "unlocking", "unlock_failed"})


def lock_view(db: Session, lock: AiGatewayLock, names: dict[str, str], me: uuid.UUID | None) -> dict[str, Any]:
    lock_action = _load(db, lock.lock_action_id)
    unlock_action = _load(db, lock.unlock_action_id)
    state = lock_state(lock, lock_action, unlock_action)
    auto = automatic(lock)
    return {
        "id": str(lock.id),
        "lock_id": lock.lock_id,
        "device_id": str(lock.device_id),
        "scope": lock.scope,
        "target": lock.target,
        "order_id": lock.order_id,
        "reason": lock.reason,
        "state": state,
        "automatic": None if auto is None else {"cause": auto["cause"], "until": _iso_epoch(auto["until"])},
        "requested_by": _who(names, lock.requested_by),
        "created_at": iso(lock.created_at),
        "lock_action": _action_brief(lock_action),
        "unlock": None
        if lock.unlock_requested_at is None
        else {
            "reason": lock.unlock_reason,
            "requested_by": _who(names, lock.unlock_requested_by),
            "requested_at": iso(lock.unlock_requested_at),
            "approved_by": _who(names, lock.unlock_approved_by),
            "approved_at": iso(lock.unlock_approved_at) if lock.unlock_approved_at else None,
            "action": _action_brief(unlock_action),
        },
        "can_request_unlock": state in ("active", "unlock_failed") and not order_bound(lock),
        "can_approve_unlock": state == "unlock_requested"
        and me is not None
        and me != lock.unlock_requested_by
        and not order_bound(lock),
        "response_order": lock.order_id if order_bound(lock) else None,
    }


def _check_target(scope: str, target: str | None) -> str | None:
    from openedr.actions import AI_INSTANCE_PAYLOAD_RE

    if scope == "host":
        if target:
            raise ApiError(400, "invalid_target", "a host lock names no target")
        return None
    if scope == "ai_instance" and (not target or not AI_INSTANCE_PAYLOAD_RE.match(target)):
        raise ApiError(400, "invalid_target", "ai_instance needs the instance (kboot8:pid:ticks)")
    if scope == "ai_session" and (not target or len(target) != 32 or any(c not in "0123456789abcdef" for c in target)):
        raise ApiError(400, "invalid_target", "ai_session needs the session (32 hex)")
    return target


def _lock_payload(lock: AiGatewayLock, op: str, operator: str, reason: str | None) -> dict[str, Any]:
    raw: dict[str, Any] = {"lockId": lock.lock_id, "op": op, "scope": lock.scope, "operator": operator}
    if lock.scope == "ai_instance":
        raw["instance"] = lock.target
    elif lock.scope == "ai_session":
        raw["session"] = lock.target
    if lock.order_id:
        raw["orderId"] = lock.order_id
    if reason:
        raw["reason"] = reason[:256]
    return raw


RESPONSE_ORDER_PREFIX = "rco-"  # ordem central da resposta coordenada (fase 3C)


def order_bound(lock: AiGatewayLock) -> bool:
    """A trava pertence a uma ordem central da resposta coordenada: só uma nova ordem autorizada a libera."""
    return bool(lock.order_id and lock.order_id.startswith(RESPONSE_ORDER_PREFIX))


def _refuse_order_bound(lock: AiGatewayLock) -> None:
    if order_bound(lock):
        raise ApiError(
            409,
            "use_response_order",
            "this lock belongs to a coordinated response order: release it with a new authorized order",
        )


def create_lock(
    db: Session,
    principal: Any,
    device: Device,
    *,
    scope: str,
    target: str | None,
    order_id: str | None,
    reason: str,
    ip: str | None,
    requested_by: uuid.UUID | None = None,
    approved_by: uuid.UUID | None = None,
) -> tuple[AiGatewayLock, bool]:
    """Travar já (um responder). Uma trava viva no mesmo alvo é devolvida (pedido idempotente).

    A ordem central (3C) passa ``requested_by``/``approved_by`` (quem pediu e quem autorizou a ordem): o assinador
    exige os dois, distintos, em toda trava com ``orderId`` ``rco-…``. O pedido avulso não pode usar esse prefixo."""
    if order_id and order_id.startswith(RESPONSE_ORDER_PREFIX) and approved_by is None:
        raise ApiError(400, "reserved_order_id", "order ids starting with 'rco-' belong to coordinated response orders")
    require_capability(device, "lock")
    target = _check_target(scope, target)
    same_target = AiGatewayLock.target.is_(None) if target is None else AiGatewayLock.target == target
    open_locks = (
        db.execute(
            select(AiGatewayLock).where(AiGatewayLock.device_id == device.id, AiGatewayLock.scope == scope, same_target)
        )
        .scalars()
        .all()
    )
    for existing in open_locks:
        if automatic(existing) is not None:
            continue  # acaba sozinha: não faz o papel da trava pedida agora
        state = lock_state(existing, _load(db, existing.lock_action_id), _load(db, existing.unlock_action_id))
        if state in ACTIVE_LOCK_STATES:
            return existing, False
    lock = AiGatewayLock(
        tenant_id=device.tenant_id,
        device_id=device.id,
        lock_id=_new_id("lck"),
        scope=scope,
        target=target,
        order_id=order_id,
        reason=reason,
        requested_by=requested_by or principal.user.id,
    )
    db.add(lock)
    db.flush()
    action = _queue(
        db,
        device,
        principal,
        "AiGatewayLock",
        _lock_payload(lock, "lock", terminal.operator_name(principal.user), reason),
        requested_by=requested_by or principal.user.id,
        approved_by=approved_by,
        reason=f"Trava da camada gateway de IA ({scope}): {reason}",
        detail={"ai_gateway_lock": str(lock.id), "op": "lock"},
    )
    lock.lock_action_id = action.id
    _audit(db, principal, ip, "lock", "ai_gateway_lock", str(lock.id), scope=scope, target=target, order_id=order_id)
    return lock, True


def request_unlock(db: Session, principal: Any, lock: AiGatewayLock, reason: str, ip: str | None) -> None:
    _refuse_order_bound(lock)
    state = lock_state(lock, _load(db, lock.lock_action_id), _load(db, lock.unlock_action_id))
    if state not in ("active", "unlock_failed"):
        raise ApiError(409, "invalid_state", f"the lock is {state}")
    if state == "unlock_failed":
        lock.unlock_action_id = None
        lock.unlock_approved_by = None
        lock.unlock_approved_at = None
    lock.unlock_reason = reason
    lock.unlock_requested_by = principal.user.id
    lock.unlock_requested_at = utc_now()
    _audit(db, principal, ip, "unlock_request", "ai_gateway_lock", str(lock.id))


def approve_unlock(db: Session, principal: Any, lock: AiGatewayLock, device: Device, ip: str | None) -> Action:
    """O segundo operador libera: a ação ``unlock`` leva os dois (o assinador exige quatro olhos)."""
    from openedr.api.security import require_independent_approver

    _refuse_order_bound(lock)
    state = lock_state(lock, _load(db, lock.lock_action_id), _load(db, lock.unlock_action_id))
    if state != "unlock_requested":
        raise ApiError(409, "invalid_state", f"the lock is {state}")
    require_capability(device, "lock")
    require_independent_approver(db, principal.user, lock.unlock_requested_by, lock.unlock_requested_at)
    lock.unlock_approved_by = principal.user.id
    lock.unlock_approved_at = utc_now()
    action = _queue(
        db,
        device,
        principal,
        "AiGatewayLock",
        _lock_payload(lock, "unlock", terminal.operator_name(principal.user), lock.unlock_reason),
        requested_by=lock.unlock_requested_by,
        approved_by=principal.user.id,
        reason=f"Liberação da trava da camada gateway de IA: {lock.unlock_reason or ''}",
        detail={"ai_gateway_lock": str(lock.id), "op": "unlock"},
    )
    lock.unlock_action_id = action.id
    _audit(db, principal, ip, "unlock", "ai_gateway_lock", str(lock.id), action=str(action.id))
    return action


def unlock_for_order(
    db: Session,
    principal: Any,
    lock: AiGatewayLock,
    device: Device,
    *,
    order_id: str,
    requested_by: uuid.UUID | None,
    approved_by: uuid.UUID | None,
    reason: str,
    ip: str | None,
) -> Action:
    """A liberação pedida por uma nova ordem central autorizada (3C): os dois operadores são os da ordem de liberação
    (quatro olhos já conferidos por ela; o assinador confere de novo no ``unlock``). Revalida o estado e a capacidade
    imediatamente antes de agir. Um ``unlock`` que expira sem chegar ao host deixa a trava aplicada."""
    state = lock_state(lock, _load(db, lock.lock_action_id), _load(db, lock.unlock_action_id))
    if state not in ("active", "unlock_failed"):
        raise ApiError(409, "invalid_state", f"the lock is {state}")
    require_capability(device, "lock")
    now = utc_now()
    lock.unlock_reason = reason
    lock.unlock_requested_by = requested_by
    lock.unlock_requested_at = now
    lock.unlock_approved_by = approved_by
    lock.unlock_approved_at = now
    payload = _lock_payload(lock, "unlock", terminal.operator_name(principal.user), reason)
    payload["orderId"] = order_id
    action = _queue(
        db,
        device,
        principal,
        "AiGatewayLock",
        payload,
        requested_by=requested_by,
        approved_by=approved_by,
        reason=f"Liberação da trava da camada gateway de IA pela ordem {order_id}: {reason}",
        detail={"ai_gateway_lock": str(lock.id), "op": "unlock", "order_id": order_id},
    )
    lock.unlock_action_id = action.id
    _audit(db, principal, ip, "unlock", "ai_gateway_lock", str(lock.id), action=str(action.id), order_id=order_id)
    return action


# ----------------------------------------------------------------------------- travas automáticas (§15.4)

_SESSION = re.compile(r"[0-9a-f]{32}")
# O prazo do agente vai até 3600 s; a folga é o atraso do envio e do relógio.
AUTO_LOCK_WINDOW = timedelta(seconds=risk.MAX_S + 1800)


def _iso_epoch(seconds: int) -> str:
    return iso(datetime.fromtimestamp(seconds, UTC))


def _auto_target(row: dict[str, Any]) -> tuple[str, str] | None:
    """O alcance da trava, como o broker o escolhe: a sessão do cliente no gancho; a instância no gateway."""
    from openedr.actions import AI_INSTANCE_PAYLOAD_RE

    session = ("ai_session", row["session"]) if _SESSION.fullmatch(row["session"]) else None
    instance = ("ai_instance", row["instance"]) if AI_INSTANCE_PAYLOAD_RE.match(row["instance"]) else None
    return (session or instance) if row["channel"] == "hook" else (instance or session)


def _auto_lock_rows(tenant_id: uuid.UUID, device_id: str | None, lock_id: str | None = None) -> list[dict[str, Any]]:
    """As linhas do registro em que o agente disse ter travado e o prazo ainda corre, mais novas primeiro."""
    from openedr.search import Query

    now = utc_now()
    q = Query(str(tenant_id))
    q.where += [
        f"observed_at >= {q.bind(now - AUTO_LOCK_WINDOW, 'DateTime')}",
        f"startsWith(result, {q.bind(f'auto_lock:{lock_id}:' if lock_id else 'auto_lock:', 'String')})",
    ]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for r in _call_rows(str(tenant_id), q.where, q.params, SCAN_MAX):
        a = r["auto_lock"]
        if a is None or a["kind"] != "auto_lock":
            continue
        # prazo fora do contrato (relógio ou texto errado) não vira trava eterna na tela
        if not now.timestamp() < a["until"] <= _pending_at(r).timestamp() + risk.MAX_S:
            continue
        rows.setdefault((r["device_id"], a["lock_id"]), r)
    return list(rows.values())


def auto_locks(db: Session, tenant_id: uuid.UUID, device_id: str | None = None) -> dict[str, Any]:
    """As travas que o próprio agente aplicou e ainda valem, menos as que já têm pedido de liberação (essas estão na
    lista de travas). Só hosts visíveis da organização."""
    rows = _auto_lock_rows(tenant_id, device_id)
    hosts = hostnames(db, tenant_id, {r["device_id"] for r in rows})
    known = {
        (str(d), i)
        for d, i in db.execute(
            select(AiGatewayLock.device_id, AiGatewayLock.lock_id).where(
                AiGatewayLock.tenant_id == tenant_id,
                AiGatewayLock.lock_id.in_([r["auto_lock"]["lock_id"] for r in rows]),
            )
        )
    }
    items = []
    for r in rows:
        a = r["auto_lock"]
        if r["device_id"] not in hosts or (r["device_id"], a["lock_id"]) in known:
            continue
        scope, target = _auto_target(r) or (None, None)
        items.append(
            {
                "device_id": r["device_id"],
                "hostname": hosts[r["device_id"]],
                "lock_id": a["lock_id"],
                "cause": a["cause"],
                "at": r["at"],
                "until": _iso_epoch(a["until"]),
                "scope": scope,
                "target": target,
                "call_id": r["call_id"] or None,
                "client": r["client"],
                "server": r["server"],
                "tool": r["tool"],
            }
        )
    return {"available": True, "items": items[:PAGE_MAX], "total": len(items), "now": iso(utc_now())}


def request_auto_unlock(
    db: Session, principal: Any, device: Device, lock_id: str, reason: str, ip: str | None
) -> AiGatewayLock:
    """Pede a liberação de uma trava automática. Ela passa a ter um registro na plataforma e segue o caminho das outras:
    um segundo operador, independente, confirma, e o assinador exige os dois no ``unlock``."""
    require_capability(device, "lock")
    lock = db.execute(
        select(AiGatewayLock).where(AiGatewayLock.lock_id == lock_id).with_for_update()
    ).scalar_one_or_none()
    if lock is not None and lock.device_id != device.id:
        raise ApiError(409, "lock_id_conflict", "this lockId belongs to another lock")
    if lock is None:
        row = next(iter(_auto_lock_rows(device.tenant_id, str(device.id), lock_id)), None)
        if row is None:
            raise ApiError(404, "auto_lock_not_found", "no automatic lock in force with this lockId on this device")
        target = _auto_target(row)
        if target is None:
            raise ApiError(409, "auto_lock_without_target", "this lock names no session or instance: it ends by itself")
        lock = AiGatewayLock(
            tenant_id=device.tenant_id,
            device_id=device.id,
            lock_id=lock_id,
            scope=target[0],
            target=target[1],
            reason=row["result"],  # o texto do agente: a causa e o fim (:func:`automatic`)
            requested_by=None,
            created_at=_pending_at(row),
        )
        db.add(lock)
        db.flush()
    request_unlock(db, principal, lock, reason, ip)
    return lock


def cancel_unlock(db: Session, principal: Any, lock: AiGatewayLock, ip: str | None) -> None:
    state = lock_state(lock, _load(db, lock.lock_action_id), _load(db, lock.unlock_action_id))
    if state != "unlock_requested":
        raise ApiError(409, "invalid_state", f"the lock is {state}")
    lock.unlock_requested_by = None
    lock.unlock_requested_at = None
    lock.unlock_reason = None
    _audit(db, principal, ip, "unlock_cancel", "ai_gateway_lock", str(lock.id))


# ----------------------------------------------------------------------------- cobertura (§10)

ROUTES = ("mediated", "unmediated", "hook_managed", "hook_absent")
# Contorno (§15.5): linhas A MAIS de ``client_hook``, ao lado da rota do cliente. Permissões desligadas na linha de
# comando, gancho que sumiu da configuração gerenciada e configuração gerenciada diferente da que o agente aplicou.
BYPASS_ROUTES = ("bypass_mode", "hook_removed", "drift")
COVERAGE_KINDS = ("mcp_server", "client_hook")
_COVERAGE_COLS = ("kind", "client", "name", "transport", "scope", "config_path", "uid", "user", "route", "server_id")


def coverage(db: Session, tenant_id: uuid.UUID, device_id: str | None = None) -> dict[str, Any]:
    """A cobertura por host, dobrada do pacote diferencial ``inv_ai_governance_coverage`` (tabela
    ``ai_governance_coverage``, ``added``/``removed``/``snapshot``): cada servidor MCP do inventário com a rota
    ``mediated`` (pelo gateway) ou ``unmediated`` (qualquer outra, inclusive a mesma conexão fora do gateway) e
    ``observed`` (chamada pelo gateway nas últimas 24 h); cada cliente com ``hook_managed`` ou ``hook_absent``. Sem
    mediação nunca conta como bloqueio. O contorno (:data:`BYPASS_ROUTES`) não troca a rota: vem em linha própria."""
    from openedr.search import Query, clickhouse_db

    q = Query(str(tenant_id))
    q.where += [
        f"feed = '{COVERAGE_FEED}'",
        f"observed_at >= {q.bind(utc_now() - timedelta(days=COVERAGE_WINDOW_DAYS), 'DateTime')}",
    ]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    sql = (
        "SELECT device_id, observed_at, columns FROM "  # noqa: S608
        f"{clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} ORDER BY device_id, observed_at LIMIT {SCAN_MAX}"
    )
    rows = _lake(str(tenant_id), sql, q.params)
    all_routes = (*ROUTES, *BYPASS_ROUTES)
    last_snapshot: dict[str, datetime] = {}
    for device, at, cols in rows:
        if cols.get("_op") == "snapshot":
            last_snapshot[device] = max(at, last_snapshot.get(device, at))
    state: dict[tuple[str, ...], dict[str, Any]] = {}
    for device, at, cols in rows:
        op = cols.get("_op", "added")
        v = {k: _clean(cols.get(k), 1024 if k == "config_path" else 128) for k in _COVERAGE_COLS}
        # o contorno é uma linha ao lado da rota, com a mesma chave: sem isto, uma apagaria a outra
        bypass = v["route"] if v["route"] in BYPASS_ROUTES else ""
        key = (device, v["kind"], v["client"], v["name"], v["scope"], v["config_path"], v["uid"], bypass)
        if op == "removed":
            state.pop(key, None)
            continue
        state[key] = {
            "device_id": device,
            "kind": v["kind"] if v["kind"] in COVERAGE_KINDS else v["kind"][:32],
            "client": v["client"],
            "name": v["name"] or None,
            "transport": v["transport"] or None,
            "scope": v["scope"] or None,
            "config_path": v["config_path"] or None,
            "uid": v["uid"] or None,
            "user": v["user"] or None,
            "route": v["route"] if v["route"] in all_routes else "",
            "server_id": v["server_id"] or None,
            "observed": cols.get("observed") in ("1", "true"),
            "seen_at": at,
        }
    items = []
    for (device, *_rest), item in state.items():
        snap = last_snapshot.get(device)
        if snap is not None and item["seen_at"] < snap:
            continue  # o agente reemitiu o estado inteiro (``snapshot``) depois desta linha e ela não estava nele
        seen = item["seen_at"]
        items.append({**item, "seen_at": iso(seen.replace(tzinfo=UTC) if seen.tzinfo is None else seen)})
    items.sort(key=lambda x: (x["device_id"], x["kind"], x["client"], x["name"] or ""))
    hosts = hostnames(db, tenant_id, {i["device_id"] for i in items})
    per_host: dict[str, dict[str, Any]] = {}
    for i in items:
        i["hostname"] = hosts.get(i["device_id"])
        h = per_host.setdefault(
            i["device_id"],
            {"device_id": i["device_id"], "hostname": i["hostname"], **dict.fromkeys((*all_routes, "observed"), 0)},
        )
        if i["route"]:
            h[i["route"]] += 1
        if i["observed"] and i["route"] not in BYPASS_ROUTES:
            h["observed"] += 1
    totals = {r: sum(1 for i in items if i["route"] == r) for r in all_routes}
    totals["observed"] = sum(1 for i in items if i["observed"] and i["route"] not in BYPASS_ROUTES)
    return {
        "available": True,
        "items": items[:PAGE_MAX],
        "total": len(items),
        "hosts": sorted(per_host.values(), key=lambda h: h["hostname"] or ""),
        "totals": totals,
        "truncated": len(rows) >= SCAN_MAX,
    }


def hosts_view(db: Session, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    """Os hosts e o que anunciam da governança ativa (capacidade de aprovar e de travar)."""
    rows = (
        db.execute(select(Device).where(Device.tenant_id == tenant_id, Device.visible()).order_by(Device.hostname))
        .scalars()
        .all()
    )
    return [
        {
            "device_id": str(d.id),
            "hostname": d.hostname,
            "os": d.os or "linux",
            "announcement": announcement(d),
            "approval": capability(d, "approval"),
            "lock": capability(d, "lock"),
        }
        for d in rows[:PAGE_MAX]
    ]


def json_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())
