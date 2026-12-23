"""Resposta coordenada de IA (governança de IA, fase 3C): a ordem central e a execução por camada.

Contrato ``docs/features/resposta-coordenada-ia.md`` e plano do agente ``CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md``
§12.1 (AI Kill Switch). Uma ordem central contém **um agente de IA** em até três camadas, cada uma pelo caminho que já
existe, sem fluxo duplicado:

* **gateway**: a trava da 3A (``ai_governance.create_lock``, ação ``CORE/AiGatewayLock``), confirmada pelo ``probe``
  do recibo (chamada sintética do escopo que sai ``deny``/``locked`` sem encaminhar);
* **endpoint**: a contenção da 2B (``ai_containment``: a ordem com ``dryRun``, a autorização sobre o plano e o
  ``KillProcess`` com ``scope: ai_instance``), confirmada pelo ``confirmed`` por processo;
* **identidade**: a interface da 3B (``ai_identity/response.py``), confirmada só pela releitura do provedor.

As cinco etapas:

1. **Preparar** (:func:`prepare`). Valida a organização, a função e os alvos atuais; simula por camada (o ``dryRun``
   do endpoint, a prévia da trava e da identidade); lista as dependências compartilhadas e o que **não** será tocado;
   guarda a evidência mínima. ``order_id`` é do cliente: repetir o mesmo pedido devolve a ordem; mudar o conteúdo,
   reusar o ``order_id`` de outra organização ou um alvo já sob outra ordem aberta é recusado.
2. **Autorizar** (:func:`approve`). Quatro olhos sempre (``require_independent_approver``), sobre o resumo
   (``digest``) da revisão que o aprovador viu; a escalada para o host inteiro exige um administrador; a identidade
   compartilhada exige o reconhecimento de quem mais será interrompido. A autorização grava a assinatura da
   plataforma (:func:`signature`), conferida antes de cada execução.
3. **Executar** (:func:`execute`). As camadas são independentes: cada uma revalida e age num ``SAVEPOINT`` próprio
   (a falha de uma não impede as outras); as ações do agente saem no mesmo ``commit`` e a identidade corre em
   paralelo, fora da transação (:func:`run_identity`).
4. **Confirmar** (:func:`layer_state`, :func:`global_state`). Recibo por camada: ``pending``, ``confirmed``,
   ``partial``, ``failed``, ``expired`` ou ``unsupported``. A ordem só fica ``confirmed`` com prova em **todas** as
   camadas exigidas; "pedido aceito" na identidade continua ``pending``; host offline continua ``pending``.
5. **Recuperar** (:func:`reconcile`, :func:`retry`, :func:`release`). A releitura tardia confirma; a repetição pega o
   que falhou enquanto a autorização vale; liberar uma restrição exige **nova ordem** autorizada (``kind =
   release``). O vencimento nunca libera nada; processo encerrado e concessão revogada não voltam.

**Automação.** A trava que desliga a automação do motor (:data:`AUTOMATION`) é outra coisa: protege contra
automação indevida e fica desligada. Toda ordem central nasce de um operador.
"""

import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from openedr import ai_containment, ai_governance, audit
from openedr.ai_identity import response as idr
from openedr.http import ApiError
from openedr.metrics import REGISTRY
from openedr.models import (
    Action,
    ActionState,
    AiAgent,
    AiConnector,
    AiContainmentOrder,
    AiGatewayLock,
    AiGrant,
    AiPrincipal,
    AiResponseLayer,
    AiResponseOrder,
    Device,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

logger = logging.getLogger("openedr.ai_response")

ORDER_PREFIX = ai_governance.RESPONSE_ORDER_PREFIX
ORDER_ID_RE = re.compile(r"^rco-[a-z0-9]{8,40}$")
ORDER_VALIDITY = timedelta(hours=1)
APPROVAL_VALIDITY = ai_containment.APPROVAL_VALIDITY
IDENTITY_CONFIRM_WINDOW = timedelta(hours=24)  # depois disso, aceito sem releitura vira expirado (nada é desfeito)
LAYERS = ("gateway", "endpoint", "identity")
LAYER_LABEL = {"gateway": "Gateway MCP", "endpoint": "Endpoint", "identity": "Identidade e SaaS"}
TARGET_MS = 5000  # plano §14: p95 ≤ 5 s da ordem ao efeito confirmado
LAYER_STATES = ("not_started", "pending", "confirmed", "partial", "failed", "expired", "unsupported")
OPEN_SCAN_MAX = 2_000  # as ordens mais novas que o filtro "em aberto" avalia
ENDED = frozenset({"confirmed", "failed", "expired", "order_expired", "cancelled", "prepare_failed"})
_EXEC_RESULT_STATES = frozenset({"pending", "confirmed", "partial", "failed", "expired"})

# A trava da automação do motor (plano §12.1): separada da ordem de contenção e desligada. Nenhum caminho do código a
# liga; ela só documenta o que a automação futura vai exigir.
AUTOMATION = {
    "enabled": False,
    "text": "A resposta automática está desligada: toda ordem central nasce de um operador e passa por quatro olhos.",
    "requirements": [
        "regra e versão promovidas, com evidência forte",
        "executor disponível e modo de simulação aprovado",
        "limite de ações, proteção de processos críticos e disjuntor",
        "índice de risco ou sessão de usuário isolados nunca autorizam contenção",
        "diante de ambiguidade, preservar a investigação e pedir decisão de um analista",
    ],
}

try:  # métricas (plano §14): tempo da ordem ao efeito confirmado, por camada
    from prometheus_client import Counter, Histogram

    EFFECT_SECONDS = Histogram(
        "openedr_ai_response_effect_seconds",
        "Tempo da execução da ordem central ao efeito confirmado, por camada (meta p95 <= 5 s)",
        ["layer"],
        buckets=(0.25, 0.5, 1, 2, 3, 5, 8, 13, 30, 60, 120, 300, 900),
        registry=REGISTRY,
    )
    LAYER_RESULTS = Counter(
        "openedr_ai_response_layer_results_total",
        "Resultado final por camada da resposta coordenada",
        ["layer", "state"],
        registry=REGISTRY,
    )
except ValueError:  # pragma: no cover - reimportação no mesmo registro
    EFFECT_SECONDS = LAYER_RESULTS = None  # type: ignore[assignment]


# ----------------------------------------------------------------------------- canônico, resumo e assinatura


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _key() -> bytes:
    secret = get_settings().require_console_secret()
    return hmac.new(secret.encode(), b"openedr-ai-response-order/v1", hashlib.sha256).digest()


def signature(order: AiResponseOrder) -> str:
    """A assinatura da autorização: HMAC da plataforma sobre a ordem, a revisão, o resumo aprovado, o aprovador e a
    hora. Uma linha alterada no banco (alvo, aprovador, revisão) deixa de conferir e a execução é recusada."""
    body = {
        "order_id": order.order_id,
        "tenant_id": str(order.tenant_id),
        "kind": order.kind,
        "revision": order.revision,
        "digest": order.approved_digest,
        "requested_by": str(order.requested_by) if order.requested_by else None,
        "approved_by": str(order.approved_by) if order.approved_by else None,
        "approved_at": iso(order.approved_at),
        "approval_expires_at": iso(order.approval_expires_at),
    }
    return hmac.new(_key(), _canonical(body), hashlib.sha256).hexdigest()


def signature_valid(order: AiResponseOrder) -> bool:
    return bool(order.signature) and hmac.compare_digest(order.signature or "", signature(order))


def layers_of(db: Session, order: AiResponseOrder) -> list[AiResponseLayer]:
    rows = db.execute(select(AiResponseLayer).where(AiResponseLayer.order_pk == order.id)).scalars().all()
    return sorted(rows, key=lambda r: LAYERS.index(r.layer))


def _containment(db: Session, layer: AiResponseLayer) -> AiContainmentOrder | None:
    return db.get(AiContainmentOrder, layer.containment_order_id) if layer.containment_order_id else None


def _plan_digest(db: Session, layer: AiResponseLayer) -> str | None:
    corder = _containment(db, layer)
    if corder is None:
        return None
    plan, _execution = ai_containment.load_actions(db, corder)
    return corder.plan_digest or ai_containment.plan_digest(corder.instance, ai_containment._kill(plan))


def current_digest(db: Session, order: AiResponseOrder, layers: list[AiResponseLayer]) -> str | None:
    """O resumo do que o aprovador vê; None enquanto uma camada exigida ainda simula (o plano do endpoint)."""
    parts = []
    for layer in layers:
        entry: dict[str, Any] = {
            "layer": layer.layer,
            "required": layer.required,
            "target": layer.target,
            "allowed_actions": layer.allowed_actions,
        }
        if layer.layer == "endpoint" and layer.required:
            plan = _plan_digest(db, layer)
            if plan is None:
                return None
            entry["plan_digest"] = plan
        parts.append(entry)
    return _sha(
        {
            "order_id": order.order_id,
            "tenant_id": str(order.tenant_id),
            "kind": order.kind,
            "releases": str(order.releases_id) if order.releases_id else None,
            "sequence": order.sequence,
            "revision": order.revision,
            "reason": order.reason,
            "source": order.source,
            "created_at": iso(order.created_at),
            "expires_at": iso(order.expires_at),
            "evidence": _sha(order.evidence),
            "layers": parts,
        }
    )


# ----------------------------------------------------------------------------- estado


def _lock(db: Session, layer: AiResponseLayer) -> AiGatewayLock | None:
    return db.get(AiGatewayLock, layer.gateway_lock_id) if layer.gateway_lock_id else None


def _action(db: Session, action_id: uuid.UUID | None) -> Action | None:
    return db.get(Action, action_id) if action_id else None


def _undelivered_expiry(action: Action | None) -> bool:
    return action is not None and action.state == ActionState.EXPIRED.value and action.delivered_at is None


def _gateway_state(db: Session, order: AiResponseOrder, layer: AiResponseLayer) -> tuple[str, dict[str, Any]]:
    lock = _lock(db, layer)
    if lock is None:
        return ("failed", {}) if layer.error_code else ("not_started", {})
    lock_action = _action(db, lock.lock_action_id)
    unlock_action = _action(db, lock.unlock_action_id)
    lstate = ai_governance.lock_state(lock, lock_action, unlock_action)
    detail: dict[str, Any] = {"lock_state": lstate}
    if order.kind == "release":
        receipt = ai_governance._receipt(unlock_action)
        detail["receipt"] = receipt
        if unlock_action is None:
            return "not_started", detail
        if unlock_action.state in ai_governance._PENDING:
            return "pending", detail
        if _undelivered_expiry(unlock_action):
            return "expired", detail  # a liberação não chegou: a trava continua aplicada
        return ("confirmed" if lstate == "released" else "failed"), detail
    receipt = ai_governance._receipt(lock_action)
    detail["receipt"] = receipt
    if lstate == "locking":
        return "pending", detail
    if lstate == "lock_failed":
        return ("expired" if _undelivered_expiry(lock_action) else "failed"), detail
    probe = (receipt or {}).get("probe") or {}
    proven = (
        receipt is not None
        and receipt.get("applied") is True
        and probe.get("decision") == "deny"
        and probe.get("forwarded") is False
    )
    # aplicada sem a chamada de teste recusada: o efeito não está provado (parcial)
    return ("confirmed" if proven else "partial"), detail


_ENDPOINT_MAP = {
    "executing": "pending",
    "confirmed": "confirmed",
    "partial": "partial",
    "failed": "failed",
    "expired": "expired",
    "cancelled": "failed",
}


def _endpoint_state(db: Session, layer: AiResponseLayer) -> tuple[str, dict[str, Any]]:
    corder = _containment(db, layer)
    if corder is None:
        return ("failed", {}) if layer.error_code else ("not_started", {})
    plan, execution = ai_containment.load_actions(db, corder)
    cstate = ai_containment.order_state(corder, plan, execution)
    detail = {"containment_state": cstate}
    if execution is None:
        return ("failed" if layer.error_code else "not_started"), detail
    return _ENDPOINT_MAP.get(cstate, "not_started"), detail


def _identity_state(layer: AiResponseLayer) -> tuple[str, dict[str, Any]]:
    s = layer.identity_state
    detail = {"identity_state": s}
    if s is None:
        return ("failed" if layer.error_code else "not_started"), detail
    if s in ("pending", "accepted"):
        return "pending", detail  # aceito pelo provedor não comprova: falta a releitura
    return s, detail


def layer_state(db: Session, order: AiResponseOrder, layer: AiResponseLayer) -> tuple[str, dict[str, Any]]:
    if not layer.required:
        return "unsupported", {}
    if layer.layer == "gateway":
        return _gateway_state(db, order, layer)
    if layer.layer == "endpoint":
        return _endpoint_state(db, layer)
    return _identity_state(layer)


def global_state(states: list[str]) -> str:
    """A ordem só é confirmada com prova em todas as camadas exigidas."""
    if not states:
        return "failed"
    if all(s == "confirmed" for s in states):
        return "confirmed"
    if any(s in ("confirmed", "partial") for s in states):
        return "partial"
    if any(s in ("pending", "not_started") for s in states):
        return "pending"
    if all(s == "expired" for s in states):
        return "expired"
    return "failed"


def _prep_status(db: Session, layer: AiResponseLayer) -> str:
    """``ready``, ``preparing`` ou ``failed`` da simulação de uma camada exigida."""
    if layer.layer != "endpoint" or not layer.required:
        return "ready"
    corder = _containment(db, layer)
    if corder is None:
        return "failed"
    plan, execution = ai_containment.load_actions(db, corder)
    cstate = ai_containment.order_state(corder, plan, execution)
    if cstate == "planning":
        return "preparing"
    if cstate in ("plan_failed", "plan_expired", "cancelled"):
        return "failed"
    return "ready"


def approval_valid(order: AiResponseOrder, now: datetime | None = None) -> bool:
    now = now or utc_now()
    return order.approval_expires_at is not None and to_utc(order.approval_expires_at) > now


def order_state(db: Session, order: AiResponseOrder, layers: list[AiResponseLayer], now: datetime | None = None) -> str:
    now = now or utc_now()
    if order.cancelled_at is not None:
        return "cancelled"
    if order.executed_at is None:
        if order.approved_at is not None:
            if to_utc(order.expires_at) <= now:
                return "order_expired"
            return "approved" if approval_valid(order, now) else "approval_expired"
        if to_utc(order.expires_at) <= now:
            return "order_expired"
        prep = [_prep_status(db, layer) for layer in layers if layer.required]
        if "failed" in prep:
            return "prepare_failed"
        if "preparing" in prep:
            return "preparing"
        return "awaiting_approval"
    return global_state([layer_state(db, order, layer)[0] for layer in layers if layer.required])


def open_orders(db: Session, tenant_id: uuid.UUID) -> list[AiResponseOrder]:
    """As ordens que ainda pedem algo de alguém (estado fora de :data:`ENDED`), as mais novas primeiro: a lista de
    ``GET /api/ai/response-orders?open=true`` e a contagem da visão geral. O estado sai das camadas, das travas e das
    ações, lidas aqui de uma vez (quatro consultas, qualquer que seja o número de ordens)."""
    orders = list(
        db.execute(
            select(AiResponseOrder)
            .where(
                AiResponseOrder.tenant_id == tenant_id,
                AiResponseOrder.cancelled_at.is_(None),
                or_(AiResponseOrder.executed_at.is_not(None), AiResponseOrder.expires_at > utc_now()),
            )
            .order_by(AiResponseOrder.created_at.desc(), AiResponseOrder.id.desc())
            .limit(OPEN_SCAN_MAX)
        ).scalars()
    )
    if not orders:
        return []
    layers: dict[uuid.UUID, list[AiResponseLayer]] = {}
    for layer in db.execute(
        select(AiResponseLayer).where(AiResponseLayer.order_pk.in_([o.id for o in orders]))
    ).scalars():
        layers.setdefault(layer.order_pk, []).append(layer)
    every = [ly for group in layers.values() for ly in group]

    def load(model: Any, ids: set[Any]) -> list[Any]:
        ids.discard(None)
        return list(db.execute(select(model).where(model.id.in_(ids))).scalars()) if ids else []

    # ``order_state`` busca cada linha pela chave: com estas na sessão (e seguras aqui), nenhuma vira consulta
    locks = load(AiGatewayLock, {ly.gateway_lock_id for ly in every})
    contained = load(AiContainmentOrder, {ly.containment_order_id for ly in every})
    actions = load(
        Action,
        {i for x in locks for i in (x.lock_action_id, x.unlock_action_id)}
        | {i for c in contained for i in (c.plan_action_id, c.exec_action_id)},
    )
    now = utc_now()
    out = [o for o in orders if order_state(db, o, layers.get(o.id, []), now) not in ENDED]
    del actions
    return out


def _open_orders(db: Session, tenant_id: uuid.UUID) -> list[AiResponseOrder]:
    since = utc_now() - timedelta(days=7)
    return list(
        db.execute(
            select(AiResponseOrder).where(
                AiResponseOrder.tenant_id == tenant_id,
                AiResponseOrder.created_at >= since,
                AiResponseOrder.kind == "contain",
            )
        ).scalars()
    )


# ----------------------------------------------------------------------------- preparar


def normalize_request(body: dict[str, Any]) -> dict[str, Any]:
    """O pedido como a ordem guarda (e compara na repetição): só os campos do contrato, sem espaços sobrando."""
    layers = body.get("layers") or {}
    gw = layers.get("gateway")
    ident = layers.get("identity")
    esc = body.get("escalation")
    return {
        "kind": "contain",
        "source": {k: (str(v) if v is not None else None) for k, v in sorted((body.get("source") or {}).items())},
        "reason": str(body.get("reason") or "").strip(),
        "layers": {
            "gateway": None
            if not gw
            else {"scope": gw.get("scope") or "ai_instance", "session": gw.get("session") or None},
            "endpoint": bool(layers.get("endpoint")),
            "identity": None
            if not ident
            else {
                "principal_id": str(ident.get("principal_id")) if ident.get("principal_id") else None,
                "action": ident.get("action"),
                "grant_id": str(ident.get("grant_id")) if ident.get("grant_id") else None,
            },
        },
        "escalation": None if not esc else {"recovery_plan": str(esc.get("recovery_plan") or "").strip()},
    }


def _existing(db: Session, tenant_id: uuid.UUID, order_id: str, normalized: dict[str, Any]) -> AiResponseOrder | None:
    """Repetição idêntica devolve a ordem; conteúdo diferente ou ``order_id`` de outra organização é recusado."""
    existing = db.execute(select(AiResponseOrder).where(AiResponseOrder.order_id == order_id)).scalar_one_or_none()
    if existing is None:
        return None
    if existing.tenant_id != tenant_id:
        raise ApiError(409, "order_id_conflict", "this order id is already taken: generate a new one")
    if existing.request != normalized:
        raise ApiError(409, "order_changed", "an order with this id exists with other content: changes are refused")
    return existing


def _next_sequence(db: Session, tenant_id: uuid.UUID) -> int:
    key = int.from_bytes(hashlib.sha256(f"openedr-ai-response:{tenant_id}".encode()).digest()[:8], "big", signed=True)
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})
    current = db.execute(
        select(func.max(AiResponseOrder.sequence)).where(AiResponseOrder.tenant_id == tenant_id)
    ).scalar_one()
    return int(current or 0) + 1


def _audit(db: Session, principal: Any, ip: str | None, what: str, order: AiResponseOrder, **detail: Any) -> None:
    audit.record(
        db,
        action=f"ai_response.{what}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_response_order",
        target_id=str(order.id),
        ip=ip,
        detail={"order_id": order.order_id, "revision": order.revision, **detail},
    )


def _principal(db: Session, tenant_id: uuid.UUID, principal_id: uuid.UUID) -> AiPrincipal:
    row = db.execute(
        select(AiPrincipal).where(
            AiPrincipal.id == principal_id, AiPrincipal.tenant_id == tenant_id, AiPrincipal.removed_at.is_(None)
        )
    ).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "identity_not_found", "no such identity in this organization")
    return row


def shared_agents(db: Session, tenant_id: uuid.UUID, principal_row: AiPrincipal) -> list[dict[str, Any]]:
    """Os agentes que rodam como esta identidade (vínculo confirmado pelo analista): quem mais seria interrompido."""
    out = []
    for agent in db.execute(
        select(AiAgent).where(AiAgent.tenant_id == tenant_id, AiAgent.removed_at.is_(None))
    ).scalars():
        if any(str(r.get("principal_id")) == str(principal_row.id) for r in agent.run_as_confirmed or []):
            out.append({"id": str(agent.id), "name": agent.name or agent.external_id})
    return sorted(out, key=lambda a: a["name"])


def _identity_preview(
    db: Session, tenant_id: uuid.UUID, row: AiPrincipal, conn: AiConnector | None, t: idr.Target, release: bool
) -> dict[str, Any]:
    grants = (
        db.execute(
            select(AiGrant).where(
                AiGrant.tenant_id == tenant_id,
                AiGrant.connector_id == row.connector_id,
                AiGrant.subject_external_id == row.external_id,
                AiGrant.removed_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    cae = bool(conn) and idr.cae_possible(conn, row)  # type: ignore[arg-type]
    residual = idr.residual_validity(t.action, cae)
    shared = shared_agents(db, tenant_id, row)
    others = sorted({g.permission for g in grants if g.external_id != t.grant or g.permission != t.permission})
    return {
        "principal": {
            "id": str(row.id),
            "external_id": row.external_id,
            "display_name": row.display_name,
            "type": row.principal_type,
            "account_enabled": row.account_enabled,
            "dedicated": bool(conn) and idr.dedicated(conn, row),  # type: ignore[arg-type]
        },
        "connector": {"id": str(conn.id), "name": conn.name, "kind": conn.kind, "mode": conn.mode} if conn else None,
        "grant": None if t.grant is None else {"external_id": t.grant, "permission": t.permission},
        "grants_total": len(grants),
        "shared_impact": shared,
        "cae_possible": cae,
        "residual_validity": residual,
        "still_possible": idr.still_possible(t.action, residual, others, [a["name"] for a in shared], release=release),
    }


def _gateway_preview(db: Session, principal: Any, device: Device, scope: str, target: str | None) -> dict[str, Any]:
    active = 0
    for lock in db.execute(select(AiGatewayLock).where(AiGatewayLock.device_id == device.id)).scalars():
        st = ai_governance.lock_state(lock, _action(db, lock.lock_action_id), _action(db, lock.unlock_action_id))
        active += st in ai_governance.ACTIVE_LOCK_STATES
    preview: dict[str, Any] = {"scope": scope, "target": target, "active_locks": active, "lake_available": True}
    try:
        cov = ai_governance.coverage(db, principal.tenant_id, str(device.id))
        preview["unmediated"] = [
            {"name": i["name"], "client": i["client"]} for i in cov["items"] if i["route"] in ("unmediated",)
        ][:20]
        preview["mediated"] = sum(1 for i in cov["items"] if i["route"] == "mediated")
        pending = ai_governance.inbox(db, principal, str(device.id))
        preview["pending_approvals"] = len(pending.get("items", []))
    except ApiError as exc:
        if exc.status != 503:
            raise
        preview.update(lake_available=False, unmediated=[], mediated=None, pending_approvals=None)
    return preview


def prepare(
    db: Session,
    principal: Any,
    *,
    order_id: str,
    body: dict[str, Any],
    device: Device | None,
    detection: dict[str, Any] | None,
    ip: str | None,
) -> tuple[AiResponseOrder, bool]:
    """Etapa 1. ``device``/``detection`` já resolvidos no cliente do operador (a rota usa ``tenant_device`` e
    ``ai_containment.find_detection``). Devolve (ordem, criada)."""
    if not ORDER_ID_RE.fullmatch(order_id):
        raise ApiError(400, "invalid_order_id", "order_id must be rco- followed by 8 to 40 lowercase letters or digits")
    normalized = normalize_request(body)
    existing = _existing(db, principal.tenant_id, order_id, normalized)
    if existing is not None:
        return existing, False
    if len(normalized["reason"]) < 4:
        raise ApiError(400, "invalid_request", "reason is required")
    req = normalized["layers"]
    if not (req["gateway"] or req["endpoint"] or req["identity"]):
        raise ApiError(400, "invalid_request", "choose at least one layer")
    if (req["gateway"] or req["endpoint"]) and (device is None or detection is None):
        raise ApiError(400, "invalid_request", "the gateway and endpoint layers start from a detection on a device")
    instance = detection["instance"] if detection else None
    identity_row = conn = None
    t = None
    if req["identity"]:
        if not req["identity"]["principal_id"]:
            raise ApiError(400, "invalid_request", "the identity layer names principal_id")
        if req["identity"]["action"] not in idr.RESPONSE_ACTIONS:
            raise ApiError(400, "invalid_request", "unknown identity action")
        identity_row = _principal(db, principal.tenant_id, uuid.UUID(req["identity"]["principal_id"]))
        conn = db.get(AiConnector, identity_row.connector_id)
        grant_id = uuid.UUID(req["identity"]["grant_id"]) if req["identity"]["grant_id"] else None
        t, _grant = idr.target_for(db, principal.tenant_id, identity_row, req["identity"]["action"], grant_id)
    if req["gateway"]:
        scope = req["gateway"]["scope"]
        if scope not in ("ai_instance", "ai_session", "host"):
            raise ApiError(400, "invalid_request", "gateway scope is ai_instance, ai_session or host")
        if scope == "host" and not (normalized["escalation"] and len(normalized["escalation"]["recovery_plan"]) >= 10):
            raise ApiError(
                400, "escalation_required", "the whole host is an escalation: state the recovery plan (escalation)"
            )
    # um alvo já sob outra ordem aberta (a instância ou a identidade) é recusado
    for other in _open_orders(db, principal.tenant_id):
        state = order_state(db, other, layers_of(db, other))
        if state in ENDED:
            continue
        same_instance = instance and other.source.get("instance") == instance
        same_identity = identity_row is not None and any(
            ly.layer == "identity" and ly.target.get("principal_external_id") == identity_row.external_id
            for ly in layers_of(db, other)
        )
        if same_instance or same_identity:
            raise ApiError(
                409, "target_in_use", f"this target is already under the open order {other.order_id}: use that order"
            )

    now = utc_now()
    source = dict(normalized["source"])
    if detection:
        source.update(
            instance=instance,
            detection_id=detection["detection_id"],
            detection_source=detection["source"],
            rule_id=detection["rule_id"],
            rule_title=detection["rule_title"],
            alert_id=str(detection["alert_id"]) if detection.get("alert_id") else None,
            device_id=str(device.id) if device else None,
            hostname=device.hostname if device else None,
        )
    order = AiResponseOrder(
        tenant_id=principal.tenant_id,
        order_id=order_id,
        kind="contain",
        sequence=_next_sequence(db, principal.tenant_id),
        revision=1,
        source=source,
        reason=normalized["reason"],
        request=normalized,
        requested_by=principal.user.id,
        created_at=now,
        expires_at=now + ORDER_VALIDITY,
    )
    db.add(order)
    db.flush()
    evidence: dict[str, Any] = {"captured_at": iso(now), "captured_by": str(principal.user.id)}
    if detection:
        evidence["detection"] = {
            "detection_id": detection["detection_id"],
            "source": detection["source"],
            "rule_id": detection["rule_id"],
            "rule_title": detection["rule_title"],
            "instance": instance,
            "observed_at": detection.get("observed_at"),
            "device_id": str(device.id) if device else None,
            "hostname": device.hostname if device else None,
        }
    supported = 0
    if req["gateway"] and device is not None:
        scope = req["gateway"]["scope"]
        target = instance if scope == "ai_instance" else req["gateway"]["session"] if scope == "ai_session" else None
        cap = ai_governance.capability(device, "lock")
        layer = AiResponseLayer(
            tenant_id=order.tenant_id,
            order_pk=order.id,
            layer="gateway",
            required=cap["supported"],
            unsupported_code=cap["code"],
            device_id=device.id,
            target={"device_id": str(device.id), "scope": scope, "target": target},
            allowed_actions=["lock"],
            preview={"unsupported_text": cap["text"]}
            if not cap["supported"]
            else _gateway_preview(db, principal, device, scope, target),
        )
        if cap["supported"]:
            ai_governance._check_target(scope, target)
        db.add(layer)
        supported += cap["supported"]
    if req["endpoint"] and device is not None and detection is not None:
        cap = ai_containment.capability(device)
        layer = AiResponseLayer(
            tenant_id=order.tenant_id,
            order_pk=order.id,
            layer="endpoint",
            required=cap["supported"],
            unsupported_code=cap["code"],
            device_id=device.id,
            target={"device_id": str(device.id), "instance": instance, "detection_id": detection["detection_id"]},
            allowed_actions=["kill_ai_instance"],
            preview={"unsupported_text": cap["text"]} if not cap["supported"] else {},
        )
        if cap["supported"]:
            # a contenção da 2B: a mesma ordem (ou a que já existe aberta para a instância), com o dryRun
            corder, _created = ai_containment.create(db, principal, device, detection, normalized["reason"], ip)
            layer.containment_order_id = corder.id
        db.add(layer)
        supported += cap["supported"]
    if req["identity"] and identity_row is not None and t is not None:
        env = get_settings().environment
        cap = idr.support(conn, t.action, env)
        if cap["supported"] and t.action == "disable_identity" and not idr.dedicated(conn, identity_row):  # type: ignore[arg-type]
            cap = {
                "supported": False,
                "code": "not_dedicated",
                "text": "Identidade de terceiro ou gerenciada: não suspender; revogue a concessão específica.",
            }
        preview = _identity_preview(db, principal.tenant_id, identity_row, conn, t, release=False)
        if not cap["supported"]:
            preview["unsupported_text"] = cap["text"]
        db.add(
            AiResponseLayer(
                tenant_id=order.tenant_id,
                order_pk=order.id,
                layer="identity",
                required=cap["supported"],
                unsupported_code=cap["code"],
                connector_id=identity_row.connector_id,
                target=idr.target_json(t),
                allowed_actions=[t.action],
                preview=preview,
                identity_state="unsupported" if not cap["supported"] else None,
            )
        )
        evidence["identity"] = {
            "principal": preview["principal"],
            "grant": preview["grant"],
            "grants_total": preview["grants_total"],
            "shared_impact": preview["shared_impact"],
        }
        supported += cap["supported"]
    if supported == 0:
        raise ApiError(
            409, "nothing_to_contain", "no chosen layer is supported for this target: nothing would be contained"
        )
    order.evidence = evidence
    db.flush()
    _audit(db, principal, ip, "prepare", order, layers=[ly.layer for ly in layers_of(db, order) if ly.required])
    return order, True


# ----------------------------------------------------------------------------- autorizar


def approve(
    db: Session,
    principal: Any,
    order: AiResponseOrder,
    *,
    revision: int,
    digest: str,
    ack_shared_impact: bool,
    ip: str | None,
) -> None:
    """Etapa 2: quatro olhos, sobre a revisão e o resumo que o aprovador viu. Depois da execução, autorizar de novo
    (a autorização venceu) permite repetir o que falhou, no mesmo alvo."""
    from openedr.api.security import require_independent_approver

    layers = layers_of(db, order)
    now = utc_now()
    state = order_state(db, order, layers, now)
    executed = order.executed_at is not None
    if state == "order_expired":
        raise ApiError(409, "order_expired", "the order expired before it was executed: prepare a new one")
    if state == "preparing":
        raise ApiError(409, "layer_not_ready", "a layer is still simulating (the endpoint plan): wait for it")
    if state == "prepare_failed":
        raise ApiError(409, "prepare_failed", "a required layer failed to prepare: prepare a new order without it")
    if executed and (state in ("confirmed",) or approval_valid(order, now)):
        raise ApiError(409, "invalid_state", f"the order is {state}")
    if not executed and state not in ("awaiting_approval", "approval_expired"):
        raise ApiError(409, "invalid_state", f"the order is {state}")
    if revision != order.revision:
        raise ApiError(409, "order_changed", "the approval names another revision of this order")
    expected = current_digest(db, order, layers)
    if expected is None or not hmac.compare_digest(expected, digest):
        raise ApiError(409, "order_changed", "the approval is for other content than this order's")
    shared = [a for ly in layers if ly.layer == "identity" and ly.required for a in ly.preview.get("shared_impact", [])]
    if shared and not ack_shared_impact:
        raise ApiError(
            409,
            "shared_impact_unacknowledged",
            "the identity is shared by other agents: acknowledge who else will be interrupted",
        )
    gw = next((ly for ly in layers if ly.layer == "gateway" and ly.required), None)
    if gw is not None and gw.target.get("scope") == "host" and not principal.has_role("admin"):
        raise ApiError(403, "escalation_needs_admin", "a whole-host lock is an escalation: an administrator approves")
    require_independent_approver(db, principal.user, order.requested_by, order.created_at)
    # o endpoint: a mesma autorização da 2B (o alvo e o plano), pelo mesmo aprovador
    for layer in layers:
        if layer.layer != "endpoint" or not layer.required:
            continue
        corder = _containment(db, layer)
        if corder is None:
            continue
        plan, execution = ai_containment.load_actions(db, corder)
        cstate = ai_containment.order_state(corder, plan, execution)
        if cstate in ("awaiting_approval", "approval_expired") or (
            cstate in ("partial", "failed", "expired") and not ai_containment.approval_valid(corder)
        ):
            ai_containment.approve(
                db,
                principal,
                corder,
                device_id=corder.device_id,
                instance=corder.instance,
                digest=corder.plan_digest or ai_containment.plan_digest(corder.instance, ai_containment._kill(plan)),
                ip=ip,
            )
    order.approved_by = principal.user.id
    order.approved_at = now
    order.approval_expires_at = now + APPROVAL_VALIDITY
    order.approved_digest = expected
    order.digest = expected
    order.signature = signature(order)
    _audit(db, principal, ip, "approve", order, digest=expected, again=executed)


# ----------------------------------------------------------------------------- executar


def _require_executable(db: Session, order: AiResponseOrder, now: datetime) -> None:
    if not signature_valid(order):
        raise ApiError(409, "order_signature_invalid", "the order's authorization does not verify: authorize again")
    if not approval_valid(order, now):
        raise ApiError(409, "approval_expired", "the authorization expired: a second operator must authorize again")
    if order.approved_digest != current_digest(db, order, layers_of(db, order)):
        raise ApiError(409, "order_changed", "the order changed after its authorization")


def _execute_layer(db: Session, principal: Any, order: AiResponseOrder, layer: AiResponseLayer, ip: str | None) -> bool:
    """Revalida e age numa camada. True quando a identidade precisa correr (fora da transação)."""
    now = utc_now()
    layer.started_at = now
    layer.attempts += 1
    layer.error_code = layer.error = None
    layer.confirmed_at = layer.latency_ms = None
    if layer.layer == "identity":
        layer.identity_state = "pending"
        layer.accepted_at = layer.checked_at = None
        layer.provider_request_id = layer.confirmed_by = None
        return True
    device = db.get(Device, layer.device_id) if layer.device_id else None
    if device is None or device.tenant_id != order.tenant_id or device.deleted_at is not None:
        raise ApiError(409, "target_changed", "the device is no longer in this organization")
    if layer.layer == "gateway":
        if order.kind == "release":
            lock = _lock(db, layer)
            if lock is None or lock.tenant_id != order.tenant_id:
                raise ApiError(409, "target_changed", "the lock is gone")
            ai_governance.unlock_for_order(
                db,
                principal,
                lock,
                device,
                order_id=order.order_id,
                requested_by=order.requested_by,
                approved_by=order.approved_by,
                reason=order.reason,
                ip=ip,
            )
            return False
        lock, _created = ai_governance.create_lock(
            db,
            principal,
            device,
            scope=layer.target["scope"],
            target=layer.target.get("target"),
            order_id=order.order_id,
            reason=order.reason,
            ip=ip,
            requested_by=order.requested_by,
            approved_by=order.approved_by,
        )
        layer.gateway_lock_id = lock.id
        return False
    corder = _containment(db, layer)
    if corder is None:
        raise ApiError(409, "target_changed", "the containment order is gone")
    ai_containment.execute(db, principal, corder, device, ip)
    return False


def execute(db: Session, principal: Any, order: AiResponseOrder, ip: str | None) -> list[uuid.UUID]:
    """Etapa 3. Devolve as camadas de identidade a correr depois do ``commit`` (em paralelo às ações do agente)."""
    now = utc_now()
    layers = layers_of(db, order)
    state = order_state(db, order, layers, now)
    if order.executed_at is not None:
        return []  # clique repetido: a mesma execução
    if state != "approved":
        raise ApiError(409, "invalid_state", f"the order is {state}")
    _require_executable(db, order, now)
    order.executed_at = now
    order.executed_by = principal.user.id
    run_later: list[uuid.UUID] = []
    for layer in layers:
        if not layer.required:
            continue
        run_later += _run_one(db, principal, order, layer, ip)
    _audit(db, principal, ip, "execute", order, layers=[ly.layer for ly in layers if ly.required])
    return run_later


def _run_one(
    db: Session, principal: Any, order: AiResponseOrder, layer: AiResponseLayer, ip: str | None
) -> list[uuid.UUID]:
    try:
        with db.begin_nested():  # a falha de uma camada não desfaz as outras
            later = _execute_layer(db, principal, order, layer, ip)
    except ApiError as exc:
        layer.started_at = layer.started_at or utc_now()
        layer.error_code, layer.error = exc.code[:64], exc.message[:512]
        if LAYER_RESULTS is not None:
            LAYER_RESULTS.labels(layer.layer, "failed").inc()
        logger.info("ai response layer refused", extra={"layer": layer.layer, "code": exc.code})
        return []
    return [layer.id] if later else []


def retry(db: Session, principal: Any, order: AiResponseOrder, layer_name: str, ip: str | None) -> list[uuid.UUID]:
    """Recuperar: repetir uma camada que falhou, expirou ou ficou parcial, enquanto a autorização vale."""
    now = utc_now()
    if order.executed_at is None:
        raise ApiError(409, "invalid_state", "the order was not executed yet")
    _require_executable(db, order, now)
    layer = next((ly for ly in layers_of(db, order) if ly.layer == layer_name and ly.required), None)
    if layer is None:
        raise ApiError(404, "not_found", "no such required layer in this order")
    state, _detail = layer_state(db, order, layer)
    if state not in ("partial", "failed", "expired"):
        raise ApiError(409, "invalid_state", f"the layer is {state}")
    later = _run_one(db, principal, order, layer, ip)
    _audit(db, principal, ip, "retry", order, layer=layer_name, attempt=layer.attempts)
    return later


def cancel(db: Session, principal: Any, order: AiResponseOrder, ip: str | None) -> None:
    layers = layers_of(db, order)
    state = order_state(db, order, layers)
    if order.executed_at is not None or state in ENDED:
        raise ApiError(409, "invalid_state", f"the order is {state}: what was executed is not undone by cancelling")
    for layer in layers:
        corder = _containment(db, layer) if layer.layer == "endpoint" else None
        if corder is not None:
            plan, execution = ai_containment.load_actions(db, corder)
            if ai_containment.order_state(corder, plan, execution) not in ai_containment.ENDED:
                ai_containment.cancel(db, principal, corder, ip)
    order.cancelled_by = principal.user.id
    order.cancelled_at = utc_now()
    _audit(db, principal, ip, "cancel", order)


# ----------------------------------------------------------------------------- identidade (fora da transação)


def _identity_inputs(
    db: Session, layer: AiResponseLayer, order: AiResponseOrder
) -> tuple[AiConnector | None, idr.Target, dict[str, Any]]:
    conn = db.get(AiConnector, layer.connector_id) if layer.connector_id else None
    if conn is not None and conn.tenant_id != order.tenant_id:
        conn = None
    t = idr.target_from_json(layer.target)
    return conn, t, idr.support(conn, t.action, get_settings().environment)


def _observe(layer: AiResponseLayer) -> None:
    state = layer.identity_state or ""
    if state == "confirmed" and layer.latency_ms is not None and EFFECT_SECONDS is not None:
        EFFECT_SECONDS.labels(layer.layer).observe(layer.latency_ms / 1000)
    if state in ("confirmed", "failed", "expired") and LAYER_RESULTS is not None:
        LAYER_RESULTS.labels(layer.layer, state).inc()


def run_identity(layer_id: uuid.UUID, transport: Any = None) -> None:
    """A camada de identidade (a ação no provedor e a releitura), numa sessão própria: roda depois do ``commit`` que
    soltou as ações do agente, em paralelo a elas."""
    from openedr.db import session_scope

    with session_scope() as db:
        layer = db.execute(
            select(AiResponseLayer).where(AiResponseLayer.id == layer_id).with_for_update()
        ).scalar_one_or_none()
        if layer is None or layer.identity_state != "pending":
            return
        order = db.get(AiResponseOrder, layer.order_pk)
        if order is None or not signature_valid(order):
            layer.identity_state, layer.error_code = "failed", "order_signature_invalid"
            return
        conn, t, cap = _identity_inputs(db, layer, order)
        if not cap["supported"]:
            layer.identity_state, layer.error_code, layer.error = "unsupported", cap["code"], cap["text"]
            return
        now = utc_now()
        try:
            client = idr.client_for(db, conn, now, transport)  # type: ignore[arg-type]
        except idr.ProviderError as exc:
            layer.identity_state, layer.error_code, layer.error = "failed", "no_credential", exc.text
            return
        receipt = idr.execute(client, t, repeat=layer.attempts > 1)
        _apply_receipt(layer, receipt, utc_now())
        _observe(layer)


def _apply_receipt(layer: AiResponseLayer, receipt: idr.Receipt, now: datetime) -> None:
    layer.checked_at = now
    if receipt.state == "failed":
        layer.identity_state, layer.error_code, layer.error = "failed", receipt.error_code, (receipt.error or "")[:512]
        return
    if receipt.provider_request_id:
        layer.provider_request_id = receipt.provider_request_id
    if layer.accepted_at is None:
        layer.accepted_at = now
    layer.identity_state = receipt.state
    if receipt.state == "confirmed":
        layer.confirmed_by = (receipt.confirmed_by or "")[:256]
        layer.confirmed_at = now
        if layer.started_at is not None:
            layer.latency_ms = int((now - to_utc(layer.started_at)).total_seconds() * 1000)
    preview = layer.preview or {}
    layer.residual_validity = preview.get("residual_validity") or idr.RESIDUAL_DEFAULT
    layer.still_possible = list(preview.get("still_possible") or [])


def reconcile(db: Session, principal: Any | None, order: AiResponseOrder, ip: str | None) -> int:
    """Reler o provedor para as escritas aceitas sem confirmação. Passada a janela, o aceito sem releitura vira
    ``expired``: nada é desfeito, e a restrição (se houver) continua no provedor."""
    changed = 0
    now = utc_now()
    for layer in layers_of(db, order):
        if layer.layer != "identity" or layer.identity_state != "accepted":
            continue
        conn, t, cap = _identity_inputs(db, layer, order)
        if not cap["supported"]:
            continue
        try:
            receipt = idr.check(idr.client_for(db, conn, now), t)  # type: ignore[arg-type]
        except idr.ProviderError:
            continue
        if receipt.state == "confirmed":
            _apply_receipt(layer, receipt, now)
            _observe(layer)
            changed += 1
        elif layer.started_at is not None and to_utc(layer.started_at) + IDENTITY_CONFIRM_WINDOW <= now:
            layer.identity_state, layer.error_code = "expired", "confirmation_window"
            layer.checked_at = now
            _observe(layer)
            changed += 1
        else:
            layer.checked_at = now
    if principal is not None:
        _audit(db, principal, ip, "reconcile", order, changed=changed)
    return changed


def reconcile_due() -> int:
    """Manutenção: reconcilia as camadas de identidade aceitas sem confirmação (só com a resposta ligada)."""
    from openedr.ai_identity import sealed
    from openedr.db import session_scope

    if not sealed.response_enabled():
        return 0
    total = 0
    with session_scope() as db:
        ids = db.execute(
            select(AiResponseLayer.order_pk).where(
                AiResponseLayer.layer == "identity", AiResponseLayer.identity_state == "accepted"
            )
        ).scalars()
        for order_pk in set(ids):
            order = db.get(AiResponseOrder, order_pk)
            if order is not None:
                total += reconcile(db, None, order, None)
    return total


# ----------------------------------------------------------------------------- liberar (nova ordem)


def release(
    db: Session, principal: Any, order: AiResponseOrder, *, order_id: str, reason: str, ip: str | None
) -> tuple[AiResponseOrder, bool]:
    """Recuperar: a nova ordem que libera as restrições ainda aplicadas (destravar o gateway, reabilitar a
    identidade suspensa). Passa pelas mesmas etapas: autorização de quatro olhos e execução por camada."""
    if not ORDER_ID_RE.fullmatch(order_id):
        raise ApiError(400, "invalid_order_id", "order_id must be rco- followed by 8 to 40 lowercase letters or digits")
    normalized = {"kind": "release", "releases": order.order_id, "reason": reason.strip()}
    existing = _existing(db, principal.tenant_id, order_id, normalized)
    if existing is not None:
        return existing, False
    if order.kind != "contain" or order.executed_at is None:
        raise ApiError(409, "invalid_state", "only an executed containment order has restrictions to release")
    for other in db.execute(select(AiResponseOrder).where(AiResponseOrder.releases_id == order.id)).scalars():
        if order_state(db, other, layers_of(db, other)) not in ENDED:
            raise ApiError(409, "release_in_progress", f"the release order {other.order_id} is still open")
    now = utc_now()
    plans: list[AiResponseLayer] = []
    for layer in layers_of(db, order):
        if layer.layer == "gateway" and layer.gateway_lock_id:
            lock = _lock(db, layer)
            if lock is None:
                continue
            st = ai_governance.lock_state(lock, _action(db, lock.lock_action_id), _action(db, lock.unlock_action_id))
            if st in ("active", "unlock_failed"):
                plans.append(
                    AiResponseLayer(
                        tenant_id=order.tenant_id,
                        layer="gateway",
                        device_id=layer.device_id,
                        gateway_lock_id=lock.id,
                        target={**layer.target, "lock_id": lock.lock_id},
                        allowed_actions=["unlock"],
                        preview={"lock_state": st},
                    )
                )
        if (
            layer.layer == "identity"
            and layer.target.get("action") == "disable_identity"
            and layer.identity_state in ("accepted", "confirmed")
        ):
            t = idr.target_from_json({**layer.target, "action": "enable_identity"})
            conn = db.get(AiConnector, layer.connector_id) if layer.connector_id else None
            cap = idr.support(conn, t.action, get_settings().environment)
            row = db.execute(
                select(AiPrincipal).where(
                    AiPrincipal.tenant_id == order.tenant_id,
                    AiPrincipal.connector_id == layer.connector_id,
                    AiPrincipal.external_id == t.principal,
                )
            ).scalar_one_or_none()
            preview = _identity_preview(db, order.tenant_id, row, conn, t, release=True) if row else {}
            plans.append(
                AiResponseLayer(
                    tenant_id=order.tenant_id,
                    layer="identity",
                    required=cap["supported"],
                    unsupported_code=cap["code"],
                    connector_id=layer.connector_id,
                    target=idr.target_json(t),
                    allowed_actions=["enable_identity"],
                    preview=preview,
                    identity_state=None if cap["supported"] else "unsupported",
                )
            )
    if not any(p.required for p in plans):
        raise ApiError(409, "nothing_to_release", "no restriction of this order is still applied and releasable")
    rel = AiResponseOrder(
        tenant_id=order.tenant_id,
        order_id=order_id,
        kind="release",
        releases_id=order.id,
        sequence=_next_sequence(db, order.tenant_id),
        revision=1,
        source={**order.source, "releases": order.order_id},
        reason=normalized["reason"],
        request=normalized,
        evidence={"captured_at": iso(now), "releases": order.order_id},
        requested_by=principal.user.id,
        created_at=now,
        expires_at=now + ORDER_VALIDITY,
    )
    db.add(rel)
    db.flush()
    for p in plans:
        p.order_pk = rel.id
        db.add(p)
    db.flush()
    _audit(db, principal, ip, "release_prepare", rel, releases=order.order_id)
    return rel, True


# ----------------------------------------------------------------------------- recibo do agente (gancho)


def on_action_result(db: Session, action: Action) -> None:
    """Chamado ao fechar uma ação ``AiGatewayLock`` ou ``KillProcess`` de instância: marca a hora do efeito
    confirmado na camada (a métrica da ordem ao efeito) e conta o resultado final."""
    if (action.app_id, action.kind) == ("CORE", "AiGatewayLock"):
        lock = db.execute(
            select(AiGatewayLock).where(
                (AiGatewayLock.lock_action_id == action.id) | (AiGatewayLock.unlock_action_id == action.id)
            )
        ).scalar_one_or_none()
        if lock is None or not ai_governance.order_bound(lock):
            return
        layers = db.execute(select(AiResponseLayer).where(AiResponseLayer.gateway_lock_id == lock.id)).scalars().all()
    elif (action.app_id, action.kind) == ("CORE", "KillProcess") and action.payload.get("scope") == "ai_instance":
        corder = db.execute(
            select(AiContainmentOrder).where(AiContainmentOrder.exec_action_id == action.id)
        ).scalar_one_or_none()
        if corder is None:
            return
        layers = (
            db.execute(select(AiResponseLayer).where(AiResponseLayer.containment_order_id == corder.id)).scalars().all()
        )
    else:
        return
    for layer in layers:
        order = db.get(AiResponseOrder, layer.order_pk)
        if order is None or order.executed_at is None or layer.started_at is None:
            continue
        if layer.layer == "gateway" and (order.kind == "release") != (action.id == lock.unlock_action_id):
            continue
        state, _detail = layer_state(db, order, layer)
        if state not in _EXEC_RESULT_STATES or state == "pending":
            continue
        if LAYER_RESULTS is not None:
            LAYER_RESULTS.labels(layer.layer, state).inc()
        if state == "confirmed" and layer.confirmed_at is None:
            at = to_utc(action.completed_at or utc_now())
            layer.confirmed_at = at
            layer.latency_ms = max(0, int((at - to_utc(layer.started_at)).total_seconds() * 1000))
            if EFFECT_SECONDS is not None:
                EFFECT_SECONDS.labels(layer.layer).observe(layer.latency_ms / 1000)


# ----------------------------------------------------------------------------- métricas


def _pct(values: list[int], q: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))  # posto mais próximo
    return ordered[idx]


def metrics(db: Session, tenant_id: uuid.UUID, days: int = 30) -> dict[str, Any]:
    """p50/p95/p99 da execução ao efeito confirmado por camada e da ordem inteira (a camada mais lenta), com as taxas
    de falha; pendência (host offline), expiração e falta de suporte ficam separadas (plano §14)."""
    since = utc_now() - timedelta(days=days)
    orders = (
        db.execute(
            select(AiResponseOrder).where(
                AiResponseOrder.tenant_id == tenant_id,
                AiResponseOrder.executed_at.is_not(None),
                AiResponseOrder.executed_at >= since,
            )
        )
        .scalars()
        .all()
    )
    per: dict[str, dict[str, Any]] = {name: {"latencies": [], **dict.fromkeys(LAYER_STATES, 0)} for name in LAYERS}
    whole: list[int] = []
    for order in orders:
        layers = layers_of(db, order)
        lat = []
        all_ok = True
        for layer in layers:
            state, _ = layer_state(db, order, layer)
            per[layer.layer][state] += 1
            if state == "confirmed" and layer.latency_ms is not None:
                per[layer.layer]["latencies"].append(layer.latency_ms)
                lat.append(layer.latency_ms)
            elif layer.required:
                all_ok = False
        if all_ok and lat:
            whole.append(max(lat))
    out_layers = {}
    for name, d in per.items():
        executed = sum(d[s] for s in ("confirmed", "partial", "failed", "expired", "pending"))
        out_layers[name] = {
            "label": LAYER_LABEL[name],
            "n": len(d["latencies"]),
            "p50_ms": _pct(d["latencies"], 0.50),
            "p95_ms": _pct(d["latencies"], 0.95),
            "p99_ms": _pct(d["latencies"], 0.99),
            "executed": executed,
            "failure_rate": round((d["failed"] + d["partial"]) / executed, 4) if executed else None,
            "pending": d["pending"],
            "expired": d["expired"],
            "unsupported": d["unsupported"],
        }
    p95 = _pct(whole, 0.95)
    return {
        "days": days,
        "target_ms": TARGET_MS,
        "orders": len(orders),
        "order_to_effect": {
            "n": len(whole),
            "p50_ms": _pct(whole, 0.50),
            "p95_ms": p95,
            "p99_ms": _pct(whole, 0.99),
            "within_target": None if p95 is None else p95 <= TARGET_MS,
        },
        "layers": out_layers,
        "note": "Medido do clique em executar ao recibo que prova o efeito; host offline, expiração e camada sem "
        "suporte ficam fora da latência e aparecem em separado.",
    }


# ----------------------------------------------------------------------------- telas


def _who(names: dict[str, str], user_id: uuid.UUID | None) -> dict[str, Any] | None:
    return {"id": str(user_id), "name": names.get(str(user_id))} if user_id else None


_UNTOUCHED_LAYER = {
    "gateway": "As chamadas de ferramenta continuam pelo broker do host.",
    "endpoint": "Nenhum processo da instância é encerrado.",
    "identity": "Nada muda no provedor; as concessões continuam valendo.",
}


def _untouched(db: Session, order: AiResponseOrder, layers: list[AiResponseLayer]) -> list[dict[str, str]]:
    """O que esta ordem **não** toca: camadas fora do escopo ou sem suporte, servidores MCP sem mediação, processos
    protegidos, e o que não volta numa liberação."""
    out: list[dict[str, str]] = []
    present = {ly.layer for ly in layers}
    if order.kind == "release":
        out.append({"layer": "endpoint", "text": "Processos encerrados não voltam: a liberação não os restaura."})
        out.append(
            {
                "layer": "identity",
                "text": "Concessões revogadas não voltam pela plataforma: o administrador do provedor concede de novo.",
            }
        )
        return out
    for name in LAYERS:
        if name not in present:
            hint = (
                " A ordem partiu de uma identidade: sem instância identificada no host."
                if name != "identity" and order.source.get("principal_id")
                else ""
            )
            out.append({"layer": name, "text": f"Fora desta ordem. {_UNTOUCHED_LAYER[name]}{hint}"})
    for ly in layers:
        if not ly.required:
            text_ = ly.preview.get("unsupported_text") or "sem suporte"
            out.append({"layer": ly.layer, "text": f"Sem suporte. {text_} {_UNTOUCHED_LAYER[ly.layer]}"})
            continue
        if ly.layer == "gateway":
            for srv in ly.preview.get("unmediated") or []:
                out.append(
                    {
                        "layer": "gateway",
                        "text": f"Servidor MCP sem mediação ({srv.get('client')}: {srv.get('name')}): a trava não o "
                        "alcança.",
                    }
                )
            if ly.target.get("scope") == "ai_instance":
                out.append(
                    {"layer": "gateway", "text": "Outras instâncias e o terminal humano no mesmo host seguem livres."}
                )
        if ly.layer == "endpoint":
            corder = _containment(db, ly)
            plan = ai_containment.load_actions(db, corder)[0] if corder else None
            kill = ai_containment._kill(plan) or {"processes": []}
            for p in kill["processes"]:
                if p.get("protected"):
                    out.append(
                        {
                            "layer": "endpoint",
                            "text": f"Processo protegido PID {p.get('pid')} ({p.get('comm')}): o agente não o encerra.",
                        }
                    )
            out.append(
                {"layer": "endpoint", "text": "Sessões não envolvidas e serviços compartilhados não são encerrados."}
            )
        if ly.layer == "identity" and ly.target.get("action") != "disable_identity":
            out.append(
                {
                    "layer": "identity",
                    "text": "A identidade continua habilitada; só a concessão escolhida é revogada.",
                }
            )
    return out


def _layer_view(db: Session, order: AiResponseOrder, layer: AiResponseLayer, names: dict[str, str]) -> dict[str, Any]:
    state, detail = layer_state(db, order, layer)
    view: dict[str, Any] = {
        "id": str(layer.id),
        "layer": layer.layer,
        "label": LAYER_LABEL[layer.layer],
        "required": layer.required,
        "state": state,
        "unsupported": None
        if layer.required
        else {"code": layer.unsupported_code, "text": layer.preview.get("unsupported_text")},
        "target": layer.target,
        "allowed_actions": layer.allowed_actions,
        "preview": {k: v for k, v in (layer.preview or {}).items() if k != "unsupported_text"},
        "attempts": layer.attempts,
        "started_at": iso(layer.started_at),
        "confirmed_at": iso(layer.confirmed_at),
        "latency_ms": layer.latency_ms,
        "error": {"code": layer.error_code, "message": layer.error} if layer.error_code else None,
        "detail": {k: v for k, v in detail.items() if k != "receipt"},
        "receipt": None,
        "links": {},
        "device": None,
    }
    if layer.device_id is not None:
        from openedr.api.routes_devices import _online

        device = db.get(Device, layer.device_id)
        if device is not None:
            view["device"] = {"id": str(device.id), "hostname": device.hostname, "online": _online(device)}
    if layer.layer == "gateway":
        lock = _lock(db, layer)
        receipt = detail.get("receipt")
        if lock is not None:
            view["links"] = {"lock_id": str(lock.id)}
            act = _action(db, lock.unlock_action_id if order.kind == "release" else lock.lock_action_id)
            view["delivery"] = (
                None
                if act is None
                else {
                    "id": str(act.id),
                    "state": act.state,
                    "delivered_at": iso(act.delivered_at),
                    "completed_at": iso(act.completed_at),
                    "expires_at": iso(act.expires_at),
                }
            )
            view["receipt"] = {
                "applied": (receipt or {}).get("applied"),
                "probe": (receipt or {}).get("probe"),
                "active_locks": (receipt or {}).get("active_locks"),
                "invalidated_approvals": (receipt or {}).get("invalidated_approvals"),
                "refused_pending": (receipt or {}).get("refused_pending"),
                "in_flight_unknown": (receipt or {}).get("in_flight_unknown") or [],
                "at": (receipt or {}).get("at"),
                "lock_id": lock.lock_id,
                "reused": lock.order_id != order.order_id and order.kind == "contain",
            }
    elif layer.layer == "endpoint":
        corder = _containment(db, layer)
        if corder is not None:
            cview = ai_containment.order_view(db, corder, db.get(Device, corder.device_id), names, _NoPrincipal(), None)
            view["links"] = {"containment_id": str(corder.id)}
            view["preview"] = {
                "state": cview["state"],
                "ready": cview["plan"]["ready"],
                "app": cview["plan"]["app"],
                "processes": cview["plan"]["processes"],
                "protected": cview["plan"]["protected"],
                "digest": cview["plan"]["digest"],
                "expires_at": cview["plan"]["expires_at"],
                "action_state": (cview["plan"]["action"] or {}).get("state"),
                "result_message": (cview["plan"]["action"] or {}).get("result_message"),
            }
            view["receipt"] = cview["receipt"]
            view["delivery"] = cview["execution"]["action"]
    else:
        view["receipt"] = (
            None
            if layer.identity_state in (None, "unsupported")
            else {
                "state": layer.identity_state,
                "provider_request_id": layer.provider_request_id,
                "confirmed_by": layer.confirmed_by,
                "residual_validity": layer.residual_validity,
                "still_possible": layer.still_possible or [],
                "accepted_at": iso(layer.accepted_at),
                "checked_at": iso(layer.checked_at),
            }
        )
    return view


class _NoPrincipal:
    """A visão da 2B dentro da ordem central: as permissões dela não valem aqui (as etapas são da ordem central)."""

    class _U:
        id = None

    user = _U()

    def has_role(self, _minimum: Any) -> bool:
        return False


def order_view(db: Session, order: AiResponseOrder, principal: Any, names: dict[str, str]) -> dict[str, Any]:
    now = utc_now()
    layers = layers_of(db, order)
    state = order_state(db, order, layers, now)
    views = [_layer_view(db, order, ly, names) for ly in layers]
    me = principal.user.id
    responder = principal.has_role("responder")
    executed = order.executed_at is not None
    reapprove = executed and state not in ("confirmed",) and not approval_valid(order, now)
    can_approve_state = state == "awaiting_approval" or (state == "approval_expired" and not executed) or reapprove
    blocker = None
    if can_approve_state:
        blocker = "requester" if order.requested_by == me else "role" if not responder else None
    gw = next((ly for ly in layers if ly.layer == "gateway" and ly.required), None)
    needs_admin = gw is not None and gw.target.get("scope") == "host"
    if can_approve_state and blocker is None and needs_admin and not principal.has_role("admin"):
        blocker = "escalation"
    shared = [a for ly in layers if ly.layer == "identity" and ly.required for a in ly.preview.get("shared_impact", [])]
    retry = {
        v["layer"]: executed
        and responder
        and approval_valid(order, now)
        and v["required"]
        and v["state"] in ("partial", "failed", "expired")
        for v in views
    }
    release_orders = [
        {"id": str(r.id), "order_id": r.order_id, "state": order_state(db, r, layers_of(db, r))}
        for r in db.execute(
            select(AiResponseOrder)
            .where(AiResponseOrder.releases_id == order.id)
            .order_by(AiResponseOrder.created_at.desc())
        ).scalars()
    ]
    releasable = (
        order.kind == "contain"
        and executed
        and responder
        and not any(r["state"] not in ENDED for r in release_orders)
        and any(
            (v["layer"] == "gateway" and v["detail"].get("lock_state") in ("active", "unlock_failed"))
            or (
                v["layer"] == "identity"
                and v["target"].get("action") == "disable_identity"
                and (v["detail"].get("identity_state") in ("accepted", "confirmed"))
            )
            for v in views
        )
    )
    released = None
    if order.releases_id:
        base = db.get(AiResponseOrder, order.releases_id)
        released = {"id": str(base.id), "order_id": base.order_id} if base else None
    latencies = [v["latency_ms"] for v in views if v["required"] and v["state"] == "confirmed"]
    return {
        "id": str(order.id),
        "order_id": order.order_id,
        "kind": order.kind,
        "releases": released,
        "release_orders": release_orders,
        "sequence": order.sequence,
        "revision": order.revision,
        "state": state,
        "reason": order.reason,
        "source": order.source,
        "created_at": iso(order.created_at),
        "expires_at": iso(order.expires_at),
        "requested_by": _who(names, order.requested_by),
        "approval": {
            "by": _who(names, order.approved_by),
            "at": iso(order.approved_at),
            "expires_at": iso(order.approval_expires_at),
            "valid": approval_valid(order, now),
            "digest": order.approved_digest,
            "signature_valid": signature_valid(order) if order.signature else None,
            "needs_admin": needs_admin,
        },
        "digest": current_digest(db, order, layers) if not executed else order.approved_digest,
        "executed": {"by": _who(names, order.executed_by), "at": iso(order.executed_at)} if executed else None,
        "cancelled": {"by": _who(names, order.cancelled_by), "at": iso(order.cancelled_at)}
        if order.cancelled_at
        else None,
        "layers": views,
        "required_layers": [v["layer"] for v in views if v["required"]],
        "untouched": _untouched(db, order, layers),
        "shared_impact": shared,
        "evidence": order.evidence,
        "latency": {
            "order_to_effect_ms": max(latencies) if latencies and state == "confirmed" else None,
            "target_ms": TARGET_MS,
        },
        "permissions": {
            "approve": can_approve_state and blocker is None,
            "approve_blocker": blocker,
            "execute": state == "approved" and responder,
            "cancel": not executed and state not in ENDED and responder,
            "reconcile": executed and responder and any(v["detail"].get("identity_state") == "accepted" for v in views),
            "retry": retry,
            "release": releasable,
        },
        "validity": {
            "order_minutes": int(ORDER_VALIDITY.total_seconds() // 60),
            "approval_minutes": int(APPROVAL_VALIDITY.total_seconds() // 60),
        },
        "automation": {"enabled": AUTOMATION["enabled"]},
    }


def summary_view(db: Session, order: AiResponseOrder, names: dict[str, str]) -> dict[str, Any]:
    layers = layers_of(db, order)
    return {
        "id": str(order.id),
        "order_id": order.order_id,
        "kind": order.kind,
        "sequence": order.sequence,
        "state": order_state(db, order, layers),
        "reason": order.reason,
        "hostname": order.source.get("hostname"),
        "instance": order.source.get("instance"),
        "identity": next(
            (ly.preview.get("principal", {}).get("display_name") for ly in layers if ly.layer == "identity"), None
        ),
        "layers": [{"layer": ly.layer, "state": layer_state(db, order, ly)[0]} for ly in layers],
        "requested_by": _who(names, order.requested_by),
        "approved_by": _who(names, order.approved_by),
        "created_at": iso(order.created_at),
        "executed_at": iso(order.executed_at),
    }


def new_order_id() -> str:
    return ORDER_PREFIX + secrets.token_hex(8)
