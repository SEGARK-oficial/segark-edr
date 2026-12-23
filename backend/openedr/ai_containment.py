"""Contenção da instância de um agente de IA (governança de IA, fase 2B).

Contrato do agente ``docs/contratos/resposta-remota.md`` §2.1.1 (``KillProcess`` com ``scope: ai_instance``) e plano
``docs/plan/CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md`` §12.1 (AI Kill Switch). Uma ordem nasce de uma detecção
comportamental com ``behavior_ai_instance`` (regras ``by: mark_origin``) e passa por cinco etapas, cada uma com a
sua prova, sem canal novo: tudo é a ação assinada ``CORE/KillProcess`` que o signer já assina e o agente já executa.

1. **Preparar.** A plataforma confere a detecção (o mesmo host, ``ai_instance`` no formato do sistema dele) e a
   capacidade do host (:func:`capability`) e manda o ``KillProcess`` com ``dryRun``. O agente revalida a instância
   (pid, início e boot), classifica a raiz pelo catálogo (só agente, chat, runtime local ou servidor MCP de IA) e
   devolve o plano:
   os processos da árvore, o app e a categoria, e os que uma proteção fixa recusaria.
2. **Autorizar.** Um segundo operador, independente de quem pediu (``security.require_independent_approver``,
   sempre, qualquer que seja a configuração do cliente), autoriza **o mesmo alvo e o mesmo plano** (``instance`` e
   ``plan_digest`` vêm no pedido) dentro da validade do plano (:data:`PLAN_VALIDITY`). Alvo diferente, plano
   diferente ou vencido: recusa. A autorização vale :data:`APPROVAL_VALIDITY`.
3. **Executar.** A mesma ordem sem ``dryRun``, com ``expectExe`` = a imagem da raiz no plano (o agente recusa se a
   imagem mudou) e ``orderId`` = o id da ordem. ``requested_by``/``approved_by`` da ação são os da ordem: o signer
   exige quatro olhos para ``scope: ai_instance`` fora do ``dryRun``.
4. **Confirmar.** O recibo do agente diz, por processo, ``confirmed`` (deixou de existir ou virou zumbi). Sinal aceito
   com processo vivo é falha parcial. Enquanto a ação não chega ao host (offline), a ordem fica **pendente**; se a
   entrega expira, **expirada** (nada foi feito).
5. **Recuperar.** Repetir a ordem pega o que sobrou, enquanto a autorização vale; depois dela, nova autorização.

O estado é sempre derivado das ações e das datas (:func:`order_state`), nunca guardado à parte: o console mostra só
o que o agente confirmou.

**Capacidade.** O agente anuncia ``<policy aiInstanceContainment="1">`` (segark-edr-agent #268, ``d0e81bf``;
contrato ``resposta-remota.md`` §2.1.1). A plataforma decide por esse anúncio, nunca pelo sistema operacional: só
oferece a ação a um host que anuncia a versão 1 ou maior e tem o responder conectado (no Windows, também com
``<capabilities responseV1="true">``, sem o qual ele não recebe nenhum ``KillProcess``). No Windows a instância é
``win:<pid>:<FILETIME>`` e o início vai como texto. Um agente anterior
(inclusive um que já anuncia ``appControlPolicyVersions`` e
``behaviorRulesAbi="3"`` sem o escopo) não recebe a oferta; se recebesse, recusaria o payload inteiro
(``deny_unknown_fields``): nunca age pela metade.
"""

import hashlib
import json
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, aliased

from openedr import audit, behavior, terminal
from openedr.actions import (
    ACTION_ENVELOPE_TTL,
    AI_INSTANCE_PAYLOAD_RE,
    WINDOWS_AI_INSTANCE_RE,
    notify_signer,
    require_platform_payload,
    require_supported,
    supported_on,
    validate_payload,
)
from openedr.device_health import responder_check
from openedr.http import ApiError
from openedr.models import (
    TERMINAL_ACTION_STATES,
    Action,
    ActionEvent,
    ActionState,
    AiContainmentOrder,
    Alert,
    Device,
    DeviceState,
)
from openedr.timeutil import iso, to_utc, utc_now

PLAN_VALIDITY = timedelta(minutes=15)
APPROVAL_VALIDITY = timedelta(minutes=15)
# An order for the same instance is reused (idempotent request) for this long, unless it ended.
REUSE_WINDOW = timedelta(hours=24)
CONTAINMENT_ATTR = "aiInstanceContainment"
MIN_CONTAINMENT = 1

STATES = (
    "planning",
    "plan_failed",
    "plan_expired",
    "awaiting_approval",
    "approved",
    "approval_expired",
    "executing",
    "confirmed",
    "partial",
    "failed",
    "expired",
    "cancelled",
)
# The order can no longer move without a new order.
# The most orders a filter by state looks at (the newest): the ones waiting for a person live for minutes.
STATE_SCAN_MAX = 5_000
STATES = (
    "planning", "awaiting_approval", "plan_expired", "plan_failed", "approved", "approval_expired", "executing",
    "confirmed", "partial", "failed", "expired", "cancelled",
)  # fmt: skip
ENDED = frozenset({"plan_failed", "plan_expired", "confirmed", "cancelled"})
_PENDING = frozenset(
    {ActionState.REQUESTED.value, ActionState.QUEUED.value, ActionState.DELIVERED.value, ActionState.ACCEPTED.value}
)


# ----------------------------------------------------------------------------- capability


def capability(device: Device) -> dict[str, Any]:
    """Whether the console may offer the containment on this host, and why not (``code`` + pt-BR ``text``)."""

    def no(code: str, text: str) -> dict[str, Any]:
        return {"supported": False, "code": code, "text": text}

    if device.state != DeviceState.ACTIVE.value:
        return no("inactive", "O dispositivo não está ativo.")
    snap = device.status_snapshot or {}
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    try:
        announced = int(str(policy.get(CONTAINMENT_ATTR) or "0").strip())
    except ValueError:
        announced = 0
    if announced < MIN_CONTAINMENT:
        return no(
            "agent_too_old",
            "O agente deste host não anuncia a contenção da instância de IA (aiInstanceContainment). "
            "Atualize o agente para conter a instância.",
        )
    if not supported_on(device.os, "CORE", "KillProcess", snap.get("capabilities") or {}):
        return no("agent_too_old", "O agente deste host não anuncia a resposta remota (responseV1). Atualize o agente.")
    check = responder_check(device)
    if check.state == "bad":
        return no("responder_unavailable", "O responder deste host está indisponível: a ação falharia.")
    return {"supported": True, "code": None, "text": None}


def require_capability(device: Device) -> None:
    cap = capability(device)
    if not cap["supported"]:
        raise ApiError(409, f"ai_containment_{cap['code']}", cap["text"])


# ----------------------------------------------------------------------------- detection


def find_detection(db: Session, tenant_id: uuid.UUID, device: Device, detection_id: str) -> dict[str, Any]:
    """The detection the order starts from, on this very device: a behaviour observation (``ev_av``) or an alert
    of a promoted rule. Its ``ai_instance`` must be a process of the device's platform. 404 when the device
    has no such detection, 409 when it has no instance (another scope)."""
    if not behavior.valid_detection_id(detection_id):
        raise ApiError(400, "invalid_request", "detection_id must be bhv-<16 hex>")
    found = _observation(str(tenant_id), str(device.id), detection_id) or _alert(db, tenant_id, device, detection_id)
    if found is None:
        raise ApiError(404, "detection_not_found", "no behavioural detection with this id on this device")
    instance = found["instance"]
    if not instance:
        raise ApiError(
            409,
            "no_ai_instance",
            "this detection has no AI instance (only the mark_origin rules carry one): nothing to contain",
        )
    expected = WINDOWS_AI_INSTANCE_RE if device.os == "windows" else AI_INSTANCE_PAYLOAD_RE
    if not expected.fullmatch(instance):
        raise ApiError(
            409, "ai_containment_invalid_instance", "the instance is not a process of this device's platform"
        )
    return found


def _observation(tenant: str, device_id: str, detection_id: str) -> dict[str, Any] | None:
    from openedr import clickhouse
    from openedr.search import Query, clickhouse_db

    q = Query(tenant)
    q.where += [
        f"kind = '{behavior.OBSERVATION_KIND}'",
        f"device_id = {q.bind(device_id, 'String')}",
        f"detection_id = {q.bind(detection_id, 'String')}",
    ]
    sql = (
        "SELECT rule_id, rule_title, behavior_scope, behavior_ai_instance, observed_at "  # noqa: S608
        f"FROM {clickhouse_db()}.ev_av FINAL WHERE {' AND '.join(q.where)} ORDER BY observed_at DESC LIMIT 1"
    )
    rows = clickhouse.tenant_query(tenant, sql, q.params).result_rows
    if not rows:
        return None
    rule_id, title, scope, instance, observed_at = rows[0]
    view = behavior.observation_view(
        {
            "rule_id": str(rule_id),
            "rule_title": str(title),
            "behavior_scope": str(scope),
            "behavior_ai_instance": str(instance),
        }
    )
    return {
        "source": "observation",
        "alert_id": None,
        "rule_id": view["rule_id"],
        "rule_title": view["rule_title"],
        "instance": view["ai_instance"],
        "observed_at": iso(observed_at),
    }


def _alert(db: Session, tenant_id: uuid.UUID, device: Device, detection_id: str) -> dict[str, Any] | None:
    alert = db.execute(
        select(Alert)
        .where(
            Alert.tenant_id == tenant_id,
            Alert.device_id == device.id,
            Alert.summary["behavior"]["detection_id"].astext == detection_id,
        )
        .order_by(Alert.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if alert is None:
        return None
    b = (alert.summary or {}).get("behavior") or {}
    return {
        "source": "alert",
        "alert_id": alert.id,
        "rule_id": str(alert.policy_id or "")[:32],
        "rule_title": str(b.get("rule_title") or alert.title or "")[:128],
        "instance": behavior.ai_instance(b.get("behavior_ai_instance")),
        "observed_at": iso(alert.created_at),
    }


# ----------------------------------------------------------------------------- state


def _kill(action: Action | None) -> dict[str, Any] | None:
    kill = (action.result or {}).get("kill") if action is not None else None
    return kill if isinstance(kill, dict) else None


def plan_digest(instance: str, kill: dict[str, Any] | None) -> str | None:
    """What the approver saw: the instance and the plan's processes (pid, start, image), hashed."""
    if kill is None:
        return None
    procs = sorted(
        ((p.get("pid"), p.get("startTime"), p.get("exe") or "", p.get("protected") or "") for p in kill["processes"]),
        key=lambda p: (p[0], str(p[1]), *p[2:]),
    )
    blob = json.dumps({"instance": instance, "processes": procs}, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def _plan_ready(plan: Action | None) -> bool:
    kill = _kill(plan)
    return (
        plan is not None
        and plan.state == ActionState.SUCCEEDED.value
        and kill is not None
        and kill["dry_run"]
        and len(kill["processes"]) > 0
    )


def plan_expires_at(plan: Action | None) -> datetime | None:
    if plan is None or plan.completed_at is None:
        return None
    return to_utc(plan.completed_at) + PLAN_VALIDITY


def order_state(
    order: AiContainmentOrder, plan: Action | None, execution: Action | None, now: datetime | None = None
) -> str:
    """The order's state, from its actions and dates only."""
    now = now or utc_now()
    if order.cancelled_at is not None:
        return "cancelled"
    if execution is not None:
        if execution.state in _PENDING:
            return "executing"
        kill = _kill(execution)
        if execution.state == ActionState.SUCCEEDED.value:
            complete = kill is None or kill.get("complete") is not False
            if complete and (kill is None or kill.get("confirmed", 0) >= kill["processes_total"]):
                return "confirmed"
            return "partial"
        if execution.state == ActionState.EXPIRED.value and execution.delivered_at is None:
            return "expired"
        if kill is not None and kill.get("executed") and any(p.get("killed") for p in kill["processes"]):
            return "partial"
        return "failed"
    if order.approved_at is not None:
        if order.approval_expires_at is not None and to_utc(order.approval_expires_at) <= now:
            return "approval_expired"
        return "approved"
    if plan is None or plan.state in _PENDING:
        return "planning"
    if _plan_ready(plan):
        expires = plan_expires_at(plan)
        return "plan_expired" if expires is not None and expires <= now else "awaiting_approval"
    if plan.state == ActionState.EXPIRED.value and plan.delivered_at is None:
        return "plan_expired"
    return "plan_failed"


def in_state(
    db: Session, tenant_id: uuid.UUID, state: str, device_id: uuid.UUID | None = None
) -> list[tuple[AiContainmentOrder, str]]:
    """The orders in ``state`` now, newest first, with the hostname (visible devices): the list of
    ``GET /api/ai/containments?state=`` and the count of the overview. One query; the state comes from
    :func:`order_state`, and the SQL only leaves out what cannot be in it."""
    plan, execution = aliased(Action), aliased(Action)
    query = (
        select(AiContainmentOrder, Device.hostname, plan, execution)
        .join(Device, Device.id == AiContainmentOrder.device_id)
        .outerjoin(plan, plan.id == AiContainmentOrder.plan_action_id)
        .outerjoin(execution, execution.id == AiContainmentOrder.exec_action_id)
        .where(AiContainmentOrder.tenant_id == tenant_id, Device.visible())
        .order_by(AiContainmentOrder.created_at.desc(), AiContainmentOrder.id.desc())
        .limit(STATE_SCAN_MAX)
    )
    if device_id is not None:
        query = query.where(AiContainmentOrder.device_id == device_id)
    if state != "cancelled":
        query = query.where(AiContainmentOrder.cancelled_at.is_(None))
    if state == "awaiting_approval":
        query = query.where(
            AiContainmentOrder.approved_at.is_(None),
            AiContainmentOrder.exec_action_id.is_(None),
            plan.state == ActionState.SUCCEEDED.value,
            or_(plan.completed_at.is_(None), plan.completed_at > utc_now() - PLAN_VALIDITY),
        )
    now = utc_now()
    return [(o, host) for o, host, p, e in db.execute(query) if order_state(o, p, e, now) == state]


def approval_valid(order: AiContainmentOrder, now: datetime | None = None) -> bool:
    now = now or utc_now()
    return (
        order.approved_at is not None
        and order.approval_expires_at is not None
        and to_utc(order.approval_expires_at) > now
    )


def load_actions(db: Session, order: AiContainmentOrder) -> tuple[Action | None, Action | None]:
    plan = db.get(Action, order.plan_action_id) if order.plan_action_id else None
    execution = db.get(Action, order.exec_action_id) if order.exec_action_id else None
    return plan, execution


# ----------------------------------------------------------------------------- operations


def _payload(order: AiContainmentOrder, operator: str, *, dry_run: bool) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "pid": order.pid,
        "startTime": str(order.start_time) if order.instance.startswith("win:") else order.start_time,
        "tree": True,
        "scope": "ai_instance",
        "instance": order.instance,
        "orderId": str(order.id),
        "operator": operator,
    }
    if dry_run:
        raw["dryRun"] = True
    elif order.expect_exe:
        raw["expectExe"] = order.expect_exe
    payload, _role, _approval = validate_payload("CORE", "KillProcess", raw, internal=True)
    return payload


def _queue(
    db: Session,
    order: AiContainmentOrder,
    device: Device,
    principal: Any,
    *,
    dry_run: bool,
    reason: str,
) -> Action:
    require_supported(device.os, "CORE", "KillProcess", device.status_snapshot.get("capabilities") or {})
    payload = _payload(order, terminal.operator_name(principal.user), dry_run=dry_run)
    require_platform_payload(
        device.os, "CORE", "KillProcess", payload, device.status_snapshot.get("capabilities") or {}
    )
    action = Action(
        tenant_id=order.tenant_id,
        device_id=device.id,
        app_id="CORE",
        kind="KillProcess",
        payload=payload,
        reason=reason[:500],
        # The order's requester and approver: the signer signs a non-dryRun ai_instance only with four eyes.
        requested_by=order.requested_by if not dry_run else principal.user.id,
        approved_by=None if dry_run else order.approved_by,
        approved_at=None if dry_run else order.approved_at,
        state=ActionState.QUEUED.value,
        expires_at=utc_now() + ACTION_ENVELOPE_TTL,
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
            detail={"reason": action.reason, "ai_containment_order": str(order.id), "dry_run": dry_run},
        )
    )
    notify_signer(db)
    return action


def _audit(db: Session, principal: Any, ip: str | None, what: str, order: AiContainmentOrder, **detail: Any) -> None:
    audit.record(
        db,
        action=f"ai_containment.{what}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="ai_containment_order",
        target_id=str(order.id),
        ip=ip,
        detail={"device": str(order.device_id), "instance": order.instance, **detail},
    )


def open_order(db: Session, tenant_id: uuid.UUID, device: Device, instance: str) -> AiContainmentOrder | None:
    """The order already made for this instance (a repeated request returns it), unless it ended."""
    since = utc_now() - REUSE_WINDOW
    rows = (
        db.execute(
            select(AiContainmentOrder)
            .where(
                AiContainmentOrder.tenant_id == tenant_id,
                AiContainmentOrder.device_id == device.id,
                AiContainmentOrder.instance == instance,
                AiContainmentOrder.created_at >= since,
            )
            .order_by(AiContainmentOrder.created_at.desc())
        )
        .scalars()
        .all()
    )
    for order in rows:
        plan, execution = load_actions(db, order)
        if order_state(order, plan, execution) not in ENDED:
            return order
    return None


def create(
    db: Session, principal: Any, device: Device, detection: dict[str, Any], reason: str, ip: str | None
) -> tuple[AiContainmentOrder, bool]:
    """Step 1: the order and its dryRun. Returns (order, created)."""
    require_capability(device)
    existing = open_order(db, principal.tenant_id, device, detection["instance"])
    if existing is not None:
        return existing, False
    _kboot, pid, ticks = detection["instance"].split(":")
    order = AiContainmentOrder(
        tenant_id=principal.tenant_id,
        device_id=device.id,
        detection_id=detection["detection_id"],
        detection_source=detection["source"],
        alert_id=detection.get("alert_id"),
        rule_id=detection["rule_id"][:32],
        rule_title=detection["rule_title"][:128],
        instance=detection["instance"],
        pid=int(pid),
        start_time=int(ticks),
        reason=reason,
        requested_by=principal.user.id,
        attempts=0,
    )
    db.add(order)
    db.flush()
    plan = _queue(
        db, order, device, principal, dry_run=True, reason=f"Simulação da contenção da instância de IA: {reason}"
    )
    order.plan_action_id = plan.id
    _audit(db, principal, ip, "prepare", order, detection_id=order.detection_id, plan_action=str(plan.id))
    return order, True


def approve(
    db: Session,
    principal: Any,
    order: AiContainmentOrder,
    *,
    device_id: uuid.UUID,
    instance: str,
    digest: str,
    ip: str | None,
) -> None:
    """Step 2: four eyes, on the same target and plan, inside the plan's validity."""
    from openedr.api.security import require_independent_approver

    plan, execution = load_actions(db, order)
    state = order_state(order, plan, execution)
    if state == "plan_expired":
        raise ApiError(409, "plan_expired", "the plan is older than its validity: prepare the containment again")
    if state not in ("awaiting_approval", "approval_expired", "partial", "failed", "expired"):
        raise ApiError(409, "invalid_state", f"the order is {state}")
    if state in ("partial", "failed", "expired") and approval_valid(order):
        raise ApiError(409, "invalid_state", "the order is still authorized: repeat it")
    if device_id != order.device_id or instance != order.instance:
        raise ApiError(409, "target_mismatch", "the approval names another device or instance than this order")
    expected = order.plan_digest if order.approved_at is not None else plan_digest(order.instance, _kill(plan))
    if expected is None or digest != expected:
        raise ApiError(409, "plan_changed", "the approval is for another plan than this order's")
    require_independent_approver(db, principal.user, order.requested_by, order.created_at)
    now = utc_now()
    if order.approved_at is None:
        kill = _kill(plan) or {"processes": []}
        root = next((p for p in kill["processes"] if p.get("pid") == order.pid), None)
        order.plan_digest = expected
        order.expect_exe = (root or {}).get("exe")
    order.approved_by = principal.user.id
    order.approved_at = now
    order.approval_expires_at = now + APPROVAL_VALIDITY
    _audit(db, principal, ip, "approve", order, plan_digest=expected, expires_at=iso(order.approval_expires_at))


def execute(db: Session, principal: Any, order: AiContainmentOrder, device: Device, ip: str | None) -> Action:
    """Steps 3 and 5: the order without dryRun (again, for what survived), while the approval holds."""
    plan, execution = load_actions(db, order)
    state = order_state(order, plan, execution)
    if state == "executing" and execution is not None:
        return execution  # a repeated click: the same action
    if state not in ("approved", "partial", "failed", "expired"):
        raise ApiError(409, "invalid_state", f"the order is {state}")
    if not approval_valid(order):
        raise ApiError(409, "approval_expired", "the authorization expired: a second operator must authorize again")
    require_capability(device)
    action = _queue(db, order, device, principal, dry_run=False, reason=f"Contenção da instância de IA: {order.reason}")
    order.exec_action_id = action.id
    order.attempts += 1
    _audit(
        db,
        principal,
        ip,
        "execute" if order.attempts == 1 else "retry",
        order,
        action=str(action.id),
        attempt=order.attempts,
    )
    return action


def cancel(db: Session, principal: Any, order: AiContainmentOrder, ip: str | None) -> None:
    from openedr.actions import transition

    plan, execution = load_actions(db, order)
    state = order_state(order, plan, execution)
    if state in ENDED:
        raise ApiError(409, "invalid_state", f"the order is {state}")
    for action in (plan, execution):
        if action is None or action.state in {s.value for s in TERMINAL_ACTION_STATES}:
            continue
        if action.state not in (ActionState.REQUESTED.value, ActionState.QUEUED.value):
            raise ApiError(409, "too_late", "an action of this order already reached the host")
        transition(db, action, ActionState.CANCELLED, actor=principal.actor)
    order.cancelled_by = principal.user.id
    order.cancelled_at = utc_now()
    _audit(db, principal, ip, "cancel", order)


# ----------------------------------------------------------------------------- views


def _action_brief(action: Action | None) -> dict[str, Any] | None:
    if action is None:
        return None
    r = action.result or {}
    return {
        "id": str(action.id),
        "state": action.state,
        "created_at": iso(action.created_at),
        "delivered_at": iso(action.delivered_at),
        "completed_at": iso(action.completed_at),
        "expires_at": iso(action.expires_at),
        "result_status": r.get("result_status"),
        "result_message": r.get("result_message"),
        "result_reason": r.get("result_reason"),
    }


def _processes(kill: dict[str, Any] | None, root_pid: int) -> list[dict[str, Any]]:
    if kill is None:
        return []
    return [{**p, "root": p.get("pid") == root_pid} for p in kill["processes"]]


def history(db: Session, order: AiContainmentOrder) -> list[dict[str, Any]]:
    """Every action of this order (the plan and each attempt), oldest first."""
    rows = (
        db.execute(
            select(Action)
            .where(
                Action.tenant_id == order.tenant_id,
                Action.device_id == order.device_id,
                Action.app_id == "CORE",
                Action.kind == "KillProcess",
                Action.payload["orderId"].astext == str(order.id),
            )
            .order_by(Action.created_at)
        )
        .scalars()
        .all()
    )
    return [{**(_action_brief(a) or {}), "dry_run": a.payload.get("dryRun") is True} for a in rows]


def order_view(
    db: Session,
    order: AiContainmentOrder,
    device: Device | None,
    names: dict[str, str],
    principal: Any,
    online: bool | None,
) -> dict[str, Any]:
    plan, execution = load_actions(db, order)
    now = utc_now()
    state = order_state(order, plan, execution, now)
    plan_kill, exec_kill = _kill(plan), _kill(execution)
    me = principal.user.id
    who = lambda u: {"id": str(u), "name": names.get(str(u))} if u else None  # noqa: E731
    is_requester = order.requested_by == me
    can_approve_state = state in ("awaiting_approval", "approval_expired") or (
        state in ("partial", "failed", "expired") and not approval_valid(order, now)
    )
    permissions = {
        "approve": can_approve_state and principal.has_role("responder") and not is_requester,
        "approve_blocker": (
            None
            if not can_approve_state
            else "requester"
            if is_requester
            else "role"
            if not principal.has_role("responder")
            else None
        ),
        "execute": state in ("approved", "partial", "failed", "expired")
        and approval_valid(order, now)
        and principal.has_role("responder"),
        "cancel": state not in ENDED and state != "executing" and principal.has_role("responder"),
    }
    receipt = None
    if exec_kill is not None:
        procs = _processes(exec_kill, order.pid)
        confirmed = sum(1 for p in procs if p.get("confirmed") is True)
        # processos que não couberam na lista: o agente só diz quantos confirmou no total
        confirmed = max(confirmed, min(exec_kill.get("confirmed") or 0, exec_kill["processes_total"]))
        receipt = {
            "processes": procs,
            "processes_total": exec_kill["processes_total"],
            "confirmed": confirmed,
            "survivors": exec_kill["processes_total"] - confirmed,
            "spared": exec_kill.get("spared"),
            "complete": exec_kill.get("complete"),
            "executed": exec_kill["executed"],
        }
    return {
        "id": str(order.id),
        "state": state,
        "device": {
            "id": str(order.device_id),
            "hostname": device.hostname if device else None,
            "os": device.os if device else None,
            "online": online,
        },
        "detection": {
            "id": order.detection_id,
            "source": order.detection_source,
            "alert_id": str(order.alert_id) if order.alert_id else None,
            "rule_id": order.rule_id,
            "rule_title": order.rule_title,
        },
        "instance": order.instance,
        "pid": order.pid,
        "start_time": str(order.start_time) if order.start_time >= 2**53 else order.start_time,
        "reason": order.reason,
        "requested_by": who(order.requested_by),
        "created_at": iso(order.created_at),
        "plan": {
            "action": _action_brief(plan),
            "ready": _plan_ready(plan),
            "app": (plan_kill or {}).get("app"),
            "processes": _processes(plan_kill, order.pid),
            "processes_total": (plan_kill or {}).get("processes_total", 0),
            "protected": max(
                sum(1 for p in (plan_kill or {"processes": []})["processes"] if p.get("protected")),
                (plan_kill or {}).get("spared") or 0,
            ),
            "complete": (plan_kill or {}).get("complete"),
            "digest": order.plan_digest or plan_digest(order.instance, plan_kill),
            "expires_at": iso(plan_expires_at(plan)),
        },
        "approval": {
            "by": who(order.approved_by),
            "at": iso(order.approved_at),
            "expires_at": iso(order.approval_expires_at),
            "valid": approval_valid(order, now),
            "expect_exe": order.expect_exe,
        },
        "execution": {"action": _action_brief(execution), "attempts": order.attempts},
        "receipt": receipt,
        "cancelled": {"by": who(order.cancelled_by), "at": iso(order.cancelled_at)} if order.cancelled_at else None,
        "permissions": permissions,
        "validity": {
            "plan_minutes": int(PLAN_VALIDITY.total_seconds() // 60),
            "approval_minutes": int(APPROVAL_VALIDITY.total_seconds() // 60),
        },
    }


def summary_view(db: Session, order: AiContainmentOrder, hostname: str | None, names: dict[str, str]) -> dict[str, Any]:
    plan, execution = load_actions(db, order)
    kill = _kill(plan) or {}
    exec_kill = _kill(execution)
    return {
        "id": str(order.id),
        "state": order_state(order, plan, execution),
        "device_id": str(order.device_id),
        "hostname": hostname,
        "instance": order.instance,
        "app": kill.get("app"),
        "rule_id": order.rule_id,
        "rule_title": order.rule_title,
        "requested_by": {"id": str(order.requested_by), "name": names.get(str(order.requested_by))}
        if order.requested_by
        else None,
        "approved_by": {"id": str(order.approved_by), "name": names.get(str(order.approved_by))}
        if order.approved_by
        else None,
        "created_at": iso(order.created_at),
        "attempts": order.attempts,
        "confirmed": exec_kill.get("confirmed") if exec_kill else None,
        "processes": (exec_kill or kill).get("processes_total") or 0,
    }
