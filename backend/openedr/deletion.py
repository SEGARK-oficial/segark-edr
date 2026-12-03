"""Logical delete of detections (``alert``), cases (``investigation_case``) and devices (docs/features/exclusao.md).

Only an administrator deletes and restores, always with a reason (4 to 500 characters). A delete sets ``deleted_at``,
``deleted_by`` and ``delete_reason``; from then on the row is absent for every read of the API (``openedr.models``:
alerts and cases by the session's global criteria, devices by :meth:`Device.visible`), and a GET by id answers 404
``not_found``, the same as an unknown id.

* **No second administrator** (product owner, 27/11/2026): a delete happens at once, by one administrator. The
  tenant's two-administrator mode (``policy_settings.require_second_approval``, second_approval.py) covers risky
  policy publications, the sensitive response actions and the reputation allow list, never a delete.
* **Device**: deleting an ``active`` or ``blocked`` device also revokes it (``revoked``, sessions revoked, like
  ``POST /devices/{id}/revoke``): the platform stops accepting the agent (410 ``device_revoked``). The agent is not
  deactivated on the host: its protection keeps running offline, without reporting. Its detections stay in the queue
  with the hostname. A restore clears the deletion only: the state stays what it was (revoked, deregistered,
  superseded), so the host needs a new enrollment to report again (no "reactivate", by decision). While deleted and
  inside the retention window the device can still get a maintenance token (``routes_maintenance``: the signed,
  offline-verified authorization that uninstalls a tamper-protected agent): the window is the time the owner has to
  uninstall an agent that was deleted before it was uninstalled. Nothing static is stored: each token is minted and
  signed on request.
* **Detection and its case**: a deleted detection leaves its case (``case_id`` cleared, the case kept in
  ``left_case_id``, a line in the case timeline). When it was the case's last detection the case is deleted with it
  (``deleted_with_last_detection``); restoring the detection restores that case and links it back. Deleting a case
  directly frees its detections (they go back to the queue without a case, ``left_case_id`` = the case); restoring
  the case links back those that are still free. A detection that joined another case meanwhile stays there.
* **Purge** (:func:`purge_once`, the API's maintenance loop): rows deleted more than ``deleted_retention_days``
  (default 90) ago are removed for good, in bounded batches, each one audited (``alert.purge``, ``case.purge``,
  ``device.purge``, actor ``system``). A device's purge cascades in PostgreSQL (its detections, actions, tokens…,
  every FK to ``device`` is ``ON DELETE CASCADE`` or ``SET NULL``); a case's purge leaves its detections without a
  case (``ON DELETE SET NULL``). The ClickHouse telemetry of a purged device is NOT deleted: it follows the data
  lake's own retention (TTL).

Audit events (``openedr.audit``): ``<kind>.delete``, ``<kind>.restore``, ``<kind>.purge``; the reason and the previous
state are in ``detail`` (a case deleted with its last detection: ``detail.auto`` and ``detail.alert_id``).
"""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from openedr import audit
from openedr.db import session_scope
from openedr.gateway.identity import revoke_sessions
from openedr.models import (
    INCLUDE_DELETED,
    Alert,
    Device,
    DeviceState,
    InvestigationCase,
    InvestigationCaseEvent,
    User,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

log = logging.getLogger("openedr.deletion")

MODELS: dict[str, Any] = {"alert": Alert, "case": InvestigationCase, "device": Device}
PURGE_BATCH = 200  # rows per kind and cycle: one transaction each, the maintenance loop runs every 30 s
REASON_MIN, REASON_MAX = 4, 500


def retention() -> timedelta:
    return timedelta(days=get_settings().deleted_retention_days)


def purge_at(deleted_at: datetime | None) -> datetime | None:
    return to_utc(deleted_at) + retention() if deleted_at is not None else None


def in_window(row: Any, now: datetime | None = None) -> bool:
    """Deleted and still inside the retention window (restorable; a deleted device can still get a maintenance
    token)."""
    return row.deleted_at is not None and (now or utc_now()) < to_utc(row.deleted_at) + retention()


def load(
    db: Session, tenant_id: uuid.UUID, kind: str, target_id: uuid.UUID, *, deleted: bool, lock: bool = False
) -> Any:
    """The tenant's ``kind`` row ``target_id`` that is (``deleted=True``) or is not deleted, else None."""
    model = MODELS[kind]
    query = (
        select(model)
        .where(model.id == target_id, model.tenant_id == tenant_id)
        .where(model.deleted_at.is_not(None) if deleted else model.deleted_at.is_(None))
        .execution_options(**INCLUDE_DELETED)
    )
    if lock:
        query = query.with_for_update()
    return db.execute(query).scalar_one_or_none()


def deleted_case_ids(db: Session, case_ids: "set[uuid.UUID | None] | list[uuid.UUID | None]") -> set[uuid.UUID]:
    """Among ``case_ids``, the cases that are deleted: an alert linked to one shows no case (``case_deleted``)."""
    wanted = {c for c in case_ids if c is not None}
    if not wanted:
        return set()
    live = set(db.execute(select(InvestigationCase.id).where(InvestigationCase.id.in_(wanted))).scalars())
    return wanted - live


def label_of(kind: str, row: Any) -> str:
    return str(row.hostname if kind == "device" else row.title)[:300]


def snapshot(kind: str, row: Any) -> dict[str, Any]:
    """What the target looked like before the change (audit ``detail.previous``)."""
    if kind == "alert":
        return {
            "title": row.title,
            "severity": row.severity,
            "status": row.status,
            "device_id": str(row.device_id),
            "case_id": str(row.case_id) if row.case_id else None,
            "policy_id": row.policy_id,
        }
    if kind == "case":
        return {"title": row.title, "status": row.status, "priority": row.priority}
    return {"hostname": row.hostname, "state": row.state, "os": row.os, "agent_version": row.agent_version}


@dataclass
class Actor:
    """Who acts: a console user (``user_id``) or the platform (``system``)."""

    tenant_id: uuid.UUID
    user_id: uuid.UUID | None
    ip: str | None = None

    @property
    def audit_fields(self) -> dict[str, Any]:
        if self.user_id is None:
            return {"actor_type": "system", "actor_id": "deletion"}
        return {"actor_type": "user", "actor_id": str(self.user_id)}


def _case_event(db: Session, actor: "Actor", case: InvestigationCase, kind: str, alert: Alert, via: str) -> None:
    """A line in the case timeline (``linked_alert`` / ``unlinked_alert``, as the case page writes them) saying why."""
    user = db.get(User, actor.user_id) if actor.user_id else None
    name = (user.full_name or user.username) if user is not None else "Plataforma"
    case.updated_at = utc_now()
    db.add(
        InvestigationCaseEvent(
            tenant_id=actor.tenant_id,
            case_id=case.id,
            actor_id=actor.user_id,
            actor_name=str(name)[:200],
            kind=kind,
            detail={
                "id": str(alert.id),
                "title": alert.title,
                "device_id": str(alert.device_id),
                "severity": alert.severity,
                "via": via,
            },
        )
    )


def _live_case(db: Session, case_id: uuid.UUID, lock: bool = False) -> InvestigationCase | None:
    query = select(InvestigationCase).where(InvestigationCase.id == case_id)
    return db.execute(query.with_for_update() if lock else query).scalar_one_or_none()


def _leave_case(db: Session, actor: "Actor", alert: Alert, reason: str, deleted_by: uuid.UUID | None) -> dict[str, Any]:
    """The detection being deleted leaves its case; the case goes too when nothing is left in it."""
    case_id = alert.case_id
    if case_id is None:
        return {}
    alert.left_case_id, alert.case_id = case_id, None
    case = _live_case(db, case_id, lock=True)
    if case is None:
        return {"case_id": str(case_id)}
    _case_event(db, actor, case, "unlinked_alert", alert, "alert_deleted")
    db.flush()
    remaining = db.execute(select(func.count()).select_from(Alert).where(Alert.case_id == case.id)).scalar_one()
    if remaining:
        return {"case_id": str(case_id)}
    case.deleted_with_last_detection = True
    apply_delete(
        db,
        actor,
        "case",
        case,
        f"Excluído com a última detecção do caso: {reason}"[:REASON_MAX],
        deleted_by=deleted_by,
        extra={"auto": True, "alert_id": str(alert.id)},
    )
    return {"case_id": str(case_id), "case_deleted": True}


def _free_detections(db: Session, case: InvestigationCase) -> int:
    """The case being deleted frees its live detections: back to the queue without a case, ``left_case_id`` kept."""
    alerts = db.execute(select(Alert).where(Alert.case_id == case.id).with_for_update()).scalars().all()
    for a in alerts:
        a.left_case_id, a.case_id = case.id, None
    return len(alerts)


def _relink(db: Session, actor: "Actor", case: InvestigationCase, alerts: "list[Alert]", via: str) -> int:
    linked = 0
    for a in alerts:
        a.left_case_id = None
        if a.case_id is None:
            a.case_id = case.id
            _case_event(db, actor, case, "linked_alert", a, via)
            linked += 1
    return linked


def apply_delete(
    db: Session,
    actor: Actor,
    kind: str,
    row: Any,
    reason: str,
    *,
    deleted_by: uuid.UUID | None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Delete ``row`` (locked by the caller) now. A live device is revoked first. Audited ``<kind>.delete``."""
    now = utc_now()
    previous = snapshot(kind, row)
    revoked = False
    if kind == "device" and row.state in (DeviceState.ACTIVE.value, DeviceState.BLOCKED.value):
        # Like POST /devices/{id}/revoke: retiring only frees a seat (openedr/seats.py takes no lock for it).
        row.state = DeviceState.REVOKED.value
        row.state_changed_at = now
        revoke_sessions(db, row.id, "revoked_by_operator")
        revoked = True
        audit.record(
            db,
            action="device.revoked",
            tenant_id=actor.tenant_id,
            target_type="device",
            target_id=str(row.id),
            ip=actor.ip,
            detail={"via": "delete", "previous_state": previous["state"]},
            **actor.audit_fields,
        )
    effects: dict[str, Any] = {}
    if kind == "alert":
        effects = _leave_case(db, actor, row, reason, deleted_by)
    elif kind == "case":
        effects = {"alerts_freed": _free_detections(db, row)}
    row.deleted_at, row.deleted_by, row.delete_reason = now, deleted_by, reason
    detail: dict[str, Any] = {"reason": reason, "previous": previous, "purge_at": iso(purge_at(now)), **effects}
    if revoked:
        detail["revoked"] = True
    detail.update(extra or {})
    audit.record(
        db,
        action=f"{kind}.delete",
        tenant_id=actor.tenant_id,
        target_type=kind,
        target_id=str(row.id),
        ip=actor.ip,
        detail=detail,
        **actor.audit_fields,
    )
    return {
        "state": "deleted",
        "kind": kind,
        "id": str(row.id),
        "revoked": revoked,
        "purge_at": iso(purge_at(now)),
        "case_deleted": bool(effects.get("case_deleted")),
    }


def apply_restore(db: Session, actor: Actor, kind: str, row: Any, reason: str) -> dict[str, Any]:
    """Clear the deletion of ``row`` (locked by the caller). A device stays revoked; a detection goes back to the case
    it left (restoring that case when it was deleted along with it); a case takes back its detections still free."""
    previous = {
        "deleted_at": iso(row.deleted_at),
        "deleted_by": str(row.deleted_by) if row.deleted_by else None,
        "delete_reason": row.delete_reason,
        **snapshot(kind, row),
    }
    row.deleted_at = row.deleted_by = row.delete_reason = None
    effects: dict[str, Any] = {}
    if kind == "case":
        row.deleted_with_last_detection = False
        free = list(db.execute(select(Alert).where(Alert.left_case_id == row.id).with_for_update()).scalars())
        effects["alerts_linked"] = _relink(db, actor, row, free, "case_restored")
    elif kind == "alert" and row.left_case_id is not None:
        case = _live_case(db, row.left_case_id, lock=True)
        if case is None:
            gone = load(db, actor.tenant_id, "case", row.left_case_id, deleted=True, lock=True)
            if gone is not None and gone.deleted_with_last_detection and in_window(gone):
                db.flush()  # the case's restore below finds this detection live
                apply_restore(db, actor, "case", gone, reason)
                effects["case_restored"] = str(gone.id)
            else:
                row.left_case_id = None  # its case is gone, purged or deleted on purpose: it stays without one
        else:
            _relink(db, actor, case, [row], "alert_restored")
        if row.case_id is not None:
            effects["case_id"] = str(row.case_id)
    audit.record(
        db,
        action=f"{kind}.restore",
        tenant_id=actor.tenant_id,
        target_type=kind,
        target_id=str(row.id),
        ip=actor.ip,
        detail={"reason": reason, "previous": previous, **effects},
        **actor.audit_fields,
    )
    return {"state": "restored", "kind": kind, "id": str(row.id), **effects}


# ------------------------------------------------------------------------------ purge


def _purge_kind(db: Session, kind: str, cutoff: datetime) -> int:
    model = MODELS[kind]
    rows = (
        db.execute(
            select(model)
            .where(model.deleted_at.is_not(None), model.deleted_at < cutoff)
            .order_by(model.deleted_at, model.id)
            .limit(PURGE_BATCH)
            .with_for_update(skip_locked=True)
            .execution_options(**INCLUDE_DELETED)
        )
        .scalars()
        .all()
    )
    if not rows:
        return 0
    cascaded: dict[uuid.UUID, int] = {}
    if kind == "device":
        # What goes with each device (FK cascade), for the audit: its detections.
        cascaded = dict(
            db.execute(
                select(Alert.device_id, func.count())
                .where(Alert.device_id.in_([r.id for r in rows]))
                .group_by(Alert.device_id)
                .execution_options(**INCLUDE_DELETED)
            ).all()
        )
    for r in rows:
        detail = {
            "label": label_of(kind, r),
            "deleted_at": iso(r.deleted_at),
            "deleted_by": str(r.deleted_by) if r.deleted_by else None,
            "reason": r.delete_reason,
            "previous": snapshot(kind, r),
            "retention_days": get_settings().deleted_retention_days,
        }
        if kind == "device":
            detail["alerts_removed"] = cascaded.get(r.id, 0)
        audit.record(
            db,
            action=f"{kind}.purge",
            actor_type="system",
            actor_id="deletion",
            tenant_id=r.tenant_id,
            target_type=kind,
            target_id=str(r.id),
            detail=detail,
        )
    ids = [r.id for r in rows]
    db.expunge_all()
    db.execute(delete(model).where(model.id.in_(ids)).execution_options(synchronize_session=False))
    return len(ids)


def purge_once(now: datetime | None = None) -> dict[str, int]:
    """One bounded pass of the purge: per kind, at most ``PURGE_BATCH`` rows deleted before ``now - retention``,
    each in its kind's own transaction (one kind failing does not stop the others). Cases first, then alerts, then
    devices (a device's purge takes its remaining detections with it)."""
    cutoff = (now or utc_now()) - retention()
    done: dict[str, int] = {}
    for kind in ("case", "alert", "device"):
        try:
            with session_scope() as db:
                done[kind] = _purge_kind(db, kind, cutoff)
        except Exception:
            log.exception("purge of deleted %s rows failed", kind)
            done[kind] = 0
    return done
