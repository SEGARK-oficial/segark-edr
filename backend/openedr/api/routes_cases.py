"""Persistent investigations for the console. Every reference is resolved in the caller's organization."""

import hashlib
import uuid
from pathlib import PurePath
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile
from pydantic import BaseModel, Field, StringConstraints, model_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from openedr import audit, auto_cases, deletion
from openedr.api.paging import decode_cursor, encode_cursor, parse_time
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import (
    Action,
    ActionEvent,
    Alert,
    CaseAttachment,
    CaseCorrelation,
    Device,
    InvestigationCase,
    InvestigationCaseEvent,
    Role,
    User,
)
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["cases"])
DETAIL_LIMIT = 100
ASSIGNEE_ROLES = (Role.ANALYST.value, Role.RESPONDER.value, Role.ADMIN.value)
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
Priority = Literal["critical", "high", "medium", "low"]
Classification = Literal["confirmed", "authorized", "false_positive", "inconclusive"]


def display_name(user: User) -> str:
    return user.full_name or user.username


def assignee(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    user = db.scalar(
        select(User).where(
            User.id == user_id,
            User.tenant_id == principal.tenant_id,
            User.disabled.is_(False),
            User.is_service.is_(False),
            User.role.in_(ASSIGNEE_ROLES),
        )
    )
    if user is None:
        raise ApiError(400, "invalid_assignee", "assignee must be an active SOC user in this organization")
    return user


@router.get("/triage/assignees")
def list_assignees(
    q: Annotated[str, Query(max_length=128)] = "",
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    base = select(User).where(
        User.tenant_id == principal.tenant_id,
        User.disabled.is_(False),
        User.is_service.is_(False),
        User.role.in_(ASSIGNEE_ROLES),
    )
    if term := q.strip():
        base = base.where(
            or_(User.full_name.icontains(term, autoescape=True), User.username.icontains(term, autoescape=True))
        )
    users = db.scalars(base.order_by(User.username, User.id).offset(offset).limit(26)).all()
    return {
        "items": [{"id": str(u.id), "name": display_name(u)} for u in users[:25]],
        "next_offset": offset + 25 if len(users) > 25 else None,
    }


def get_case(db: Session, principal: Principal, case_id: uuid.UUID, *, lock: bool = False) -> InvestigationCase:
    stmt = select(InvestigationCase).where(
        InvestigationCase.tenant_id == principal.tenant_id, InvestigationCase.id == case_id
    )
    case = db.scalar(stmt.with_for_update() if lock else stmt)
    if case is None:
        raise ApiError(404, "not_found", "case not found")
    return case


def require_open(case: InvestigationCase) -> None:
    if case.status != "open":
        raise ApiError(409, "case_closed", "reopen this case before making changes")


def record_event(
    db: Session, principal: Principal, request: Request, case: InvestigationCase, kind: str, detail: dict[str, Any]
) -> InvestigationCaseEvent:
    case.updated_at = utc_now()
    event = InvestigationCaseEvent(
        tenant_id=principal.tenant_id,
        case_id=case.id,
        actor_id=principal.user.id,
        actor_name=display_name(principal.user),
        kind=kind,
        detail=detail,
    )
    db.add(event)
    audit.record(
        db,
        action=f"case.{kind}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="case",
        target_id=str(case.id),
        ip=client_ip(request),
        detail={k: v for k, v in detail.items() if k not in {"body", "resolution"}},
    )
    return event


def case_view(case: InvestigationCase, name: str | None, auto: bool = False) -> dict[str, Any]:
    return {
        # Opened by the automatic correlation (openedr/auto_cases.py), not by an analyst.
        "auto": auto,
        "id": str(case.id),
        "title": case.title,
        "status": case.status,
        "priority": case.priority,
        "assignee_id": str(case.assignee_id) if case.assignee_id else None,
        "assignee_name": name,
        "created_at": iso(case.created_at),
        "updated_at": iso(case.updated_at),
        "closed_at": iso(case.closed_at) if case.closed_at else None,
        "classification": case.classification,
        "resolution": case.resolution,
    }


def case_response(db: Session, case: InvestigationCase) -> dict[str, Any]:
    user = db.get(User, case.assignee_id) if case.assignee_id else None
    name = display_name(user) if user and user.tenant_id == case.tenant_id else None
    return case_view(case, name, auto_cases.is_auto(db, case.id))


@router.get("/cases")
def list_cases(
    status: Literal["open", "closed", "all"] = "open",
    q: Annotated[str, Query(max_length=160)] = "",
    cursor: str | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    c = InvestigationCase
    base = (
        select(c, User, CaseCorrelation.auto)
        .outerjoin(User, and_(User.id == c.assignee_id, User.tenant_id == c.tenant_id))
        .outerjoin(CaseCorrelation, CaseCorrelation.case_id == c.id)
        .where(c.tenant_id == principal.tenant_id)
    )
    if status != "all":
        base = base.where(c.status == status)
    if term := q.strip():
        base = base.where(c.title.icontains(term, autoescape=True))
    if after := decode_cursor(cursor, 2):
        at = parse_time(after[0], "cursor")
        try:
            last_id = uuid.UUID(after[1])
        except ValueError as exc:
            raise ApiError(400, "invalid_cursor", "malformed cursor") from exc
        if at is None:
            raise ApiError(400, "invalid_cursor", "malformed cursor")
        base = base.where(or_(c.updated_at < at, and_(c.updated_at == at, c.id < last_id)))
    rows = db.execute(base.order_by(c.updated_at.desc(), c.id.desc()).limit(51)).all()
    return {
        "items": [case_view(case, display_name(user) if user else None, bool(auto)) for case, user, auto in rows[:50]],
        "next_cursor": encode_cursor(iso(rows[49][0].updated_at), str(rows[49][0].id)) if len(rows) > 50 else None,
    }


class CaseCreate(BaseModel):
    title: Title
    priority: Priority = "medium"
    assignee_id: uuid.UUID | None = None
    alert_id: uuid.UUID | None = None


# One request links at most this many detections: each one adds an event to the case and an audit record.
LINK_MAX = 100


class AlertReference(BaseModel):
    """The detection to link (`alert_id`) or several of them (`alert_ids`), never both."""

    alert_id: uuid.UUID | None = None
    alert_ids: list[uuid.UUID] | None = Field(default=None, min_length=1, max_length=LINK_MAX)

    @model_validator(mode="after")
    def _one_form(self) -> "AlertReference":
        if (self.alert_id is None) == (self.alert_ids is None):
            raise ValueError("send alert_id or alert_ids")
        return self


class CaseNote(BaseModel):
    body: Note


class CasePriority(BaseModel):
    priority: Priority


class CaseAssignment(BaseModel):
    assignee_id: uuid.UUID


class CaseClose(BaseModel):
    classification: Classification
    resolution: Note


def lock_alert(db: Session, principal: Principal, alert_id: uuid.UUID) -> Alert:
    alert = db.scalar(
        select(Alert).where(Alert.tenant_id == principal.tenant_id, Alert.id == alert_id).with_for_update()
    )
    if alert is None:
        raise ApiError(404, "not_found", "alert not found")
    return alert


def lock_alerts(db: Session, principal: Principal, case: InvestigationCase, alert_ids: list[uuid.UUID]) -> list[Alert]:
    """The detections of a bulk link, locked in id order (two bulk links never deadlock) and returned in
    the order requested. All or nothing: a missing one, or one that belongs to another case, refuses
    the whole request before anything is linked."""
    wanted = list(dict.fromkeys(alert_ids))
    found = {
        alert.id: alert
        for alert in db.scalars(
            select(Alert)
            .where(Alert.tenant_id == principal.tenant_id, Alert.id.in_(wanted))
            .order_by(Alert.id)
            .with_for_update()
        )
    }
    if len(found) != len(wanted):
        raise ApiError(404, "not_found", "one or more alerts were not found")
    gone = deletion.deleted_case_ids(db, [a.case_id for a in found.values()])
    taken = sum(1 for a in found.values() if a.case_id and a.case_id != case.id and a.case_id not in gone)
    if taken:
        raise ApiError(409, "alert_already_linked", f"{taken} of these detections already belong to another case")
    return [found[alert_id] for alert_id in wanted]


def link_alert(db: Session, principal: Principal, request: Request, case: InvestigationCase, alert: Alert) -> None:
    """A detection whose case is deleted counts as free (deleting a case frees its detections): linking it moves it to
    this case, and a later restore of the deleted case does not take it back (openedr/deletion.py)."""
    if alert.case_id == case.id:
        return
    if alert.case_id and alert.case_id not in deletion.deleted_case_ids(db, [alert.case_id]):
        raise ApiError(409, "alert_already_linked", "this detection already belongs to a case")
    alert.case_id = case.id
    alert.left_case_id = None  # it has a case again: a restore of the one it left does not take it back
    auto_cases.remember(db, case, alert)  # later alerts of the same process or session join this case too
    record_event(
        db,
        principal,
        request,
        case,
        "linked_alert",
        {"id": str(alert.id), "title": alert.title, "device_id": str(alert.device_id), "severity": alert.severity},
    )


@router.post("/cases", status_code=201)
def create_case(
    body: CaseCreate,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    owner = assignee(db, principal, body.assignee_id) if body.assignee_id else principal.user
    alert = lock_alert(db, principal, body.alert_id) if body.alert_id else None
    case = InvestigationCase(
        tenant_id=principal.tenant_id, title=body.title, assignee_id=owner.id, priority=body.priority
    )
    db.add(case)
    db.flush()
    record_event(db, principal, request, case, "created", {"assignee": display_name(owner)})
    if alert is not None:
        link_alert(db, principal, request, case, alert)
    db.commit()
    return case_view(case, display_name(owner))


@router.get("/cases/{case_id}")
def case_detail(
    case_id: uuid.UUID,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id)
    alert_filter = (Alert.tenant_id == principal.tenant_id, Alert.case_id == case.id)
    action_filter = (Action.tenant_id == principal.tenant_id, Action.case_id == case.id)
    # Deleted detections are not listed (openedr.models); one of a deleted device keeps its hostname, flagged.
    alerts = db.execute(
        select(Alert, Device.hostname, Device.deleted_at)
        .join(Device, and_(Device.id == Alert.device_id, Device.tenant_id == Alert.tenant_id))
        .where(*alert_filter)
        .order_by(Alert.last_seen.desc(), Alert.id.desc())
        .limit(DETAIL_LIMIT)
    ).all()
    actions = db.execute(
        select(Action, Device.hostname)
        .join(Device, and_(Device.id == Action.device_id, Device.tenant_id == Action.tenant_id))
        .where(*action_filter)
        .order_by(Action.created_at.desc(), Action.id.desc())
        .limit(DETAIL_LIMIT)
    ).all()
    events = db.scalars(
        select(InvestigationCaseEvent)
        .where(InvestigationCaseEvent.case_id == case.id, InvestigationCaseEvent.tenant_id == principal.tenant_id)
        .order_by(InvestigationCaseEvent.at.desc(), InvestigationCaseEvent.id.desc())
        .limit(DETAIL_LIMIT + 1)
    ).all()
    transitions = db.execute(
        select(ActionEvent, Action.app_id, Action.kind)
        .join(Action, and_(Action.id == ActionEvent.action_id, Action.tenant_id == ActionEvent.tenant_id))
        .where(*action_filter, ActionEvent.from_state.is_not(None))
        .order_by(ActionEvent.at.desc(), ActionEvent.id.desc())
        .limit(DETAIL_LIMIT + 1)
    ).all()
    timeline = [{"id": e.id, "kind": e.kind, "at": e.at, "actor": e.actor_name, "detail": e.detail} for e in events]
    timeline.extend(
        {
            "id": e.id,
            "kind": "action_transition",
            "at": e.at,
            "actor": e.actor,
            "detail": {"id": str(e.action_id), "state": e.to_state, "app_id": app_id, "kind": kind},
        }
        for e, app_id, kind in transitions
    )
    timeline.sort(key=lambda entry: (entry["at"], entry["id"]), reverse=True)
    return {
        **case_response(db, case),
        "alerts": [
            {
                "id": str(a.id),
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "device_id": str(a.device_id),
                "hostname": host,
                "device_deleted": gone is not None,
                "last_seen": iso(a.last_seen),
            }
            for a, host, gone in alerts
        ],
        "actions": [
            {
                "id": str(a.id),
                "app_id": a.app_id,
                "kind": a.kind,
                "state": a.state,
                "hostname": host,
                "created_at": iso(a.created_at),
                "completed_at": iso(a.completed_at) if a.completed_at else None,
            }
            for a, host in actions
        ],
        "events": [{**entry, "at": iso(entry["at"])} for entry in timeline[:DETAIL_LIMIT]],
        "alert_total": db.scalar(select(func.count()).select_from(Alert).where(*alert_filter)),
        "action_total": db.scalar(select(func.count()).select_from(Action).where(*action_filter)),
        "note_total": db.scalar(
            select(func.count())
            .select_from(InvestigationCaseEvent)
            .where(InvestigationCaseEvent.case_id == case.id, InvestigationCaseEvent.kind == "note")
        ),
        "events_truncated": len(timeline) > DETAIL_LIMIT,
    }


@router.post("/cases/{case_id}/alerts")
def add_alert(
    case_id: uuid.UUID,
    body: AlertReference,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    if body.alert_id is not None:
        link_alert(db, principal, request, case, lock_alert(db, principal, body.alert_id))
    else:
        for alert in lock_alerts(db, principal, case, body.alert_ids or []):
            link_alert(db, principal, request, case, alert)
    db.commit()
    return case_response(db, case)


@router.delete("/cases/{case_id}/alerts/{alert_id}")
def remove_alert(
    case_id: uuid.UUID,
    alert_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Undo a link made by mistake. The detection keeps its status and assignee and can be linked again;
    the case timeline records who removed it. Like every other change, only while the case is open."""
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    alert = lock_alert(db, principal, alert_id)
    if alert.case_id != case.id:
        raise ApiError(409, "alert_not_linked", "this detection is not linked to this case")
    alert.case_id = None
    alert.case_unlinked_at = utc_now()  # the automatic correlation never links it again (openedr/auto_cases.py)
    auto_cases.forget(db, case, alert.id)
    record_event(
        db,
        principal,
        request,
        case,
        "unlinked_alert",
        {"id": str(alert.id), "title": alert.title, "device_id": str(alert.device_id), "severity": alert.severity},
    )
    db.commit()
    return case_response(db, case)


@router.post("/cases/{case_id}/notes")
def add_note(
    case_id: uuid.UUID,
    body: CaseNote,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    record_event(db, principal, request, case, "note", {"body": body.body})
    db.commit()
    return case_response(db, case)


def attachment_view(a: CaseAttachment) -> dict[str, Any]:
    return {"id": str(a.id), "filename": a.filename, "media_type": a.media_type, "size": a.size, "sha256": a.sha256}


@router.get("/cases/{case_id}/notes")
def list_notes(
    case_id: uuid.UUID,
    before: Annotated[int | None, Query(gt=0)] = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id)
    e, a = InvestigationCaseEvent, CaseAttachment
    stmt = (
        select(e, a)
        .outerjoin(a, and_(a.note_id == e.id, a.tenant_id == e.tenant_id, a.case_id == e.case_id))
        .where(e.case_id == case.id, e.tenant_id == principal.tenant_id, e.kind == "note")
    )
    if before is not None:
        stmt = stmt.where(e.id < before)
    found = db.execute(stmt.order_by(e.id.desc()).limit(51)).all()
    return {
        "items": [
            {
                "id": note.id,
                "body": note.detail["body"],
                "actor": note.actor_name,
                "at": iso(note.at),
                "attachment": attachment_view(attachment) if attachment else None,
            }
            for note, attachment in found[:50]
        ],
        "next_before": found[49][0].id if len(found) > 50 else None,
    }


MAX_ATTACHMENT = 8 * 1024 * 1024
MAX_CASE_EVIDENCE = 64 * 1024 * 1024


def evidence_type(content: bytes) -> str:
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        return "image/webp"
    if content.startswith(b"%PDF-"):
        return "application/pdf"
    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError:
        decoded = ""
    if decoded and all(c.isprintable() or c in "\t\r\n" for c in decoded):
        return "text/plain"
    raise ApiError(415, "unsupported_evidence", "supported evidence: PNG, JPEG, WebP, PDF or UTF-8 text")


@router.post("/cases/{case_id}/notes/evidence", status_code=201)
def add_note_with_evidence(
    case_id: uuid.UUID,
    request: Request,
    body: Annotated[Note, Form()],
    file: Annotated[UploadFile, File()],
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    content = file.file.read(MAX_ATTACHMENT + 1)
    if len(content) > MAX_ATTACHMENT:
        raise ApiError(413, "evidence_too_large", "evidence file is limited to 8 MiB")
    media_type = evidence_type(content)
    occupied = db.scalar(
        select(func.coalesce(func.sum(CaseAttachment.size), 0)).where(
            CaseAttachment.case_id == case.id, CaseAttachment.tenant_id == principal.tenant_id
        )
    )
    if (occupied or 0) + len(content) > MAX_CASE_EVIDENCE:
        raise ApiError(409, "evidence_quota", "case evidence is limited to 64 MiB")
    original = PurePath((file.filename or "").replace(chr(92), "/")).name
    filename = "".join(c for c in original if c.isprintable()).strip()[:160] or "evidencia"
    attachment_id = uuid.uuid4()
    sha256 = hashlib.sha256(content).hexdigest()
    note = record_event(
        db,
        principal,
        request,
        case,
        "note",
        {
            "body": body,
            "attachment_id": str(attachment_id),
            "sha256": sha256,
        },
    )
    db.flush()
    db.add(
        CaseAttachment(
            id=attachment_id,
            tenant_id=principal.tenant_id,
            case_id=case.id,
            note_id=note.id,
            filename=filename,
            media_type=media_type,
            size=len(content),
            sha256=sha256,
            content=content,
        )
    )
    db.commit()
    return case_response(db, case)


@router.get("/cases/{case_id}/evidence/{attachment_id}")
def download_evidence(
    case_id: uuid.UUID,
    attachment_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> Response:
    case = get_case(db, principal, case_id)
    evidence = db.scalar(
        select(CaseAttachment).where(
            CaseAttachment.id == attachment_id,
            CaseAttachment.case_id == case.id,
            CaseAttachment.tenant_id == principal.tenant_id,
        )
    )
    if evidence is None:
        raise ApiError(404, "not_found", "evidence not found")
    content = evidence.content
    audit.record(
        db,
        action="case.evidence_download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="case",
        target_id=str(case.id),
        ip=client_ip(request),
        detail={"attachment_id": str(evidence.id), "sha256": evidence.sha256},
    )
    db.commit()
    return Response(
        content,
        media_type=evidence.media_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(evidence.filename, safe='')}",
            # The digest the case recorded when the file was attached: the console compares the bytes it received
            # against it, so a link opened directly (no state from the case page) still says whether they match.
            "X-Evidence-SHA256": evidence.sha256,
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.put("/cases/{case_id}/assignee")
def assign_case(
    case_id: uuid.UUID,
    body: CaseAssignment,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    user = assignee(db, principal, body.assignee_id)
    if case.assignee_id != user.id:
        case.assignee_id = user.id
        record_event(db, principal, request, case, "assigned", {"assignee": display_name(user)})
    db.commit()
    return case_view(case, display_name(user), auto_cases.is_auto(db, case.id))


@router.put("/cases/{case_id}/priority")
def change_priority(
    case_id: uuid.UUID,
    body: CasePriority,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    if case.priority != body.priority:
        previous = case.priority
        case.priority = body.priority
        record_event(
            db, principal, request, case, "priority_changed", {"previous": previous, "priority": case.priority}
        )
    db.commit()
    return case_response(db, case)


@router.post("/cases/{case_id}/close")
def close_case(
    case_id: uuid.UUID,
    body: CaseClose,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    case.status, case.closed_at = "closed", utc_now()
    case.classification, case.resolution = body.classification, body.resolution
    record_event(
        db, principal, request, case, "closed", {"classification": body.classification, "resolution": body.resolution}
    )
    db.commit()
    return case_response(db, case)


@router.post("/cases/{case_id}/reopen")
def reopen_case(
    case_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = get_case(db, principal, case_id, lock=True)
    if case.status == "closed":
        case.status, case.closed_at, case.classification, case.resolution = "open", None, None, None
        record_event(db, principal, request, case, "reopened", {})
    db.commit()
    return case_response(db, case)


def case_for_action(db: Session, principal: Principal, case_id: uuid.UUID, device_id: uuid.UUID) -> InvestigationCase:
    case = get_case(db, principal, case_id, lock=True)
    require_open(case)
    target = db.scalar(
        select(Alert.id)
        .where(Alert.tenant_id == principal.tenant_id, Alert.case_id == case.id, Alert.device_id == device_id)
        .limit(1)
    )
    if target is None:
        raise ApiError(409, "case_device_mismatch", "device has no detection linked to this case")
    return case
