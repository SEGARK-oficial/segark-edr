"""Live Response: terminal sessions (relay bridge to the agent's reverse PTY) and response actions
helpers. Owner: Live Response team (docs/features/live-response.md).

* ``POST /api/devices/{id}/terminal-sessions`` (responder+, MFA active, a purpose): the session row,
  a ``LiveTerminal`` action whose payload is the relay URL and a per-session ES256 JWT (``jti`` = the
  session, 300 s), and a single-use operator ticket for the relay's console endpoint.
* sessions are read by responders of the tenant; a transcript and the end of a session belong to the
  session's operator or an administrator; every step is audited.
* ``GET /api/response-actions``: what the agent really accepts (RunCommands is not offered: the agent runs
  only names from the host's local allowlist, and the platform has no catalog of them);
  ``GET /api/devices/{id}/quarantine``: the vault inventory derived from ``av_events``.
  ``GET /api/quarantine``: the tenant's files that went through a vault in the window, with their state.
* ``POST /api/devices/{id}/quarantine/{quarantine_id}/allow`` ("Restaurar e permitir", docs/features/quarentena.md):
  the file's SHA-256 goes to the Reputação allow list (score 100) with a scope (the device, its static group or the
  tenant), the reason as comment and an optional expiry, and into the signed ``allowlists.sha256_allow`` of every
  device of the scope (``policy_allow``, merged by the compiler). The agent's vault rescan then releases the file by
  itself (trigger ``rescan_allowlist``): no ``QuarantineRestore`` is sent, so the file never comes back before the
  policy that allows it. Same role and four eyes as the restore (responder; a second, independent administrator
  approves it on the Reputação page when the tenant requires one). Linux agents that announce ``allowlists`` only.
"""

import base64
import json
import re
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit, quarantine, reputation, second_approval, terminal
from openedr.actions import catalog_view, notify_signer, require_supported, validate_payload
from openedr.api.routes_admin import page
from openedr.api.routes_devices import presence, tenant_device
from openedr.api.routes_reputation import expire_entry
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db, session_scope
from openedr.http import ApiError, client_ip
from openedr.models import (
    LIVE_HASH_STATES,
    Action,
    ActionEvent,
    ActionState,
    Alert,
    Device,
    DevicePresence,
    DeviceState,
    HashListEntry,
    Role,
    TerminalSession,
    TerminalTranscript,
    User,
)
from openedr.policy.compiler import announced_kinds, compile_tenant
from openedr.policy.groups import dynamic_rules
from openedr.policy.schemas import no_control
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["terminal"])

STATES = {"pending", "connected", "closed", "failed", "expired"}
# CSI / OSC / two-byte escape sequences, for the readable transcript.
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")


class SessionCreate(BaseModel):
    purpose: str = Field(min_length=8, max_length=500)

    @field_validator("purpose")
    @classmethod
    def _purpose(cls, value: str) -> str:
        text = value.strip()
        if len(text) < 8 or any(ord(c) < 0x20 and c not in "\n\t" for c in text):
            raise ValueError("purpose: 8 to 500 characters, no control characters")
        return text


# ------------------------------------------------------------------------------- helpers


def _unavailable_reason(principal: Principal) -> str | None:
    if not principal.has_role("responder"):
        return "role"
    if not terminal.configured():
        return "not_configured"
    if principal.user.mfa_enabled_at is None:
        return "mfa_required"
    return None


def _require_can_start(principal: Principal) -> None:
    reason = _unavailable_reason(principal)
    if reason == "not_configured":
        raise ApiError(503, "not_configured", "Live Response is not configured (OPENEDR_TERMINAL_JWT_KEY)")
    if reason == "mfa_required":
        raise ApiError(403, "mfa_required", "Live Response needs an account with MFA active")
    if reason == "role":
        raise ApiError(403, "forbidden", "requires role responder")


def _tenant_session(db: Session, principal: Principal, session_id: uuid.UUID, lock: bool = False) -> TerminalSession:
    query = select(TerminalSession).where(
        TerminalSession.id == session_id, TerminalSession.tenant_id == principal.tenant_id
    )
    if lock:
        query = query.with_for_update()
    s = db.execute(query).scalar_one_or_none()
    if s is None:
        raise ApiError(404, "not_found", "terminal session not found")
    return s


def _views(db: Session, rows: list[TerminalSession], viewer: User) -> list[dict[str, Any]]:
    """Session views with their device, operator and action, in three queries (no N+1)."""
    if not rows:
        return []
    device_ids = {s.device_id for s in rows}
    devices = {d.id: d for d in db.execute(select(Device).where(Device.id.in_(device_ids))).scalars()}
    user_ids = {s.operator_id for s in rows if s.operator_id}
    users = {u.id: u for u in db.execute(select(User).where(User.id.in_(user_ids))).scalars()} if user_ids else {}
    action_ids = {s.action_id for s in rows if s.action_id}
    actions = (
        {a.id: a for a in db.execute(select(Action).where(Action.id.in_(action_ids))).scalars()} if action_ids else {}
    )
    return [
        terminal.session_view(
            s,
            device=devices.get(s.device_id),
            operator=users.get(s.operator_id) if s.operator_id else None,
            action=actions.get(s.action_id) if s.action_id else None,
            viewer=viewer,
        )
        for s in rows
    ]


def _owner_or_admin(principal: Principal, s: TerminalSession) -> bool:
    return s.operator_id == principal.user.id or principal.has_role("admin")


def _ticket(s: TerminalSession, principal: Principal) -> str:
    key = terminal.signing_key()
    if key is None:
        raise ApiError(503, "not_configured", "Live Response is not configured (OPENEDR_TERMINAL_JWT_KEY)")
    return terminal.issue_operator_ticket(key, s.id, principal.user.id, utc_now(), get_settings().terminal_ticket_ttl_s)


# ------------------------------------------------------------------------------- status


@router.get("/live-response/status")
def status(principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    s = get_settings()
    reason = _unavailable_reason(principal)
    return {
        "configured": terminal.configured(),
        "mfa_required": True,
        "user_mfa_enabled": principal.user.mfa_enabled_at is not None,
        "can_start": reason is None,
        "unavailable_reason": reason,
        "max_session_s": s.terminal_max_session_s,
        "idle_timeout_s": s.terminal_idle_timeout_s,
        "token_ttl_s": s.terminal_token_ttl_s,
    }


@router.get("/response-actions")
def response_actions(
    os: Literal["linux", "windows"] | None = None,
    device_id: uuid.UUID | None = None,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The catalog; ``?os=windows`` (or ``linux``): only what a device of that platform runs (contract C4).
    ``?device_id=``: what that device runs, from its platform and the capabilities its agent announces (a
    Windows agent without ``scan="true"`` is not offered ScanNow, which the API would refuse). ``needs_approval``
    follows the tenant's second-administrator setting (second_approval.py)."""
    approval = second_approval.required(db, principal.tenant_id)
    if device_id is not None:
        device = tenant_device(db, principal, device_id)
        capabilities = (device.status_snapshot or {}).get("capabilities") or {}
        return {"items": catalog_view(device.os or "linux", capabilities, second_approval=approval)}
    return {"items": catalog_view(os, second_approval=approval)}


# ------------------------------------------------------------------------------ sessions


@router.post("/devices/{device_id}/terminal-sessions", status_code=201)
def create_session(
    device_id: uuid.UUID,
    body: SessionCreate,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _require_can_start(principal)
    settings = get_settings()
    device = tenant_device(db, principal, device_id, lock=True)
    if device.state != DeviceState.ACTIVE.value:
        raise ApiError(409, "invalid_state", f"device is {device.state}")
    require_supported(
        device.os, "LiveTerminal", "LiveTerminal", (device.status_snapshot or {}).get("capabilities") or {}
    )
    present, reason = presence(device, db.get(DevicePresence, device.id))
    if not present:
        # Contract §10.3: a session for an agent that is not fetching commands would only expire as
        # agent_did_not_connect after 300 s.
        window = settings.command_presence_window_s
        raise ApiError(
            409,
            "device_offline",
            f"the device is offline ({reason}): its agent has not fetched commands in the last {window} s",
        )
    open_count = db.execute(
        select(func.count())
        .select_from(TerminalSession)
        .where(TerminalSession.device_id == device.id, TerminalSession.state.in_(terminal.OPEN_STATES))
    ).scalar_one()
    if open_count >= settings.terminal_max_per_device:
        raise ApiError(409, "too_many_sessions", f"the agent runs at most {settings.terminal_max_per_device} sessions")
    key = terminal.signing_key()
    if key is None or not settings.public_gateway_url:  # _require_can_start checked both already
        raise ApiError(503, "not_configured", "Live Response is not configured")

    now = utc_now()
    ttl = settings.terminal_token_ttl_s
    session_id = uuid.uuid4()
    operator = terminal.operator_name(principal.user)
    raw_payload: dict[str, Any] = {
        "relayUrl": terminal.agent_relay_url(settings.public_gateway_url, session_id),
        "token": terminal.issue_agent_token(key, session_id, operator, now, ttl),
        "operator": operator,
        "maxSessionSecs": settings.terminal_max_session_s,
    }
    relay_pins = terminal.relay_spki_pins(device)
    if relay_pins:
        raw_payload["relaySpkiPins"] = relay_pins
    payload, _, _ = validate_payload("LiveTerminal", "LiveTerminal", raw_payload, internal=True)
    action = Action(
        tenant_id=principal.tenant_id,
        device_id=device.id,
        app_id="LiveTerminal",
        kind="LiveTerminal",
        payload=payload,
        reason=f"Live Response: {body.purpose}"[:500],
        requested_by=principal.user.id,
        state=ActionState.QUEUED.value,
        # The JWT inside dies at the same time: an envelope delivered later would be refused anyway.
        expires_at=now + timedelta(seconds=ttl),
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
            detail={"reason": action.reason, "terminal_session": str(session_id)},
        )
    )
    session = TerminalSession(
        id=session_id,
        tenant_id=principal.tenant_id,
        device_id=device.id,
        action_id=action.id,
        operator_id=principal.user.id,
        purpose=body.purpose,
        state="pending",
        jwt_jti=str(session_id),
        created_at=now,
        expires_at=now + timedelta(seconds=ttl),
        bytes_from_agent=0,
        bytes_to_agent=0,
    )
    db.add(session)
    db.flush()
    db.add(
        TerminalTranscript(
            session_id=session_id,
            tenant_id=principal.tenant_id,
            direction="event",
            data=json.dumps(
                {"event": "session_requested", "user": str(principal.user.id), "purpose": body.purpose},
                separators=(",", ":"),
            ).encode(),
        )
    )
    notify_signer(db)
    ip = client_ip(request)
    for event, target_type, target_id in (
        ("terminal.session.create", "terminal_session", str(session_id)),
        ("action.create", "action", str(action.id)),
    ):
        audit.record(
            db,
            action=event,
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type=target_type,
            target_id=target_id,
            ip=ip,
            detail={
                "device": str(device.id),
                "hostname": device.hostname,
                "kind": "LiveTerminal/LiveTerminal",
                "purpose": body.purpose,
                "terminal_session": str(session_id),
                "action": str(action.id),
            },
        )
    ticket = _ticket(session, principal)
    db.commit()
    return {
        "session": _views(db, [session], principal.user)[0],
        "ticket": ticket,
        "ws_url": terminal.operator_ws_path(session_id),
    }


@router.post("/terminal-sessions/{session_id}/ticket")
def new_ticket(
    session_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Another single-use ticket for the session's own operator, until the operator has connected."""
    _require_can_start(principal)
    s = _tenant_session(db, principal, session_id, lock=True)
    if s.operator_id != principal.user.id:
        raise ApiError(403, "not_session_operator", "only the operator who opened the session can join it")
    if s.state not in terminal.OPEN_STATES:
        raise ApiError(409, "session_closed", f"session is {s.state}")
    if s.operator_connected_at is not None:
        raise ApiError(409, "operator_already_connected", "the session already has its operator connected")
    ticket = _ticket(s, principal)
    audit.record(
        db,
        action="terminal.ticket.issue",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="terminal_session",
        target_id=str(s.id),
        ip=client_ip(request),
    )
    db.commit()
    return {"ticket": ticket, "ws_url": terminal.operator_ws_path(s.id)}


@router.get("/terminal-sessions/{session_id}")
def get_session(
    session_id: uuid.UUID,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _views(db, [_tenant_session(db, principal, session_id)], principal.user)[0]


def _list(
    db: Session, principal: Principal, device_id: uuid.UUID | None, state: str | None, limit: int, offset: int
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    if state is not None and state not in STATES:
        raise ApiError(400, "invalid_request", "state must be one of " + ", ".join(sorted(STATES)))
    base = select(TerminalSession).where(TerminalSession.tenant_id == principal.tenant_id)
    if device_id is not None:
        base = base.where(TerminalSession.device_id == device_id)
    if state is not None:
        base = base.where(TerminalSession.state == state)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = list(
        db.execute(base.order_by(TerminalSession.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    )
    return {"items": _views(db, rows, principal.user), "total": total, "limit": limit, "offset": offset}


@router.get("/terminal-sessions")
def list_sessions(
    device_id: uuid.UUID | None = None,
    state: str | None = None,
    limit: int = 50,
    offset: int = 0,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _list(db, principal, device_id, state, limit, offset)


@router.get("/devices/{device_id}/terminal-sessions")
def device_sessions(
    device_id: uuid.UUID,
    limit: int = 50,
    offset: int = 0,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tenant_device(db, principal, device_id)  # 404 for another tenant's device
    return _list(db, principal, device_id, None, limit, offset)


@router.post("/terminal-sessions/{session_id}/end")
def end_session(
    session_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Closes the session (the relay drops both sockets within ~2 s) and has the agent stop the shell."""
    s = _tenant_session(db, principal, session_id, lock=True)
    if not _owner_or_admin(principal, s):
        raise ApiError(403, "forbidden", "only the session's operator or an administrator can end it")
    own = s.operator_id == principal.user.id
    terminal.finish(
        db,
        s,
        state="closed",
        reason="ended_by_operator" if own else "ended_by_admin",
        actor_type="user",
        actor_id=str(principal.user.id),
        stop_agent=True,
        ip=client_ip(request),
    )
    db.commit()
    return _views(db, [s], principal.user)[0]


def _transcript_lines(session_id: uuid.UUID, fmt: str, header: list[str]) -> Iterator[bytes]:
    """Streams the transcript in id order with its own database session (the request's is closed)."""
    if fmt == "text":
        yield ("\n".join(header) + "\n\n").encode()
    last = 0
    while True:
        with session_scope() as db:
            rows = db.execute(
                select(
                    TerminalTranscript.id, TerminalTranscript.at, TerminalTranscript.direction, TerminalTranscript.data
                )
                .where(TerminalTranscript.session_id == session_id, TerminalTranscript.id > last)
                .order_by(TerminalTranscript.id)
                .limit(500)
            ).all()
        if not rows:
            return
        for row_id, at, direction, data in rows:
            last = row_id
            raw = bytes(data)
            if fmt == "jsonl":
                record = {
                    "seq": row_id,
                    "at": iso(at),
                    "direction": direction,
                    "text": raw.decode("utf-8", errors="replace"),
                    "data_b64": base64.b64encode(raw).decode(),
                }
                yield (json.dumps(record, ensure_ascii=False) + "\n").encode()
            elif direction == "out":
                yield _ANSI.sub("", raw.decode("utf-8", errors="replace")).replace("\r\n", "\n").encode()


@router.get("/terminal-sessions/{session_id}/transcript")
def transcript(
    session_id: uuid.UUID,
    request: Request,
    format: str = "text",
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    if format not in ("text", "jsonl"):
        raise ApiError(400, "invalid_request", "format must be text or jsonl")
    s = _tenant_session(db, principal, session_id)
    if not _owner_or_admin(principal, s):
        raise ApiError(403, "forbidden", "only the session's operator or an administrator can read its transcript")
    view = _views(db, [s], principal.user)[0]
    audit.record(
        db,
        action="terminal.transcript.download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="terminal_session",
        target_id=str(s.id),
        ip=client_ip(request),
        detail={"format": format},
    )
    db.commit()
    header = [
        "# SEGARK EDR Live Response transcript",
        f"# session: {view['id']}",
        f"# device: {view['device_hostname']} ({view['device_id']})",
        f"# operator: {view['operator_username']} ({view['operator_id']})",
        f"# purpose: {' '.join(s.purpose.split())}",
        f"# requested: {view['created_at']}  agent connected: {view['agent_connected_at']}",
        f"# ended: {view['closed_at']}  state: {view['state']}  reason: {view['close_reason']}",
        f"# bytes from the agent: {view['bytes_from_agent']}  to the agent: {view['bytes_to_agent']}",
        "# Terminal output as the operator saw it (control sequences removed). Keystrokes, resizes and",
        "# events with timestamps: download the .jsonl format.",
    ]
    ext = "txt" if format == "text" else "jsonl"
    media = "text/plain; charset=utf-8" if format == "text" else "application/x-ndjson"
    return StreamingResponse(
        _transcript_lines(s.id, format, header),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="live-response-{s.id}.{ext}"'},
    )


# ---------------------------------------------------------------------------- quarantine


def _device_quarantine_actions(db: Session, tenant_id: uuid.UUID, device: Device) -> list[Action]:
    return list(
        db.execute(
            select(Action).where(
                Action.tenant_id == tenant_id,
                Action.device_id == device.id,
                Action.app_id == "AV",
                Action.kind.in_(quarantine.KINDS),
            )
        )
        .scalars()
        .all()
    )


def _mark_allows(
    db: Session, tenant_id: uuid.UUID, items: list[dict[str, Any]], device_of: Callable[[dict[str, Any]], Device | None]
) -> None:
    """``allow`` on each item: the live "Restaurar e permitir" entry of its SHA-256 that covers its device (pending
    approval, or active while the agent has not released the file yet), else null."""
    hashes = {i["sha256"] for i in items if i.get("sha256")}
    entries = []
    if hashes:
        now = utc_now()
        entries = [
            e
            for e in db.execute(
                select(HashListEntry).where(
                    HashListEntry.tenant_id == tenant_id,
                    HashListEntry.list == "allow",
                    HashListEntry.state.in_(LIVE_HASH_STATES),
                    HashListEntry.policy_allow.is_(True),
                    HashListEntry.sha256.in_(hashes),
                )
            ).scalars()
            if not reputation.expired(e, now)
        ]
    groups = dynamic_rules(db, tenant_id) if any(e.scope == "group" for e in entries) else {}
    for i in items:
        dev = device_of(i)
        found = next(
            (
                e
                for e in entries
                if dev is not None
                and e.sha256 == i.get("sha256")
                and reputation.covers(e.scope, e.scope_target, dev, groups)
            ),
            None,
        )
        i["allow"] = (
            None
            if found is None
            else {
                "id": str(found.id),
                "state": found.state,
                "scope": found.scope,
                "scope_target": found.scope_target,
                "expires_at": iso(found.expires_at),
            }
        )


@router.get("/devices/{device_id}/quarantine")
def device_quarantine(
    device_id: uuid.UUID,
    days: int = 90,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not 1 <= days <= 365:
        raise ApiError(400, "invalid_request", "days must be 1..365")
    device = tenant_device(db, principal, device_id)
    actions = _device_quarantine_actions(db, principal.tenant_id, device)
    states, truncated = quarantine.vault_states(str(principal.tenant_id), str(device.id), days)
    inventory = quarantine.build(states, actions, days, truncated)
    _mark_allows(db, principal.tenant_id, inventory["items"], lambda _item: device)
    return inventory


_QID = re.compile(r"^[\x21-\x7e]{1,128}$")  # QuarantinePayload's token: 1 to 128 printable ASCII characters


class QuarantineAllowCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["device", "group", "tenant"]
    expires_at: datetime | None = None
    # The comment of the Reputação entry (256 characters at most) and the audit's reason.
    reason: str = Field(min_length=4, max_length=256)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        v = value.strip()
        if len(v) < 4 or not no_control(v):
            raise ValueError("reason: 4 to 256 characters, no control characters")
        return v

    @field_validator("expires_at")
    @classmethod
    def _expires(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        v = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        if v <= utc_now():
            raise ValueError("expires_at must be in the future")
        return v


def _file_name(path: str) -> str | None:
    """The Reputação entry's name: the file's base name, as the agent reported it (without control characters)."""
    name = "".join(c for c in PurePosixPath(path or "").name if no_control(c)).strip()[:128]
    return name or None


@router.post("/devices/{device_id}/quarantine/{quarantine_id}/allow", status_code=201)
def allow_quarantined(
    device_id: uuid.UUID,
    quarantine_id: str,
    body: QuarantineAllowCreate,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Restaurar e permitir: allow the SHA-256 of a file in this device's vault in a scope (see the module)."""
    if not _QID.match(quarantine_id):
        raise ApiError(400, "invalid_request", "quarantine_id: 1 to 128 printable ASCII characters")
    if body.scope == "tenant" and not principal.has_role(Role.ADMIN):
        # The whole organization stops detecting the file: an administrator decides that, even without the second
        # administrator (a responder allows it on the device or its group).
        raise ApiError(403, "forbidden", "allowing a file for the whole organization needs the admin role")
    tid = principal.tenant_id
    device = tenant_device(db, principal, device_id, lock=True)
    if device.state != DeviceState.ACTIVE.value:
        raise ApiError(409, "invalid_state", f"device is {device.state}")
    if device.os == "windows":
        # The Windows agent receives allowlists but applies sha256_allow only to its PE ML alerts: its scans would
        # quarantine the file again (segark-edr-agent crates/windows/13_cloud_agent/policy.rs).
        raise ApiError(
            409,
            "allow_unsupported",
            "the Windows agent does not apply allowlists.sha256_allow to its scans yet: restore the file only",
        )
    if "allowlists" not in announced_kinds(device):
        raise ApiError(409, "allow_unsupported", "the device's agent does not announce the allowlists policy chunk")
    states, _ = quarantine.vault_states(str(tid), str(device.id), 365, quarantine_id)
    inventory = quarantine.build(states, _device_quarantine_actions(db, tid, device), 365)
    item = next((i for i in inventory["items"] if i["quarantine_id"] == quarantine_id), None)
    if item is None:
        raise ApiError(404, "not_found", "no file with this quarantine id in the device's vault")
    if item["pending_action"] is not None:
        raise ApiError(409, "invalid_state", "a restore or delete of this file is already in progress")
    sha = str(item.get("sha256") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ApiError(409, "no_sha256", "the agent did not report the file's SHA-256: it cannot be allowed by hash")
    target: str | None = None
    if body.scope == "device":
        target = str(device.id)
    elif body.scope == "group":
        if not device.group_name:
            raise ApiError(409, "invalid_scope", "the device is in no static group")
        target = device.group_name
    # One writer per (tenant, hash), as on the Reputação page: the partial unique index would refuse the second anyway.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"openedr-hash:{tid}:{sha}"})
    now = utc_now()
    existing = reputation.live_entry(db, tid, sha)
    block_left = False
    if existing is not None and reputation.expired(existing, now):
        block_left = expire_entry(db, existing, now)
        existing = None
    if existing is not None:
        if existing.list == "block":
            raise ApiError(409, "hash_blocked", "the hash is in the block list; remove that entry first")
        pending = " (waiting for approval)" if existing.state == "pending_approval" else ""
        raise ApiError(
            409,
            "already_allowed",
            f"the hash is already in the allow list{pending}, scope {existing.scope}; see the Reputação page",
        )
    wait = second_approval.required(db, tid)
    entry = HashListEntry(
        tenant_id=tid,
        sha256=sha,
        list="allow",
        score=reputation.DEFAULT_SCORE["allow"],
        name=_file_name(item.get("path", "")),
        comment=body.reason,
        state="pending_approval" if wait else "active",
        expires_at=body.expires_at,
        created_by=principal.user.id,
        created_at=now,
        updated_at=now,
        scope=body.scope,
        scope_target=target,
        policy_allow=True,
        quarantine_id=quarantine_id,
        source_device_id=device.id,
    )
    db.add(entry)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "already_allowed", "the hash is already in a list") from exc
    changed = compile_tenant(db, tid) if entry.state == "active" or block_left else 0
    audit.record(
        db,
        action="quarantine.allow",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tid,
        target_type="hash_list_entry",
        target_id=str(entry.id),
        ip=client_ip(request),
        detail={
            "sha256": sha,
            "list": "allow",
            "scope": entry.scope,
            "scope_target": entry.scope_target,
            "expires_at": iso(entry.expires_at),
            "quarantine_id": quarantine_id,
            "device": str(device.id),
            "path": item.get("path", ""),
            "threat_name": item.get("threat_name", ""),
            "comment": entry.comment,
            "state": entry.state,
            "devices_changed": changed,
        },
    )
    db.commit()
    view = reputation.entry_view(entry, reputation.entry_names(db, [entry]))
    return {**view, "devices_changed": changed, "approval_required": entry.state == "pending_approval"}


@router.get("/quarantine")
def fleet_quarantine(
    days: int = 90,
    state: str = "",
    q: str = "",
    device_id: uuid.UUID | None = None,
    quarantine_id: str = "",
    limit: int = 50,
    offset: int = 0,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Files quarantined in the window across the tenant's devices (or one device / one quarantine id), with their
    state, device and detection. ``state``: ``in_vault`` | ``restored`` | ``deleted`` (empty: all); ``q`` matches
    the path, the threat, the SHA-256, the quarantine id and the hostname (case-insensitive). Bounded like the
    device inventory (``truncated``)."""
    if not 1 <= days <= 365:
        raise ApiError(400, "invalid_request", "days must be 1..365")
    if state and state not in quarantine.STATES:
        raise ApiError(400, "invalid_request", f"state must be one of {', '.join(quarantine.STATES)}")
    if len(q) > 200 or len(quarantine_id) > 200:
        raise ApiError(400, "invalid_request", "q and quarantine_id are at most 200 characters")
    limit, offset = page(limit, offset)
    tid = principal.tenant_id
    if device_id is not None:
        tenant_device(db, principal, device_id)
    states, truncated = quarantine.vault_states(
        str(tid), str(device_id) if device_id else None, days, quarantine_id or None
    )
    devices = {st["device_id"] for st in states}
    dev_ids = [uuid.UUID(d) for d in devices]
    rows = {
        str(d.id): d
        for d in db.execute(select(Device).where(Device.tenant_id == tid, Device.id.in_(dev_ids))).scalars()
    }
    hostnames = {i: d.hostname for i, d in rows.items()}
    actions = list(
        db.execute(
            select(Action).where(
                Action.tenant_id == tid,
                Action.device_id.in_(dev_ids),
                Action.app_id == "AV",
                Action.kind.in_(quarantine.KINDS),
            )
        )
        .scalars()
        .all()
    )
    # Only files whose ``clean`` is in the window are listed (``quarantine.fleet``): the others have no event to match.
    # An id with a NUL byte (the agent's own text) matches no alert and PostgreSQL refuses it in a text parameter.
    events = [
        ev
        for st in states
        if st["has_clean"] and (ev := st["columns"].get("event_id") or st["event_id"]) and "\x00" not in ev
    ]
    alerts = {
        (str(dev), ext): str(aid)
        for aid, dev, ext in db.execute(
            select(Alert.id, Alert.device_id, Alert.external_id).where(
                Alert.tenant_id == tid,
                Alert.source == "av",
                Alert.device_id.in_(dev_ids),
                Alert.external_id.in_(events),
            )
        )
    }
    items = quarantine.fleet(states, actions, hostnames, alerts)
    counts = {s: sum(1 for i in items if i["state"] == s) for s in quarantine.STATES}
    if state:
        items = [i for i in items if i["state"] == state]
    if needle := q.strip().lower():
        fields = ("path", "threat_name", "sha256", "quarantine_id", "hostname")
        items = [i for i in items if any(needle in str(i[f]).lower() for f in fields)]
    _mark_allows(db, tid, items[offset : offset + limit], lambda i: rows.get(i["device_id"]))
    return {
        "items": items[offset : offset + limit],
        "total": len(items),
        "counts": counts,
        "window_days": days,
        "truncated": truncated,
    }
