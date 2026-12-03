"""The relay's PostgreSQL side (synchronous; the app calls it in the threadpool).

Every change of a session's state goes through here, in one transaction with its audit event and,
for the transcript, append-only inserts (the application role cannot UPDATE or DELETE
``terminal_transcript``, migration 0011).
"""

import json
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import insert, select, update

from openedr import audit, terminal
from openedr.db import session_scope
from openedr.models import ROLE_RANK, Action, ActionState, Role, Tenant, TerminalSession, TerminalTranscript, User
from openedr.timeutil import to_utc, utc_now

# LiveTerminal action states in which the agent refused or failed to start the session.
AGENT_REFUSED = {ActionState.FAILED.value, ActionState.REJECTED.value}
# Agent contract §13.1: with its root service down the agent fails the action with a message that starts so
# (it never runs the shell in the service's place); the session's close reason says it.
RESPONDER_UNAVAILABLE_MESSAGE = "responder indisponível"


@dataclass(frozen=True)
class Joined:
    tenant_id: uuid.UUID
    expires_at: float  # Unix time: the agent must have connected by then


class JoinRefused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _event(session: TerminalSession, name: str, **fields: Any) -> TerminalTranscript:
    return TerminalTranscript(
        session_id=session.id,
        tenant_id=session.tenant_id,
        direction="event",
        data=json.dumps({"event": name, **fields}, separators=(",", ":"), default=str).encode(),
    )


def _locked(db: Any, session_id: str) -> TerminalSession | None:
    return db.execute(
        select(TerminalSession).where(TerminalSession.id == uuid.UUID(session_id)).with_for_update()
    ).scalar_one_or_none()


def operator_join(session_id: str, user_id: str, ip: str | None) -> Joined:
    """The ticket was valid; now the session must still want ITS operator, once."""
    with session_scope() as db:
        s = _locked(db, session_id)
        if s is None:
            raise JoinRefused("session_not_found")
        if str(s.operator_id) != user_id:
            raise JoinRefused("auth_failed")
        if s.state not in terminal.OPEN_STATES:
            raise JoinRefused("session_closed")
        if s.operator_connected_at is not None:
            raise JoinRefused("operator_already_connected")
        user = db.get(User, s.operator_id)
        tenant = db.get(Tenant, s.tenant_id)
        if (
            user is None
            or tenant is None
            or user.disabled
            or user.tenant_id != s.tenant_id
            or tenant.disabled_at is not None
            or ROLE_RANK[Role(user.role)] < ROLE_RANK[Role.RESPONDER]
            or user.mfa_enabled_at is None
        ):
            raise JoinRefused("forbidden")
        s.operator_connected_at = utc_now()
        db.add(_event(s, "operator_connected", user=user_id, ip=ip))
        audit.record(
            db,
            action="terminal.operator.connect",
            actor_type="user",
            actor_id=user_id,
            tenant_id=s.tenant_id,
            target_type="terminal_session",
            target_id=session_id,
            ip=ip,
            detail={"device": str(s.device_id)},
        )
        return Joined(s.tenant_id, to_utc(s.expires_at).timestamp())


def agent_join(session_id: str, ip: str | None) -> Joined:
    """The JWT was valid for this session; the session must still be waiting for its agent."""
    with session_scope() as db:
        s = _locked(db, session_id)
        if s is None:
            raise JoinRefused("unknown_session")
        if s.state != "pending" or s.agent_connected_at is not None:
            raise JoinRefused("session_not_waiting")
        if to_utc(s.expires_at) <= utc_now():
            raise JoinRefused("session_expired")
        s.state = "connected"
        s.agent_connected_at = utc_now()
        db.add(_event(s, "agent_connected", ip=ip))
        audit.record(
            db,
            action="terminal.agent.connect",
            actor_type="device",
            actor_id=str(s.device_id),
            tenant_id=s.tenant_id,
            target_type="terminal_session",
            target_id=session_id,
            ip=ip,
        )
        return Joined(s.tenant_id, to_utc(s.expires_at).timestamp())


def flush(
    session_id: str,
    tenant_id: uuid.UUID,
    rows: list[tuple[str, bytes, datetime]],
    from_agent: int,
    to_agent: int,
) -> None:
    """Append transcript rows and add to the byte counters (one transaction)."""
    if not rows and not from_agent and not to_agent:
        return
    sid = uuid.UUID(session_id)
    with session_scope() as db:
        if rows:
            db.execute(
                insert(TerminalTranscript),
                [
                    {"session_id": sid, "tenant_id": tenant_id, "direction": d, "data": bytes(b), "at": at}
                    for d, b, at in rows
                ],
            )
        if from_agent or to_agent:
            db.execute(
                update(TerminalSession)
                .where(TerminalSession.id == sid)
                .values(
                    bytes_from_agent=TerminalSession.bytes_from_agent + from_agent,
                    bytes_to_agent=TerminalSession.bytes_to_agent + to_agent,
                )
            )


def _end(db: Any, s: TerminalSession, state: str, reason: str, stop_agent: bool) -> bool:
    if terminal.finish(db, s, state=state, reason=reason, actor_type="system", actor_id="relay", stop_agent=stop_agent):
        db.add(_event(s, "session_end", state=state, reason=reason))
        return True
    return False


def finish(session_id: str, state: str, reason: str, *, stop_agent: bool) -> None:
    with session_scope() as db:
        s = _locked(db, session_id)
        if s is not None:
            _end(db, s, state, reason, stop_agent)


def rejection(action: Action) -> str:
    result = action.result or {}
    if str(result.get("result_message") or "").startswith(RESPONDER_UNAVAILABLE_MESSAGE):
        return "agent_rejected:responder_unavailable"
    detail = str(result.get("result_reason") or result.get("result_status") or action.state)
    return f"agent_rejected:{detail}"[:200]


def pending_outcome(action: Action | None, deadline_passed: bool) -> tuple[str, str, bool] | None:
    """How a session still waiting for its agent ends, as ``(state, reason, stop_agent)``, or ``None``
    while it may still connect."""
    if action is not None and action.state in AGENT_REFUSED:
        return "failed", rejection(action), False
    if action is not None and action.state == ActionState.CANCELLED.value:
        return "failed", "action_cancelled", False
    if deadline_passed or (action is not None and action.state == ActionState.EXPIRED.value):
        # The agent ran the action (its relay client started) but never reached the relay: TLS, pin or
        # token refused on the host. Otherwise it never fetched the action (offline, slow poll).
        started = action is not None and action.state == ActionState.SUCCEEDED.value
        return "expired", "agent_client_did_not_connect" if started else "agent_did_not_connect", True
    return None


@dataclass(frozen=True)
class Seen:
    state: str
    close_reason: str | None
    # (state, reason, stop_agent) when the session, still waiting for its agent, must end now
    outcome: tuple[str, str, bool] | None


def poll(session_ids: list[str]) -> dict[str, Seen]:
    """Current state of the sessions this relay holds (an API ``end`` or a refused action)."""
    if not session_ids:
        return {}
    ids = [uuid.UUID(s) for s in session_ids]
    with session_scope() as db:
        rows = db.execute(
            select(TerminalSession, Action)
            .outerjoin(Action, Action.id == TerminalSession.action_id)
            .where(TerminalSession.id.in_(ids))
        ).all()
        now = utc_now()
        out = {}
        for s, action in rows:
            outcome = None
            if s.state == "pending" and s.agent_connected_at is None:
                outcome = pending_outcome(action, to_utc(s.expires_at) <= now)
            out[str(s.id)] = Seen(s.state, s.close_reason, outcome)
        return out


def sweep(active: set[str], limit: int = 200) -> int:
    """Sessions no socket holds: past the agent deadline (expired) or refused by the agent (failed)."""
    done = 0
    now = utc_now()
    with session_scope() as db:
        pending = (
            db.execute(
                select(TerminalSession)
                .where(TerminalSession.state == "pending")
                .order_by(TerminalSession.created_at)
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            .scalars()
            .all()
        )
        for s in pending:
            if str(s.id) in active:
                continue
            action = db.get(Action, s.action_id) if s.action_id else None
            outcome = pending_outcome(action, to_utc(s.expires_at) <= now)
            if outcome is None:
                continue
            state, reason, stop = outcome
            done += _end(db, s, state, reason, stop)
    return done


def fail_open_sessions(reason: str = "relay_restarted") -> int:
    """At start no socket exists yet: every open session is lost (one relay instance)."""
    done = 0
    with session_scope() as db:
        rows = (
            db.execute(
                select(TerminalSession)
                .where(TerminalSession.state.in_(terminal.OPEN_STATES))
                .with_for_update(skip_locked=True)
            )
            .scalars()
            .all()
        )
        for s in rows:
            done += _end(db, s, "failed", reason, True)
    return done
