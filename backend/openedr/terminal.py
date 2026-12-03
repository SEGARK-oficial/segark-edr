"""Live Response terminal sessions (docs/features/live-response.md).

The agent's reverse terminal (crate 05 ``reverse_terminal``) dials OUT to the platform's relay over
WSS when agentd runs a signed ``LiveTerminal`` action, and proves it was sent by this platform with a
short-lived ES256 JWT (``exp`` at most 300 s after ``iat``, ``jti`` = the session id) that the relay
verifies, and the agent verifies too with the public key installed from the site files. The operator's
browser joins the same session with a single-use ticket the API issues to that operator only.

This module holds what the management API and the relay (``openedr.relay``) share: the key pair,
the two token kinds, the URLs, the session view and the end of a session (state, audit, and a
``Cancel`` action so the agent stops the shell even if the socket is already gone).

Keys: ``OPENEDR_TERMINAL_JWT_KEY`` is the private key (PKCS#8 DER, base64url), API only;
``OPENEDR_TERMINAL_JWT_PUBLIC_KEY`` is its public key (SubjectPublicKeyInfo DER, base64url) for the
relay, which therefore cannot mint tokens. ``openedr gen-secrets`` prints both.
"""

import base64
import re
import secrets
import uuid
from datetime import datetime, timedelta
from functools import lru_cache
from typing import TYPE_CHECKING, Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit
from openedr.models import (
    Action,
    ActionEvent,
    ActionState,
    Device,
    TerminalSession,
    User,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

if TYPE_CHECKING:
    from openedr.sitebundle import TerminalSite

ISSUER = "openedr-platform"
AGENT_AUDIENCE = "openedr-terminal-agent"
OPERATOR_AUDIENCE = "openedr-terminal-operator"
# The agent refuses a token whose exp is more than 300 s (+60 s skew) away (reverse_terminal.rs).
MAX_AGENT_TOKEN_TTL_S = 300
AGENT_PATH = "/terminal/agent/"
OPERATOR_PATH = "/terminal/ws/"

OPEN_STATES = ("pending", "connected")
FINAL_STATES = ("closed", "failed", "expired")
# LiveTerminal action states in which the agent may be running the session's shell.
AGENT_HAS_IT = (ActionState.DELIVERED.value, ActionState.ACCEPTED.value, ActionState.SUCCEEDED.value)
_OPERATOR_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")


class TerminalConfigError(ValueError):
    pass


class TokenError(ValueError):
    pass


# ----------------------------------------------------------------------------------------- keys


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(value: str) -> bytes:
    v = value.strip()
    return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))


def generate_keypair() -> tuple[str, str]:
    """A fresh ES256 (P-256) pair as ``(private, public)`` base64url DER strings for the .env file."""
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return _b64e(private), _b64e(public)


@lru_cache(maxsize=4)
def load_private_key(value: str) -> ec.EllipticCurvePrivateKey:
    try:
        key = serialization.load_der_private_key(_b64d(value), password=None)
    except (ValueError, TypeError) as exc:
        raise TerminalConfigError("OPENEDR_TERMINAL_JWT_KEY is not a base64url PKCS#8 private key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise TerminalConfigError("OPENEDR_TERMINAL_JWT_KEY must be a P-256 (ES256) key")
    return key


@lru_cache(maxsize=4)
def load_public_key(value: str) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_der_public_key(_b64d(value))
    except (ValueError, TypeError) as exc:
        raise TerminalConfigError("OPENEDR_TERMINAL_JWT_PUBLIC_KEY is not a base64url SubjectPublicKeyInfo") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise TerminalConfigError("OPENEDR_TERMINAL_JWT_PUBLIC_KEY must be a P-256 (ES256) key")
    return key


def signing_key() -> ec.EllipticCurvePrivateKey | None:
    raw = get_settings().terminal_jwt_key
    return load_private_key(raw) if raw else None


def verify_key() -> ec.EllipticCurvePublicKey | None:
    """The relay's key: the configured public key, else the one derived from the private key."""
    s = get_settings()
    if s.terminal_jwt_public_key:
        return load_public_key(s.terminal_jwt_public_key)
    private = signing_key()
    return private.public_key() if private is not None else None


def public_key_pem(key: ec.EllipticCurvePublicKey) -> bytes:
    """``-----BEGIN PUBLIC KEY-----`` (SubjectPublicKeyInfo), what ``reverse_terminal --jwt-key`` reads."""
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def site_public_key_pem() -> bytes | None:
    """The public key for the site files, when Live Response is configured (else ``None``): derived from
    the private key in the API, read from ``OPENEDR_TERMINAL_JWT_PUBLIC_KEY`` elsewhere (the gateway,
    which writes the thin installer's site files, never holds the private key)."""
    key = signing_key()
    if key is not None:
        return public_key_pem(key.public_key())
    public = get_settings().terminal_jwt_public_key
    return public_key_pem(load_public_key(public)) if public else None


def configured() -> bool:
    s = get_settings()
    return bool(s.terminal_jwt_key and s.public_gateway_url)


def site_terminal() -> "TerminalSite | None":
    """What the site files need for Live Response (``None`` when it is not configured)."""
    from openedr.sitebundle import TerminalSite

    pem = site_public_key_pem()
    if pem is None:
        return None
    s = get_settings()
    return TerminalSite(pem, max_session_s=s.terminal_max_session_s, max_concurrent=s.terminal_max_per_device)


# --------------------------------------------------------------------------------------- tokens


def operator_name(user: User) -> str:
    """The ``operator`` the agent records (``[A-Za-z0-9._@-]{1,64}``): the username, else the user id."""
    return user.username if _OPERATOR_RE.match(user.username) else user.id.hex


def issue_agent_token(
    key: ec.EllipticCurvePrivateKey, session_id: uuid.UUID, operator: str, now: datetime, ttl_s: int
) -> str:
    if not 1 <= ttl_s <= MAX_AGENT_TOKEN_TTL_S:
        raise ValueError("the agent accepts a terminal token for at most 300 s")
    iat = int(now.timestamp())
    claims = {
        "iss": ISSUER,
        "aud": AGENT_AUDIENCE,
        "sub": operator,
        "jti": str(session_id),
        "iat": iat,
        "nbf": iat - 5,
        "exp": iat + ttl_s,
    }
    return jwt.encode(claims, key, algorithm="ES256", headers={"typ": "JWT"})


def verify_agent_token(key: ec.EllipticCurvePublicKey, token: str, session_id: str) -> dict[str, Any]:
    """The first frame of the agent: a token of THIS session, signed by the platform, still valid."""
    if len(token) > 16 * 1024:
        raise TokenError("token too large")
    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=["ES256"],
            audience=AGENT_AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "jti", "aud", "iss"]},
            leeway=5,
        )
    except jwt.PyJWTError as exc:
        raise TokenError(type(exc).__name__) from exc
    if claims.get("jti") != session_id:
        raise TokenError("token of another session")
    if int(claims["exp"]) - int(claims["iat"]) > MAX_AGENT_TOKEN_TTL_S:
        raise TokenError("token lifetime above 300 s")
    return claims


def issue_operator_ticket(
    key: ec.EllipticCurvePrivateKey, session_id: uuid.UUID, user_id: uuid.UUID, now: datetime, ttl_s: int
) -> str:
    """Single use (the relay accepts ONE operator connection per session), short-lived, bound to the
    session and to the operator who opened it. Never placed in a URL."""
    iat = int(now.timestamp())
    claims = {
        "iss": ISSUER,
        "aud": OPERATOR_AUDIENCE,
        "sub": str(user_id),
        "sid": str(session_id),
        "jti": secrets.token_hex(16),
        "iat": iat,
        "exp": iat + ttl_s,
    }
    return jwt.encode(claims, key, algorithm="ES256", headers={"typ": "JWT"})


def verify_operator_ticket(key: ec.EllipticCurvePublicKey, ticket: str, session_id: str) -> dict[str, Any]:
    if len(ticket) > 4096:
        raise TokenError("ticket too large")
    try:
        claims = jwt.decode(
            ticket,
            key,
            algorithms=["ES256"],
            audience=OPERATOR_AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "jti", "sub", "sid", "aud", "iss"]},
            leeway=5,
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("ticket_expired") from exc
    except jwt.PyJWTError as exc:
        raise TokenError(type(exc).__name__) from exc
    if claims.get("sid") != session_id:
        raise TokenError("ticket of another session")
    return claims


# ----------------------------------------------------------------------------------------- urls


def agent_relay_url(gateway_url: str, session_id: uuid.UUID) -> str:
    """``https://host[:port]`` (the agents' gateway address, behind the same nginx agent port) →
    ``wss://host[:port]/terminal/agent/<session>``: the certificate and pins agents already trust."""
    if not gateway_url.startswith("https://") or gateway_url.endswith("/"):
        raise TerminalConfigError("OPENEDR_PUBLIC_GATEWAY_URL must be https://host[:port]")
    return "wss://" + gateway_url.removeprefix("https://") + AGENT_PATH + str(session_id)


def relay_spki_pins(device: Device) -> list[str] | None:
    """Agent contract §17.3: the site's SPKI pins (current and reserve) for the ``LiveTerminal`` payload, so a
    relay certificate rotated to the reserve key keeps Live Response working. Only for agents that announce
    ``tls_pins`` in ``<policy chunkKinds>``: an older agent's ``TerminalPayload`` (``deny_unknown_fields``)
    would refuse the whole action. None = leave the field out."""
    # Local import: policy.compiler -> release_rings -> install_links -> install_script -> terminal is a
    # cycle, and `python -m openedr.cli` entered it half-way (tests/test_cold_imports.py).
    from openedr.policy.compiler import announced_kinds, tls_pins_chunk

    if "tls_pins" not in announced_kinds(device):
        return None
    chunk = tls_pins_chunk()
    return list(chunk["pins"]) if chunk else None


def operator_ws_path(session_id: uuid.UUID) -> str:
    return OPERATOR_PATH + str(session_id)


# -------------------------------------------------------------------------------------- views


def session_view(
    s: TerminalSession,
    *,
    device: Device | None = None,
    operator: User | None = None,
    action: Action | None = None,
    viewer: User | None = None,
) -> dict[str, Any]:
    settings = get_settings()
    own = viewer is not None and s.operator_id == viewer.id
    admin = viewer is not None and viewer.role == "admin"
    return {
        "id": str(s.id),
        "device_id": str(s.device_id),
        "device_hostname": device.hostname if device is not None else None,
        "operator_id": str(s.operator_id) if s.operator_id else None,
        "operator_username": operator.username if operator is not None else None,
        "purpose": s.purpose,
        "state": s.state,
        "created_at": iso(s.created_at),
        "expires_at": iso(s.expires_at),
        "agent_connected_at": iso(s.agent_connected_at),
        "operator_connected_at": iso(s.operator_connected_at),
        "closed_at": iso(s.closed_at),
        "close_reason": s.close_reason,
        "bytes_from_agent": s.bytes_from_agent,
        "bytes_to_agent": s.bytes_to_agent,
        "action_id": str(s.action_id) if s.action_id else None,
        "action_state": action.state if action is not None else None,
        "max_session_s": settings.terminal_max_session_s,
        "idle_timeout_s": settings.terminal_idle_timeout_s,
        "can_download_transcript": own or admin,
        "can_end": (own or admin) and s.state in OPEN_STATES,
    }


# ---------------------------------------------------------------------------------- lifecycle


def _new_action(db: Session, session: TerminalSession, kind_payload: dict[str, Any], reason: str) -> Action:
    action = Action(
        tenant_id=session.tenant_id,
        device_id=session.device_id,
        app_id="CORE",
        kind="Cancel",
        payload=kind_payload,
        reason=reason[:500],
        requested_by=session.operator_id,
        state=ActionState.QUEUED.value,
        expires_at=utc_now() + timedelta(seconds=get_settings().terminal_token_ttl_s),
    )
    db.add(action)
    db.flush()
    db.add(
        ActionEvent(
            action_id=action.id,
            tenant_id=action.tenant_id,
            from_state=None,
            to_state=action.state,
            actor="system:terminal",
            detail={"reason": action.reason, "terminal_session": str(session.id)},
        )
    )
    return action


def stop_on_agent(db: Session, session: TerminalSession, reason: str) -> str | None:
    """Make sure the agent stops the session's shell: an undelivered ``LiveTerminal`` action is simply
    cancelled; one the agent may have started gets a ``Cancel {actionId}`` (agentd kills the relay
    client's process group, ``action_runtime.rs`` run_cancel). Returns what was done."""
    from openedr.actions import notify_signer, transition

    if session.action_id is None:
        return None
    action = db.execute(select(Action).where(Action.id == session.action_id).with_for_update()).scalar_one_or_none()
    if action is None:
        return None
    if action.state in (ActionState.REQUESTED.value, ActionState.QUEUED.value):
        # Not delivered yet (the gateway hands out queued actions only): it never reaches the agent.
        transition(db, action, ActionState.CANCELLED, actor="system:terminal", detail={"terminal_end": reason})
        return "live_terminal_cancelled"
    if action.state not in AGENT_HAS_IT:
        return None  # refused, failed, expired or cancelled: the agent runs no shell for it
    cancel = _new_action(
        db, session, {"actionId": str(action.id)}, f"Live Response: fim da sessão {session.id} ({reason})"
    )
    notify_signer(db)
    return f"cancel_action:{cancel.id}"


def finish(
    db: Session,
    session: TerminalSession,
    *,
    state: str,
    reason: str,
    actor_type: str,
    actor_id: str | None,
    stop_agent: bool,
    ip: str | None = None,
) -> bool:
    """Close the session once (idempotent): final state, reason, audit, and stop the agent side."""
    if state not in FINAL_STATES:
        raise ValueError(state)
    if session.state in FINAL_STATES:
        return False
    session.state = state
    session.closed_at = utc_now()
    session.close_reason = reason[:200]
    stopped = stop_on_agent(db, session, reason) if stop_agent else None
    started = session.agent_connected_at or session.created_at
    audit.record(
        db,
        action="terminal.session.end",
        actor_type=actor_type,
        actor_id=actor_id,
        tenant_id=session.tenant_id,
        target_type="terminal_session",
        target_id=str(session.id),
        ip=ip,
        detail={
            "device": str(session.device_id),
            "state": state,
            "reason": session.close_reason,
            "bytes_from_agent": session.bytes_from_agent,
            "bytes_to_agent": session.bytes_to_agent,
            "duration_s": int((to_utc(session.closed_at) - to_utc(started)).total_seconds()),
            "agent_stop": stopped,
        },
    )
    return True
