"""Login, token refresh with rotation and reuse detection, logout and password change."""

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session, object_session

from openedr import audit, mfa, tenant_settings
from openedr.api.security import (
    Principal,
    check_password_policy,
    current_principal,
    decode_mfa_token,
    hash_password,
    issue_access_token,
    issue_mfa_token,
    mfa_enrollment_required,
    verify_password,
)
from openedr.credentials import hash_credential
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.metrics import LOGINS
from openedr.models import ROLE_RANK, ConsoleSession, LoginThrottle, Role, Tenant, User
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

REFRESH_COOKIE = "openedr_refresh"
CSRF_HEADER = "x-openedr-csrf"

public = APIRouter(prefix="/api/auth", tags=["auth"])
protected = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
    password: str = Field(min_length=1, max_length=256)


class ChangePasswordBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


def user_view(user: User, tenant: Tenant | None = None) -> dict[str, Any]:
    view = {
        "id": str(user.id),
        "tenant_id": str(user.tenant_id),
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role,
        "is_platform_admin": user.is_platform_admin,
        "disabled": user.disabled,
        "must_change_password": user.must_change_password,
        "last_login_at": iso(user.last_login_at),
        "created_at": iso(user.created_at),
        "mfa_enabled": user.mfa_enabled_at is not None,
    }
    if tenant is not None:
        view["mfa_enrollment_required"] = mfa_enrollment_required(user, tenant)
    return view


def _set_refresh(response: JSONResponse, token: str) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=get_settings().console_refresh_ttl_s,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/api/auth",
    )


def _require_csrf(request: Request) -> None:
    # Custom header: a cross-site form or image cannot add it, and CORS is not enabled.
    if request.headers.get(CSRF_HEADER) != "1":
        raise ApiError(403, "csrf", f"missing {CSRF_HEADER} header")


def _token_response(user: User, session: ConsoleSession, refresh: str) -> JSONResponse:
    access, ttl = issue_access_token(user, session)
    response = JSONResponse(
        {
            "access_token": access,
            "token_type": "bearer",
            "expires_in": ttl,
            "must_change_password": user.must_change_password,
            "user": user_view(user, session_tenant(user)),
        }
    )
    _set_refresh(response, refresh)
    return response


def _throttle_key(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def _blocked(db: Session, key: str, now: datetime) -> bool:
    row = db.get(LoginThrottle, key)
    return row is not None and row.blocked_until is not None and to_utc(row.blocked_until) > now


def _register_failure(db: Session, key: str, limit: int, now: datetime) -> bool:
    """Count one failure; return True when this failure starts a block."""
    s = get_settings()
    row = db.get(LoginThrottle, key, with_for_update=True)
    if row is None:
        row = LoginThrottle(key=key, failures=0, window_start=now)
        db.add(row)
    if (now - to_utc(row.window_start)).total_seconds() > s.login_window_s:
        row.failures, row.window_start = 0, now
    row.failures += 1
    if row.failures >= limit:
        row.blocked_until = now + timedelta(seconds=s.login_lockout_s)
        row.failures, row.window_start = 0, now
        return True
    return False


@public.post("/login")
def login(body: LoginBody, request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    s = get_settings()
    ip = client_ip(request) or "unknown"
    now = utc_now()
    username = body.username.strip().lower()
    pair_key = _throttle_key("pair", username, ip)
    user_key = _throttle_key("user", username)
    blocked = _blocked(db, pair_key, now) or _blocked(db, user_key, now)
    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    valid = verify_password(user.password_hash if user else None, body.password)
    tenant = db.get(Tenant, user.tenant_id) if user else None
    # A service account's shadow user (API v1) never logs in: its password is not a hash, and it is refused here too.
    if (
        blocked
        or user is None
        or not valid
        or user.disabled
        or user.is_service
        or tenant is None
        or tenant.disabled_at is not None
    ):
        reason = "blocked" if blocked else "invalid"
        if not blocked and not valid:
            if _register_failure(db, pair_key, s.login_max_failures, now):
                reason = "blocked_pair"
            if _register_failure(db, user_key, s.login_user_max_failures, now):
                reason = "blocked_user"
        audit.record(
            db,
            action="auth.login",
            actor_type="user",
            actor_id=username[:64],
            tenant_id=user.tenant_id if user else None,
            outcome="failure",
            ip=ip,
            detail={"reason": reason},
        )
        db.commit()
        LOGINS.labels("failure").inc()
        raise ApiError(401, "invalid_credentials", "invalid username or password")
    if user.mfa_enabled_at is not None:
        # Second factor: no session yet, only a short-lived, single-use token bound to this user.
        mfa_token = issue_mfa_token(user)  # stores its jti on the user: before the commit
        audit.record(
            db,
            action="auth.login",
            actor_type="user",
            actor_id=str(user.id),
            tenant_id=user.tenant_id,
            outcome="mfa_pending",
            ip=ip,
        )
        db.commit()
        return JSONResponse({"mfa_required": True, "mfa_token": mfa_token})
    return _open_session(db, user, request, ip, now, "password")


def _open_session(db: Session, user: User, request: Request, ip: str, now: datetime, method: str) -> JSONResponse:
    user.last_login_at = now
    refresh = f"orf_{secrets.token_urlsafe(32)}"
    session = ConsoleSession(
        user_id=user.id,
        tenant_id=user.tenant_id,
        refresh_hash=hash_credential(refresh),
        # The tenant's session maximum (Configurações › Segurança), never above OPENEDR_CONSOLE_REFRESH_TTL_S.
        expires_at=now + timedelta(seconds=tenant_settings.session_max_seconds(db, user.tenant_id)),
        ip=ip,
        user_agent=(request.headers.get("user-agent") or "")[:256],
    )
    db.add(session)
    db.flush()
    audit.record(
        db,
        action="auth.login",
        actor_type="user",
        actor_id=str(user.id),
        tenant_id=user.tenant_id,
        outcome="success",
        ip=ip,
        detail={"method": method},
    )
    db.commit()
    LOGINS.labels("success").inc()
    return _token_response(user, session, refresh)


class MfaVerifyBody(BaseModel):
    mfa_token: str = Field(min_length=1, max_length=2048)
    code: str | None = Field(default=None, max_length=16)
    recovery_code: str | None = Field(default=None, max_length=32)


@public.post("/mfa/verify")
def mfa_verify(body: MfaVerifyBody, request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Second step of the login: a TOTP code (or a one-time recovery code) for the pending login."""
    s = get_settings()
    ip = client_ip(request) or "unknown"
    now = utc_now()
    user_id, jti = decode_mfa_token(body.mfa_token)
    user = db.get(User, user_id, with_for_update=True)
    tenant = db.get(Tenant, user.tenant_id) if user else None
    if (
        user is None
        or user.disabled
        or user.mfa_enabled_at is None
        or tenant is None
        or tenant.disabled_at
        or not jti
        or user.mfa_login_jti != jti  # used, or superseded by a newer password step
    ):
        raise ApiError(401, "invalid_credentials", "invalid or expired second factor")
    key = _throttle_key("mfa", str(user.id))
    ok = False
    if not _blocked(db, key, now):
        if body.code:
            step = mfa.verify(mfa.unseal(user.mfa_secret_enc, user.id), body.code, user.mfa_last_step)
            if step is not None:
                user.mfa_last_step, ok = step, True
        elif body.recovery_code:
            remaining = mfa.consume_recovery_code(list(user.mfa_recovery or []), body.recovery_code)
            if remaining is not None:
                user.mfa_recovery, ok = remaining, True
    if not ok:
        _register_failure(db, key, s.login_max_failures, now)
        audit.record(
            db,
            action="auth.mfa",
            actor_type="user",
            actor_id=str(user.id),
            tenant_id=user.tenant_id,
            outcome="failure",
            ip=ip,
        )
        db.commit()
        raise ApiError(401, "invalid_credentials", "invalid or expired second factor")
    user.mfa_login_jti = None
    return _open_session(db, user, request, ip, now, "totp" if body.code else "recovery_code")


@public.post("/refresh")
def refresh(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    _require_csrf(request)
    presented = request.cookies.get(REFRESH_COOKIE)
    if not presented:
        raise ApiError(401, "unauthorized", "no refresh token")
    digest = hash_credential(presented)
    session = db.execute(
        select(ConsoleSession)
        .where(or_(ConsoleSession.refresh_hash == digest, ConsoleSession.previous_refresh_hash == digest))
        .with_for_update()
    ).scalar_one_or_none()
    now = utc_now()
    if session is None or session.revoked_at is not None or to_utc(session.expires_at) <= now:
        raise ApiError(401, "unauthorized", "refresh token is not valid")
    if (
        session.refresh_hash != digest
        and session.rotated_at is not None
        and (now - to_utc(session.rotated_at)).total_seconds() <= get_settings().console_refresh_grace_s
    ):
        # The previous token, seconds after a rotation: another tab of the same browser refreshed
        # first and the browser already holds the new cookie. Ask it to retry; do not kill the session.
        raise ApiError(409, "refresh_superseded", "the session was just refreshed; retry")
    if session.refresh_hash != digest:
        # A rotated token came back later: someone else holds the newer one. Kill the session.
        session.revoked_at = now
        session.revoke_reason = "refresh_reuse"
        audit.record(
            db,
            action="auth.refresh_reuse",
            actor_type="user",
            actor_id=str(session.user_id),
            tenant_id=session.tenant_id,
            outcome="denied",
            ip=client_ip(request),
        )
        db.commit()
        raise ApiError(401, "unauthorized", "refresh token reuse detected; session revoked")
    last_use = to_utc(session.rotated_at or session.created_at)
    if tenant_settings.session_idle_expired(db, session.tenant_id, last_use, now):
        # Not refreshed within the tenant's inactivity limit (Configurações › Segurança): the session ends.
        session.revoked_at = now
        session.revoke_reason = "idle_timeout"
        audit.record(
            db,
            action="auth.session_idle_timeout",
            actor_type="user",
            actor_id=str(session.user_id),
            tenant_id=session.tenant_id,
            outcome="denied",
            ip=client_ip(request),
        )
        db.commit()
        raise ApiError(401, "session_idle_timeout", "the session ended after a period without use; sign in again")
    user = db.get(User, session.user_id)
    if user is None or user.disabled:
        raise ApiError(401, "unauthorized", "user disabled")
    new_refresh = f"orf_{secrets.token_urlsafe(32)}"
    session.previous_refresh_hash = session.refresh_hash
    session.refresh_hash = hash_credential(new_refresh)
    session.rotated_at = now
    db.commit()
    return _token_response(user, session, new_refresh)


@public.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    _require_csrf(request)
    presented = request.cookies.get(REFRESH_COOKIE)
    if presented:
        session = db.execute(
            select(ConsoleSession).where(ConsoleSession.refresh_hash == hash_credential(presented))
        ).scalar_one_or_none()
        if session is not None and session.revoked_at is None:
            session.revoked_at = utc_now()
            session.revoke_reason = "logout"
            audit.record(
                db,
                action="auth.logout",
                actor_type="user",
                actor_id=str(session.user_id),
                tenant_id=session.tenant_id,
                ip=client_ip(request),
            )
            db.commit()
    response = JSONResponse({})
    response.delete_cookie(REFRESH_COOKIE, path="/api/auth")
    return response


def session_tenant(user: User) -> Tenant | None:
    db = object_session(user)
    return db.get(Tenant, user.tenant_id) if db is not None else None


class MfaCodeBody(BaseModel):
    code: str = Field(min_length=6, max_length=16)


class MfaDisableBody(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=16)


@protected.post("/mfa/setup")
def mfa_setup(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Start enrolling a TOTP authenticator. The secret is shown here, before activation, only."""
    user = principal.user
    if user.mfa_enabled_at is not None:
        raise ApiError(409, "mfa_enabled", "a second factor is already active; disable it first")
    secret = mfa.new_secret()
    user.mfa_pending_enc = mfa.seal(secret, user.id)
    db.commit()
    return {
        "secret": mfa.b32(secret),
        "otpauth_uri": mfa.otpauth_uri(secret, user.username),
        "digits": mfa.DIGITS,
        "period": mfa.PERIOD,
    }


@protected.post("/mfa/activate")
def mfa_activate(
    body: MfaCodeBody,
    request: Request,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, principal.user.id, with_for_update=True)
    if user.mfa_enabled_at is not None or user.mfa_pending_enc is None:
        raise ApiError(409, "invalid_state", "call /api/auth/mfa/setup first")
    secret = mfa.unseal(user.mfa_pending_enc, user.id)
    step = mfa.verify(secret, body.code, None)
    if step is None:
        raise ApiError(400, "invalid_code", "the code does not match; check the device clock")
    codes, digests = mfa.new_recovery_codes()
    user.mfa_secret_enc, user.mfa_pending_enc = user.mfa_pending_enc, None
    user.mfa_enabled_at, user.mfa_last_step, user.mfa_recovery = utc_now(), step, digests
    audit.record(
        db,
        action="auth.mfa_enable",
        actor_type="user",
        actor_id=str(user.id),
        tenant_id=user.tenant_id,
        ip=client_ip(request),
    )
    db.commit()
    return {"enabled": True, "recovery_codes": codes, "note": "shown once"}


@protected.post("/mfa/disable")
def mfa_disable(
    body: MfaDisableBody,
    request: Request,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, principal.user.id, with_for_update=True)
    if user.mfa_enabled_at is None:
        raise ApiError(409, "invalid_state", "no second factor is active")
    tenant = principal.tenant
    rank = ROLE_RANK[Role.ADMIN] if user.is_platform_admin else ROLE_RANK[Role(user.role)]
    if tenant.mfa_min_role and rank >= ROLE_RANK[Role(tenant.mfa_min_role)]:
        raise ApiError(403, "mfa_required", "your tenant requires a second factor for your role")
    # Same failure budget as the second factor at login (R4-05): a stolen session cannot guess the code.
    s, now, ip = get_settings(), utc_now(), client_ip(request)
    key = _throttle_key("mfa", str(user.id))
    step = None
    password_ok = False
    if not _blocked(db, key, now):
        password_ok = verify_password(user.password_hash, body.password)
        step = mfa.verify(mfa.unseal(user.mfa_secret_enc, user.id), body.code, user.mfa_last_step)
    if not password_ok or step is None:
        _register_failure(db, key, s.login_max_failures, now)
        audit.record(
            db,
            action="auth.mfa_disable",
            actor_type="user",
            actor_id=str(user.id),
            tenant_id=user.tenant_id,
            outcome="failure",
            ip=ip,
        )
        db.commit()
        # 400, not 401: the session is fine, the confirmation is wrong (or the budget is spent).
        raise ApiError(400, "invalid_credentials", "invalid password or code")
    user.mfa_last_step = step
    user.mfa_secret_enc = user.mfa_pending_enc = None
    user.mfa_enabled_at, user.mfa_last_step, user.mfa_recovery = None, None, []
    audit.record(
        db,
        action="auth.mfa_disable",
        actor_type="user",
        actor_id=str(user.id),
        tenant_id=user.tenant_id,
        ip=ip,
    )
    db.commit()
    return {"enabled": False}


@protected.get("/me")
def me(principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    return {
        **user_view(principal.user, principal.tenant),
        "tenant": {"id": str(principal.tenant.id), "slug": principal.tenant.slug, "name": principal.tenant.name},
    }


@protected.post("/change-password")
def change_password(
    body: ChangePasswordBody,
    request: Request,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    user = db.get(User, principal.user.id)
    assert user is not None
    if not verify_password(user.password_hash, body.current_password):
        raise ApiError(400, "invalid_credentials", "current password is wrong")
    if body.new_password == body.current_password:
        raise ApiError(400, "weak_password", "the new password must differ from the current one")
    check_password_policy(body.new_password, user.username)
    now = utc_now()
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    user.password_changed_at = now
    db.execute(
        update(ConsoleSession)
        .where(
            ConsoleSession.user_id == user.id,
            ConsoleSession.id != principal.session.id,
            ConsoleSession.revoked_at.is_(None),
        )
        .values(revoked_at=now, revoke_reason="password_changed")
    )
    audit.record(
        db,
        action="auth.change_password",
        actor_type="user",
        actor_id=str(user.id),
        tenant_id=user.tenant_id,
        ip=client_ip(request),
    )
    db.commit()
    return {"status": "changed"}
