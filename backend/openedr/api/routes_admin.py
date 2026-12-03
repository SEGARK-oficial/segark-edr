"""Tenants (platform administrators), users and enrollment tokens (tenant administrators)."""

import re
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit, sitebundle, tenant_settings, terminal
from openedr.api.routes_auth import user_view
from openedr.api.security import Principal, hash_password, require_platform_admin, require_role
from openedr.credentials import hash_credential, new_credential
from openedr.db import get_db
from openedr.gateway.identity import MAX_TAGS, TAG_KEY_RE
from openedr.http import ApiError, client_ip
from openedr.models import ROLE_RANK, ConsoleSession, EnrollmentToken, Role, Tenant, User
from openedr.policy.base import ensure_base_policies
from openedr.secret_policy import generate_secret
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["administration"])

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
USERNAME_LOCAL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")


def page(limit: int, offset: int) -> tuple[int, int]:
    if not 1 <= limit <= 200 or offset < 0:
        raise ApiError(400, "invalid_request", "limit must be 1..200 and offset >= 0")
    return limit, offset


# ------------------------------------------------------------------------------ tenants


class TenantCreate(BaseModel):
    slug: str = Field(min_length=2, max_length=63)
    name: str = Field(min_length=1, max_length=200)
    admin_username: str = Field(min_length=2, max_length=128)

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str) -> str:
        if not SLUG_RE.match(v):
            raise ValueError("slug must be lowercase letters, digits and dashes")
        return v


def tenant_view(t: Tenant) -> dict[str, Any]:
    return {
        "id": str(t.id),
        "slug": t.slug,
        "name": t.name,
        "created_at": iso(t.created_at),
        "disabled": t.disabled_at is not None,
        "disabled_at": iso(t.disabled_at),
        "disabled_reason": t.disabled_reason,
        "purged": t.purged_at is not None,
        "mfa_min_role": t.mfa_min_role,
        "require_pop": t.require_pop,
    }


@router.get("/tenants")
def list_tenants(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.execute(select(Tenant).order_by(Tenant.created_at)).scalars().all()
    return {"items": [tenant_view(t) for t in rows]}


@router.post("/tenants", status_code=201)
def create_tenant(
    body: TenantCreate,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not get_settings().multi_tenant:
        raise ApiError(
            409,
            "single_tenant",
            "this stack serves one company; deploy another stack for another "
            "company (OPENEDR_MULTI_TENANT=true enables the experimental mode)",
        )
    username = qualified_username(body.admin_username, body.slug)
    temp_password = generate_secret(20)
    tenant = Tenant(slug=body.slug, name=body.name)
    db.add(tenant)
    try:
        db.flush()
        admin = User(
            tenant_id=tenant.id,
            username=username,
            role=Role.ADMIN.value,
            password_hash=hash_password(temp_password),
            must_change_password=True,
            created_by=principal.user.id,
            credential_issued_by=principal.user.id,
        )
        db.add(admin)
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "conflict", "tenant slug or username already exists") from exc
    ensure_base_policies(db, tenant.id)  # the four base policies, recommended values, published
    audit.record(
        db,
        action="tenant.create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tenant.id,
        target_type="tenant",
        target_id=str(tenant.id),
        ip=client_ip(request),
    )
    db.commit()
    return {
        "tenant": tenant_view(tenant),
        "admin": user_view(admin),
        "temporary_password": temp_password,
        "note": "shown once; the admin must change it at first login",
    }


# ------------------------------------------------------------------------------ users


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=128)
    role: Role = Role.VIEWER
    full_name: str | None = Field(default=None, max_length=200)
    email: str | None = Field(default=None, max_length=254)


class UserPatch(BaseModel):
    role: Role | None = None
    disabled: bool | None = None
    full_name: str | None = Field(default=None, max_length=200)
    email: str | None = Field(default=None, max_length=254)


class TenantDisable(BaseModel):
    reason: str = Field(min_length=3, max_length=256)


def _other_tenant(db: Session, principal: Principal, tenant_id: uuid.UUID) -> Tenant:
    tenant = db.get(Tenant, tenant_id, with_for_update=True)
    if tenant is None:
        raise ApiError(404, "not_found", "tenant not found")
    if tenant.id == principal.tenant_id:
        raise ApiError(409, "conflict", "the platform administrators' own tenant cannot be disabled")
    return tenant


@router.post("/tenants/{tenant_id}/disable")
def disable_tenant(
    tenant_id: uuid.UUID,
    body: TenantDisable,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Stop a tenant: logins, console sessions, agent sessions and enrollment are refused at once.

    Data is kept; `openedr purge-tenant` (operator, owner credentials) erases it later.
    """
    tenant = _other_tenant(db, principal, tenant_id)
    if tenant.disabled_at is None:
        tenant.disabled_at, tenant.disabled_reason = utc_now(), body.reason
        db.execute(
            update(ConsoleSession)
            .where(ConsoleSession.tenant_id == tenant.id, ConsoleSession.revoked_at.is_(None))
            .values(revoked_at=utc_now())
        )
        audit.record(
            db,
            action="tenant.disable",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=tenant.id,
            target_type="tenant",
            target_id=str(tenant.id),
            ip=client_ip(request),
            detail={"reason": body.reason},
        )
    db.commit()
    return tenant_view(tenant)


@router.post("/tenants/{tenant_id}/enable")
def enable_tenant(
    tenant_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tenant = _other_tenant(db, principal, tenant_id)
    if tenant.purged_at is not None:
        raise ApiError(409, "purged", "a purged tenant cannot be re-enabled")
    if tenant.disabled_at is not None:
        tenant.disabled_at, tenant.disabled_reason = None, None
        audit.record(
            db,
            action="tenant.enable",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=tenant.id,
            target_type="tenant",
            target_id=str(tenant.id),
            ip=client_ip(request),
        )
    db.commit()
    return tenant_view(tenant)


def _tenant_user(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    # A service account's shadow user is managed under Integrações (routes_integrations), never as a person.
    if user is None or user.tenant_id != principal.tenant_id or user.is_service:
        raise ApiError(404, "not_found", "user not found")
    return user


def _managed_user(db: Session, principal: Principal, user_id: uuid.UUID) -> User:
    """A user the principal may change: same tenant, not above the principal's role, and a platform
    administrator only by another platform administrator (R2-03)."""
    user = _tenant_user(db, principal, user_id)
    if user.is_platform_admin and not principal.user.is_platform_admin:
        raise ApiError(403, "forbidden", "only a platform administrator can manage a platform administrator")
    if ROLE_RANK[Role(user.role)] > ROLE_RANK[principal.role]:
        raise ApiError(403, "forbidden", "cannot manage a user above your own role")
    return user


def qualified_username(name: str, tenant_slug: str) -> str:
    """Usernames are ``<name>@<tenant slug>``: unique per tenant by construction, so no tenant can
    probe another tenant's usernames (N-08)."""
    local = name.strip().lower()
    suffix = f"@{tenant_slug}"
    if local.endswith(suffix):
        local = local[: -len(suffix)]
    if "@" in local or not USERNAME_LOCAL_RE.match(local):
        raise ApiError(
            400, "invalid_request", "username: letters, digits, '.', '_' or '-' (the @tenant suffix is added)"
        )
    return local + suffix


@router.get("/users")
def list_users(
    limit: int = 50,
    offset: int = 0,
    q: str = Query(default="", max_length=128),
    role: Role | None = None,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    base = select(User).where(User.tenant_id == principal.tenant_id, User.is_service.is_(False))
    if role:
        base = base.where(User.role == role.value)
    if term := q.strip():
        base = base.where(
            or_(
                User.username.icontains(term, autoescape=True),
                User.full_name.icontains(term, autoescape=True),
                User.email.icontains(term, autoescape=True),
            )
        )
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(User.username).limit(limit).offset(offset)).scalars().all()
    return {"items": [user_view(u) for u in rows], "total": total, "limit": limit, "offset": offset}


@router.post("/users", status_code=201)
def create_user(
    body: UserCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    username = qualified_username(body.username, principal.tenant.slug)
    if ROLE_RANK[body.role] > ROLE_RANK[principal.role]:
        raise ApiError(403, "forbidden", "cannot grant a role above your own")
    temp_password = generate_secret(20)
    user = User(
        tenant_id=principal.tenant_id,
        username=username,
        role=body.role.value,
        full_name=body.full_name,
        email=body.email,
        password_hash=hash_password(temp_password),
        must_change_password=True,
        created_by=principal.user.id,
        credential_issued_by=principal.user.id,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "conflict", "username already exists") from exc
    audit.record(
        db,
        action="user.create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="user",
        target_id=str(user.id),
        ip=client_ip(request),
        detail={"role": user.role},
    )
    db.commit()
    return {"user": user_view(user), "temporary_password": temp_password, "note": "shown once"}


@router.patch("/users/{user_id}")
def patch_user(
    user_id: uuid.UUID,
    body: UserPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = _managed_user(db, principal, user_id)
    if user.id == principal.user.id and (body.role is not None or body.disabled is not None):
        raise ApiError(400, "invalid_request", "you cannot change your own role or disable yourself")
    if body.role is not None:
        if ROLE_RANK[body.role] > ROLE_RANK[principal.role]:
            raise ApiError(403, "forbidden", "cannot grant a role above your own")
        user.role = body.role.value
    if body.disabled is not None:
        user.disabled = body.disabled
        if body.disabled:
            now = utc_now()
            for session in db.execute(
                select(ConsoleSession).where(ConsoleSession.user_id == user.id, ConsoleSession.revoked_at.is_(None))
            ).scalars():
                session.revoked_at = now
                session.revoke_reason = "user_disabled"
    if body.full_name is not None:
        user.full_name = body.full_name
    if body.email is not None:
        user.email = body.email
    audit.record(
        db,
        action="user.update",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="user",
        target_id=str(user.id),
        ip=client_ip(request),
        detail=body.model_dump(exclude_none=True, mode="json"),
    )
    db.commit()
    return user_view(user)


@router.post("/users/{user_id}/reset-password")
def reset_password(
    user_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = _managed_user(db, principal, user_id)
    temp_password = generate_secret(20)
    user.password_hash = hash_password(temp_password)
    user.must_change_password = True
    user.credential_issued_by = principal.user.id
    now = utc_now()
    for session in db.execute(
        select(ConsoleSession).where(ConsoleSession.user_id == user.id, ConsoleSession.revoked_at.is_(None))
    ).scalars():
        session.revoked_at = now
        session.revoke_reason = "password_reset"
    audit.record(
        db,
        action="user.reset_password",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="user",
        target_id=str(user.id),
        ip=client_ip(request),
    )
    db.commit()
    return {"temporary_password": temp_password, "note": "shown once"}


@router.post("/users/{user_id}/reset-mfa")
def reset_mfa(
    user_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """For a lost authenticator: the user enrolls again at next login. Like a password reset, this
    makes the admin the issuer of the account's credential (four eyes, R2-01)."""
    user = _managed_user(db, principal, user_id)
    if user.id == principal.user.id:
        raise ApiError(400, "invalid_request", "use /api/auth/mfa/disable for your own account")
    if user.mfa_enabled_at is None and user.mfa_pending_enc is None:
        raise ApiError(409, "invalid_state", "this user has no second factor to reset")
    user.mfa_secret_enc = user.mfa_pending_enc = None
    user.mfa_enabled_at, user.mfa_last_step, user.mfa_recovery = None, None, []
    user.credential_issued_by = principal.user.id
    now = utc_now()
    for session in db.execute(
        select(ConsoleSession).where(ConsoleSession.user_id == user.id, ConsoleSession.revoked_at.is_(None))
    ).scalars():
        session.revoked_at, session.revoke_reason = now, "mfa_reset"
    audit.record(
        db,
        action="user.reset_mfa",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="user",
        target_id=str(user.id),
        ip=client_ip(request),
    )
    db.commit()
    return {"mfa_enabled": False}


class MfaPolicy(BaseModel):
    min_role: Role | None = None  # None = second factor optional for everyone


@router.post("/tenants/{tenant_id}/mfa-policy")
def set_mfa_policy(
    tenant_id: uuid.UUID,
    body: MfaPolicy,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tenant = db.get(Tenant, tenant_id, with_for_update=True)
    if tenant is None:
        raise ApiError(404, "not_found", "tenant not found")
    if tenant.id == principal.tenant_id and body.min_role is None:
        raise ApiError(409, "conflict", "the platform administrators' tenant keeps MFA mandatory")
    tenant.mfa_min_role = body.min_role.value if body.min_role else None
    # An explicit choice: a later, stricter default never overrides it (openedr/tenant_settings.py).
    tenant_settings.mark_explicit(db, tenant.id, "mfa_min_role", tenant.mfa_min_role, principal.user.id)
    audit.record(
        db,
        action="tenant.mfa_policy",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tenant.id,
        target_type="tenant",
        target_id=str(tenant.id),
        ip=client_ip(request),
        detail={"min_role": tenant.mfa_min_role},
    )
    db.commit()
    return tenant_view(tenant)


class PopPolicy(BaseModel):
    require_pop: bool


@router.post("/tenants/{tenant_id}/pop-policy")
def set_pop_policy(
    tenant_id: uuid.UUID,
    body: PopPolicy,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """``require_pop`` on: the session refresh of a device WITHOUT a registered device key is refused
    (``401 pop_required``). Legacy agents authenticate with the bearer alone, which a copy of the credential replays;
    an agent that can send a v2 proof registers its key on the same refresh and is not affected. Off by default."""
    tenant = db.get(Tenant, tenant_id, with_for_update=True)
    if tenant is None:
        raise ApiError(404, "not_found", "tenant not found")
    before = tenant.require_pop
    tenant.require_pop = body.require_pop
    audit.record(
        db,
        action="tenant.pop_policy",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tenant.id,
        target_type="tenant",
        target_id=str(tenant.id),
        ip=client_ip(request),
        detail={"require_pop": tenant.require_pop, "was": before},
    )
    db.commit()
    return tenant_view(tenant)


# ------------------------------------------------------------------------------ enrollment tokens


DEFAULT_TOKEN_MAX_USES = 100
DEFAULT_TOKEN_DAYS = 7


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    group: str | None = Field(default=None, max_length=128)
    tags: dict[str, str] = Field(default_factory=dict)
    # Security review 11/2026: a token is a bearer secret that lands in provisioning systems, so it is bounded by
    # default: 100 enrollments and 7 days. A larger fleet or a longer window is an explicit choice; so is an
    # unlimited token (``"max_uses": null``).
    max_uses: int | None = Field(default=DEFAULT_TOKEN_MAX_USES, ge=1, le=1_000_000)
    expires_in_days: int = Field(default=DEFAULT_TOKEN_DAYS, ge=1, le=365)
    allow_session_reauth: bool = False  # N-01: opt-in, and only for the token that enrolled the device
    # The agent chooses its own group (``group`` of POST /enroll) when this token fixes none. Off: the device lands
    # in ``default`` (or the token's group); a group steers the policies a host gets, so the host must not pick it.
    allow_agent_group: bool = False

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_TAGS:
            raise ValueError(f"at most {MAX_TAGS} tags")
        for k, v in value.items():
            if not TAG_KEY_RE.match(k) or len(v) > 128 or not v.isprintable():
                raise ValueError("invalid tag")
        return value


def token_view(t: EnrollmentToken) -> dict[str, Any]:
    return {
        "id": str(t.id),
        "name": t.name,
        "prefix": t.display_prefix,
        "group": t.group_name,
        "tags": t.tags,
        "max_uses": t.max_uses,
        "uses": t.uses,
        "allow_session_reauth": t.allow_session_reauth,
        "allow_agent_group": t.allow_agent_group,
        "expires_at": iso(t.expires_at),
        "revoked": t.revoked_at is not None,
        "created_at": iso(t.created_at),
    }


@router.get("/enrollment-tokens")
def list_tokens(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = (
        db.execute(
            select(EnrollmentToken)
            .where(EnrollmentToken.tenant_id == principal.tenant_id)
            .order_by(EnrollmentToken.created_at.desc())
        )
        .scalars()
        .all()
    )
    return {"items": [token_view(t) for t in rows]}


@router.post("/enrollment-tokens", status_code=201)
def create_token(
    body: TokenCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    secret = new_credential("oet")
    # Never longer than the tenant's maximum validity (Configurações › Segurança; default 90 days).
    days = tenant_settings.enrollment_token_days(db, principal.tenant_id, body.expires_in_days)
    token = EnrollmentToken(
        tenant_id=principal.tenant_id,
        name=body.name,
        token_hash=hash_credential(secret),
        display_prefix=secret[:10],
        group_name=body.group,
        tags=body.tags,
        max_uses=body.max_uses,
        allow_session_reauth=body.allow_session_reauth,
        allow_agent_group=body.allow_agent_group,
        expires_at=utc_now() + timedelta(days=days),
        created_by=principal.user.id,
    )
    db.add(token)
    db.flush()
    audit.record(
        db,
        action="enrollment_token.create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="enrollment_token",
        target_id=str(token.id),
        ip=client_ip(request),
        detail={
            "name": body.name,
            "max_uses": body.max_uses,
            "expires_in_days": days,
            "allow_agent_group": body.allow_agent_group,
        },
    )
    db.commit()
    return {**token_view(token), "token": secret, "note": "shown once"}


@router.post("/enrollment-tokens/{token_id}/revoke")
def revoke_token(
    token_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    token = db.get(EnrollmentToken, token_id)
    if token is None or token.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "token not found")
    if token.revoked_at is None:
        token.revoked_at = utc_now()
        audit.record(
            db,
            action="enrollment_token.revoke",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="enrollment_token",
            target_id=str(token.id),
            ip=client_ip(request),
        )
        db.commit()
    return token_view(token)


# ------------------------------------------------------------------------------ site bundle


@router.get("/site-bundle")
def site_bundle(
    request: Request, principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> Response:
    settings = get_settings()
    if not settings.public_gateway_url:
        raise ApiError(503, "not_configured", "OPENEDR_PUBLIC_GATEWAY_URL is not set")
    try:
        data = sitebundle.build(
            settings.public_gateway_url,
            settings.spki_pins,
            Path(settings.site_ca_cert_path).read_bytes(),
            Path(settings.keyrings_dir),
            terminal.site_terminal(),  # Live Response: terminal JWT public key + agentd terminal section
        )
    except (OSError, sitebundle.SiteBundleError) as exc:
        raise ApiError(503, "not_configured", f"site bundle unavailable: {exc}") from exc
    audit.record(
        db,
        action="site_bundle.download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        ip=client_ip(request),
    )
    db.commit()
    return Response(
        data,
        media_type="application/gzip",
        headers={"Content-Disposition": 'attachment; filename="openedr-site.tar.gz"'},
    )
