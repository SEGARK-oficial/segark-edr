"""Console authentication and authorization.

* Passwords: Argon2id, minimum length 12, not equal to the username.
* Access token: HS256 JWT signed with ``OPENEDR_CONSOLE_JWT_SECRET`` (>= 48 random chars), 15 min,
  with ``aud``/``iss``/``typ=access``/``sid``. Every request re-checks the session row, so a
  logout or a disabled user takes effect immediately.
* Refresh token: opaque, stored hashed, rotated on every use; presenting an already rotated
  token revokes the whole session (token theft detection).
* Users with ``must_change_password`` can only call the endpoints in ``PASSWORD_CHANGE_ALLOWED``.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, Request, Response
from sqlalchemy.orm import Session

from openedr import service_principal
from openedr.db import get_db
from openedr.http import ApiError
from openedr.models import ROLE_RANK, ConsoleSession, Role, ServiceAccount, Tenant, User
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

_hasher = PasswordHasher()
# A real Argon2 hash used to equalise timing when the username does not exist.
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-credential")
PASSWORD_CHANGE_ALLOWED = {"/api/auth/change-password", "/api/auth/me", "/api/auth/logout"}
# What an account that must enroll a second factor can still call.
MFA_ENROLL_ALLOWED = PASSWORD_CHANGE_ALLOWED | {"/api/auth/mfa/setup", "/api/auth/mfa/activate"}
MFA_TOKEN_TTL_S = 300


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def check_password_policy(password: str, username: str) -> None:
    if len(password) < 12 or len(password) > 256:
        raise ApiError(400, "weak_password", "password must have 12 to 256 characters")
    if password.lower() == username.lower() or username.lower() in password.lower():
        raise ApiError(400, "weak_password", "password must not contain the username")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        raise ApiError(400, "weak_password", "use at least three of: lower, upper, digit, symbol")


def mfa_enrollment_required(user: User, tenant: Tenant) -> bool:
    """The tenant requires MFA for the user's role (platform administrators always count as
    admins) and the user has not enrolled one yet."""
    if user.mfa_enabled_at is not None or not tenant.mfa_min_role:
        return False
    rank = ROLE_RANK[Role.ADMIN] if user.is_platform_admin else ROLE_RANK[Role(user.role)]
    return rank >= ROLE_RANK[Role(tenant.mfa_min_role)]


def issue_mfa_token(user: User) -> str:
    """Proof that the password step succeeded; only /api/auth/mfa/verify accepts it, once: its jti is
    stored on the user and cleared when used (a newer password step replaces it)."""
    s = get_settings()
    now = int(utc_now().timestamp())
    jti = uuid.uuid4().hex
    user.mfa_login_jti = jti
    claims = {
        "sub": str(user.id),
        "tid": str(user.tenant_id),
        "typ": "mfa",
        "iss": s.console_jwt_issuer,
        "aud": s.console_jwt_audience,
        "iat": now,
        "exp": now + MFA_TOKEN_TTL_S,
        "jti": jti,
    }
    return jwt.encode(claims, s.require_console_secret(), algorithm="HS256")


def decode_mfa_token(token: str) -> tuple[uuid.UUID, str]:
    s = get_settings()
    try:
        claims = jwt.decode(
            token,
            s.require_console_secret(),
            algorithms=["HS256"],
            audience=s.console_jwt_audience,
            issuer=s.console_jwt_issuer,
            options={"require": ["exp", "sub", "typ"]},
        )
        if claims.get("typ") != "mfa":
            raise jwt.InvalidTokenError("not an MFA token")
        return uuid.UUID(str(claims["sub"])), str(claims.get("jti", ""))
    except (jwt.PyJWTError, ValueError) as exc:
        raise ApiError(401, "invalid_credentials", "invalid or expired second factor") from exc


def issue_access_token(user: User, session: ConsoleSession) -> tuple[str, int]:
    s = get_settings()
    now = utc_now()
    claims = {
        "sub": str(user.id),
        "tid": str(user.tenant_id),
        "sid": str(session.id),
        "role": user.role,
        "typ": "access",
        "iss": s.console_jwt_issuer,
        "aud": s.console_jwt_audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()) - 5,
        "exp": int((now + timedelta(seconds=s.console_access_ttl_s)).timestamp()),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, s.require_console_secret(), algorithm="HS256"), s.console_access_ttl_s


@dataclass
class Principal:
    user: User
    tenant: Tenant
    # None for a service account of the API v1 (openedr/service_principal.py): it has no console session.
    session: ConsoleSession | None
    service_account: ServiceAccount | None = None

    @property
    def tenant_id(self) -> uuid.UUID:
        return self.user.tenant_id

    @property
    def role(self) -> Role:
        return Role(self.user.role)

    @property
    def actor(self) -> str:
        return f"user:{self.user.id}"

    def has_role(self, minimum: str | Role) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[Role(minimum)]


def _decode(token: str) -> dict[str, object]:
    s = get_settings()
    try:
        claims = jwt.decode(
            token,
            s.require_console_secret(),
            algorithms=["HS256"],
            audience=s.console_jwt_audience,
            issuer=s.console_jwt_issuer,
            options={"require": ["exp", "iat", "sub", "sid", "tid", "typ"]},
            leeway=10,
        )
    except jwt.PyJWTError as exc:
        raise ApiError(401, "unauthorized", "invalid or expired token", headers={"WWW-Authenticate": "Bearer"}) from exc
    if claims.get("typ") != "access":
        raise ApiError(401, "unauthorized", "not an access token", headers={"WWW-Authenticate": "Bearer"})
    return claims


V1_PREFIX = "/api/v1/"


def _service_principal(request: Request, response: Response, db: Session, token: str) -> Principal:
    """A service account's bearer, accepted only by the API v1: its shadow user with the account's ``max_role``."""
    if not request.url.path.startswith(V1_PREFIX):
        raise ApiError(
            401,
            "unauthorized",
            "service credentials are accepted only by the API v1 (/api/v1) and the SIEM collector",
            headers={"WWW-Authenticate": "Bearer"},
        )
    account = service_principal.lookup(db, token)
    if account is None:
        raise ApiError(401, "unauthorized", "valid service credential required", headers={"WWW-Authenticate": "Bearer"})
    service_principal.check_network(request, account)
    limit, remaining = service_principal.rate_limit(account.id)
    response.headers["X-RateLimit-Limit"] = str(limit)
    response.headers["X-RateLimit-Remaining"] = str(remaining)
    user = db.get(User, account.user_id)
    tenant = db.get(Tenant, account.tenant_id)
    if user is None or not user.is_service or user.disabled or tenant is None or tenant.disabled_at is not None:
        raise ApiError(401, "unauthorized", "valid service credential required", headers={"WWW-Authenticate": "Bearer"})
    service_principal.touch(db, request, account)
    return Principal(user=user, tenant=tenant, session=None, service_account=account)


def current_principal(request: Request, response: Response, db: Session = Depends(get_db)) -> Principal:
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise ApiError(401, "unauthorized", "authentication required", headers={"WWW-Authenticate": "Bearer"})
    token = header[7:].strip()
    if token.startswith(service_principal.TOKEN_PREFIX):
        return _service_principal(request, response, db, token)
    claims = _decode(token)
    try:
        user_id = uuid.UUID(str(claims["sub"]))
        session_id = uuid.UUID(str(claims["sid"]))
    except ValueError as exc:
        raise ApiError(401, "unauthorized", "invalid token") from exc
    user = db.get(User, user_id)
    session = db.get(ConsoleSession, session_id)
    if (
        user is None
        or user.disabled
        or session is None
        or session.user_id != user.id
        or session.revoked_at is not None
        or to_utc(session.expires_at) <= utc_now()
        or str(user.tenant_id) != str(claims["tid"])
    ):
        raise ApiError(401, "unauthorized", "session is no longer valid", headers={"WWW-Authenticate": "Bearer"})
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None or tenant.disabled_at is not None:
        raise ApiError(401, "unauthorized", "tenant disabled")
    if user.must_change_password and request.url.path not in PASSWORD_CHANGE_ALLOWED:
        raise ApiError(403, "password_change_required", "change your password before continuing")
    if mfa_enrollment_required(user, tenant) and request.url.path not in MFA_ENROLL_ALLOWED:
        raise ApiError(403, "mfa_enrollment_required", "set up a second factor before continuing")
    return Principal(user=user, tenant=tenant, session=session)


def require_role(minimum: str | Role):  # type: ignore[no-untyped-def]
    def _dep(principal: Principal = Depends(current_principal)) -> Principal:
        if not principal.has_role(minimum):
            raise ApiError(403, "forbidden", f"requires role {Role(minimum).value}")
        return principal

    return _dep


def require_scope(scope: str):  # type: ignore[no-untyped-def]
    """API v1: a service account needs ``scope``, and its writes stop while the tenant pauses automation. A console
    session on /api/v1 is judged by its role only, as in the console."""

    def _dep(
        request: Request, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
    ) -> Principal:
        account = principal.service_account
        if account is None:
            return principal
        if scope not in account.scopes:
            raise ApiError(403, "scope_denied", f"this service account lacks the scope {scope}")
        if request.method not in ("GET", "HEAD") and service_principal.automation_paused(db, principal.tenant_id):
            raise ApiError(423, "automation_paused", "the organization paused every write of its service accounts")
        return principal

    return _dep


def require_platform_admin(principal: Principal = Depends(current_principal)) -> Principal:
    if not principal.user.is_platform_admin:
        raise ApiError(403, "forbidden", "requires platform administrator")
    return principal


def _owns_credentials(user: User, now: datetime, window_s: int) -> bool:
    """The account has set its own password (no temporary one pending) and, when it has a second factor,
    enrolled it itself, and both happened at least ``window_s`` ago: whoever issued its credentials no
    longer controls it."""
    if user.must_change_password or user.password_changed_at is None:
        return False
    owned_at = to_utc(user.password_changed_at)
    if user.mfa_enabled_at is not None:
        owned_at = max(owned_at, to_utc(user.mfa_enabled_at))
    return (now - owned_at).total_seconds() >= window_s


def _controllers(db: Session, user: User, depth: int = 32) -> set[uuid.UUID]:
    """Every account that still controls ``user``: it created the account or issued its current
    credential, directly or through accounts it controls, and ``user`` has not taken ownership of
    its credentials yet (``_owns_credentials``)."""
    now, window = utc_now(), get_settings().four_eyes_independence_s
    seen: set[uuid.UUID] = set()
    frontier = [user]
    for _ in range(depth):
        nxt = []
        for u in frontier:
            if _owns_credentials(u, now, window):
                continue  # its issuers no longer control it, nor anything through it
            for cid in (u.created_by, u.credential_issued_by):
                if cid is not None and cid not in seen:
                    seen.add(cid)
                    if (c := db.get(User, cid)) is not None:
                        nxt.append(c)
        if not nxt:
            break
        frontier = nxt
    return seen


def require_independent_approver(db: Session, approver: User, requester_id: uuid.UUID | None, requested_at) -> None:  # type: ignore[no-untyped-def]
    """Four eyes means two people who do not control each other's accounts (N-07, R2-01, R3-01, R4-01):

    * not the same account;
    * the requester does not control the approver (created it or issued its credential, directly or
      through accounts it controls) — no sock puppet approving for its owner;
    * the approver does not control the requester — no account made or reset to file a request;
    * nobody controls both — one administrator cannot create or reset two accounts and use one to
      request and the other to approve (R4-01);
    * the approver's account predates the request;
    * the requester is known: a request whose author's account was deleted (``SET NULL``) cannot be
      approved at all (409 ``author_unknown``), since nobody can be shown independent of an unknown
      requester. Rejecting or cancelling it still works; the request is then made again.
    Control ends when an account has set its own password and second factor and
    ``four_eyes_independence_s`` (default 24 h) has passed. Without an identity provider the platform
    cannot prove that two accounts are two people: a single administrator who provisions two
    accounts and waits out that window can still pair them (docs/SECURITY.md)."""
    if requester_id is None:
        raise ApiError(
            409,
            "author_unknown",
            "the account that made this request no longer exists, so no approval can be independent of it: "
            "reject or cancel the request and make it again",
        )
    if approver.id == requester_id:
        raise ApiError(403, "four_eyes", "the requester cannot approve their own request")
    approver_controllers = _controllers(db, approver)
    if requester_id in approver_controllers:
        raise ApiError(
            403, "four_eyes", "the approver's account or credential was issued, directly or not, by the requester"
        )
    requester = db.get(User, requester_id)
    if requester is not None:
        requester_controllers = _controllers(db, requester)
        if approver.id in requester_controllers:
            raise ApiError(
                403, "four_eyes", "the requester's account or credential was issued, directly or not, by the approver"
            )
        if requester_controllers & approver_controllers:
            raise ApiError(
                403,
                "four_eyes",
                "the requester and the approver were provisioned by the same administrator and have not "
                "taken ownership of their credentials yet",
            )
    if approver.created_at is not None and to_utc(approver.created_at) >= to_utc(requested_at):
        raise ApiError(403, "four_eyes", "the approver account must predate the request")
