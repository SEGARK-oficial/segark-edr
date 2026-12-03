"""Agent identity: enrollment tokens, device sessions and bearer authentication.

Status codes follow the agent contract (CONTRATO_BACKEND_v1 §2–§4 and §10):

* 401 — the credential is unknown, expired or revoked, or the tenant is disabled. The agent refreshes
  once and then waits for a new enrollment token.
* 403 — only for a device an operator deliberately blocked, or an enrollment token the server
  refuses (agent exit 52). The agent tolerates 403 for a grace window, so it is never used for
  transient conditions.
* 410 + ``{"code": ...}`` — the device is gone: ``device_superseded`` (the same host enrolled again),
  ``device_removed`` (deregistered) or ``device_revoked``. Answered **only** to a request whose bearer is a
  credential of that very device (any of its sessions, current or historical: revoked or expired too), so
  its agent stops at once and exits 54 instead of waiting six hours on 401s. Any other bearer, or none, gets
  the uniform 401, whether the device exists, is gone or never existed: the answer never tells a stranger
  anything about a device id (review item 5). A device whose row is gone altogether (its sessions went with
  it) can no longer be told from a stranger, so it gets the 401 too.
"""

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from openedr import device_identity
from openedr.credentials import hash_credential, new_credential
from openedr.http import ApiError
from openedr.metrics import AGENT_AUTH_FAIL
from openedr.models import Device, DeviceSession, DeviceState, EnrollmentToken, InstallGrant, InstallLink, Tenant
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

TAG_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_TAGS = 32
GRANT_PREFIX = "oeg_"  # install grants (openedr.install_script.GRANT_PREFIX)

# Contract §10: the 410 code of each state an agent can never come back from.
GONE_CODES = {
    DeviceState.SUPERSEDED.value: "device_superseded",
    DeviceState.DEREGISTERED.value: "device_removed",
    DeviceState.REVOKED.value: "device_revoked",
}
# Agent package D (contract identidade-dispositivo.md §5): ``cloned`` is not a device state (the device stays
# active for the original host); it is answered per request, only to the copy of a cloned image whose proof of
# possession verified (openedr/device_identity.py). Every 410 code an agent can receive:
AGENT_GONE_CODES = frozenset({*GONE_CODES.values(), device_identity.CLONED})
GONE_RETRY_AFTER_S = 86400  # an old agent that ignores the code retries at most once a day


def gone_code(device: Device | None) -> str | None:
    """The 410 code of a device (None = it still exists for the agent)."""
    if device is None:
        return "device_removed"
    return GONE_CODES.get(device.state)


def device_gone(code: str) -> ApiError:
    AGENT_AUTH_FAIL.labels(code).inc()
    return ApiError(
        410,
        code,
        "this device no longer exists on the platform; the agent must enroll again with a new token",
        headers={"Retry-After": str(GONE_RETRY_AFTER_S)},
        body={"code": code},
    )


def _printable(value: str) -> bool:
    return value.isprintable()


class EnrollBody(BaseModel):
    """``POST /enroll`` body (contract §1). Unknown fields are ignored for forward compatibility."""

    model_config = ConfigDict(extra="ignore")
    registration_token: str = Field(min_length=1, max_length=512)
    hostname: str = Field(min_length=1, max_length=255)
    machine_id: str | None = Field(default=None, max_length=128)
    arch: str | None = Field(default=None, max_length=32)
    agent_version: str | None = Field(default=None, max_length=64)
    cloud_provider: str | None = Field(default=None, max_length=32)
    instance_id: str | None = Field(default=None, max_length=128)
    tags: dict[str, str] | None = None
    group: str | None = Field(default=None, max_length=128)
    # Contract C4 (Windows agent): the platform; absent = ``linux`` (every agent before the Windows one).
    os: Literal["linux", "windows"] = "linux"
    os_version: str | None = Field(default=None, max_length=64)
    is_server: bool | None = None
    # Agent package D (contract identidade-dispositivo.md §1): the device's Ed25519 public key and the
    # fingerprint baseline. Absent = an agent without the identity (or with its key unavailable).
    device_public_key: str | None = Field(default=None, pattern=device_identity.HEX32)
    fingerprint: str | None = Field(default=None, pattern=device_identity.HEX16)
    fingerprint_components: device_identity.Components | None = None

    @field_validator(
        "hostname", "machine_id", "arch", "agent_version", "cloud_provider", "instance_id", "group", "os_version"
    )
    @classmethod
    def _printable_text(cls, value: str | None) -> str | None:
        if value is not None and not _printable(value):
            raise ValueError("must be printable text")
        return value

    @field_validator("tags")
    @classmethod
    def _valid_tags(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is None:
            return None
        if len(value) > MAX_TAGS:
            raise ValueError(f"at most {MAX_TAGS} tags")
        for key, val in value.items():
            if not TAG_KEY_RE.match(key):
                raise ValueError("tag keys must match [A-Za-z0-9_.-]{1,64}")
            if not isinstance(val, str) or len(val) > 128 or not _printable(val):
                raise ValueError("tag values must be printable text up to 128 characters")
        return value


class SessionBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    device_id: str | None = Field(default=None, max_length=64)
    registration_token: str | None = Field(default=None, max_length=512)
    # Agent package D: proof of possession of the device key (openedr/device_identity.py).
    pop: device_identity.PopBody | None = None


@dataclass
class AgentContext:
    device: Device
    session: DeviceSession


def _grant_token(db: Session, digest: str, now: datetime) -> tuple[InstallGrant, EnrollmentToken] | None:
    """An unused, unexpired install grant of a link that was not revoked, and the link's enrollment
    token (grant, link and token rows locked). The thin installer puts a grant in each downloaded script because the
    enrollment token itself is stored only as a digest (openedr/install_script.py)."""
    grant = db.execute(
        select(InstallGrant).where(InstallGrant.token_hash == digest).with_for_update()
    ).scalar_one_or_none()
    if grant is None or grant.used_at is not None or to_utc(grant.expires_at) <= now:
        return None
    # Lock the link before reading its state: revocation updates it under the same row lock, so a
    # revocation either commits first (the grant is refused here) or waits until this enrollment is done.
    # Lock order grant -> link -> enrollment token; revocations lock only the link or only the token.
    link = db.execute(
        select(InstallLink)
        .where(InstallLink.id == grant.link_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if link is None or link.revoked_at is not None or to_utc(link.expires_at) <= now:
        return None
    token = db.execute(
        select(EnrollmentToken).where(EnrollmentToken.id == link.enrollment_token_id).with_for_update()
    ).scalar_one_or_none()
    return (grant, token) if token is not None else None


def lock_enrollment_token(db: Session, token: str, *, allow_grant: bool = False) -> EnrollmentToken:
    """Find a usable enrollment token and lock its row (403 when unusable).

    With ``allow_grant`` (``POST /enroll`` only), a single-use install grant stands for its link's
    token: every check below applies to that token, and the grant is consumed in the caller's
    transaction (a refused or rolled-back enrollment leaves it unused)."""
    digest = hash_credential(token)
    row = db.execute(
        select(EnrollmentToken).where(EnrollmentToken.token_hash == digest).with_for_update()
    ).scalar_one_or_none()
    now = utc_now()
    grant = None
    if row is None and allow_grant and token.startswith(GRANT_PREFIX):
        found = _grant_token(db, digest, now)
        if found is not None:
            grant, row = found
    if row is None:
        raise ApiError(403, "enrollment_refused", "registration token refused")
    if row.revoked_at is not None or (row.expires_at is not None and to_utc(row.expires_at) <= now):
        raise ApiError(403, "enrollment_refused", "registration token refused")
    tenant = db.get(Tenant, row.tenant_id)
    if tenant is None or tenant.disabled_at is not None:
        raise ApiError(403, "enrollment_refused", "registration token refused")
    if grant is not None:
        grant.used_at = now
    return row


@dataclass
class EnrollLock:
    """What ``POST /enroll`` locked: the link's/direct enrollment token and, when the credential is a SPENT install
    grant presented again within the retry window, that grant (``spent_grant``): a possible lost-answer retry, which
    ``gateway.enroll_retry`` accepts only when the identity the grant created never authenticated."""

    token: EnrollmentToken
    spent_grant: InstallGrant | None = None


def lock_for_enroll(db: Session, raw: str) -> EnrollLock:
    """``lock_enrollment_token`` (403 when unusable) with one more case: a spent grant of a live link whose identity
    is still recent (``enroll_retry_window_s``). Locks grant -> link -> token in the usual order; the retry itself is
    judged by the caller, after the machine lock."""
    try:
        return EnrollLock(lock_enrollment_token(db, raw, allow_grant=True))
    except ApiError:
        if not raw.startswith(GRANT_PREFIX):
            raise
        now = utc_now()
        grant = db.execute(
            select(InstallGrant).where(InstallGrant.token_hash == hash_credential(raw)).with_for_update()
        ).scalar_one_or_none()
        window = timedelta(seconds=get_settings().enroll_retry_window_s)
        if grant is None or grant.used_at is None or grant.device_id is None:
            raise
        if now - to_utc(grant.used_at) > 4 * window:  # chained retries re-bind the grant; this only bounds the lookup
            raise
        link = db.execute(
            select(InstallLink).where(InstallLink.id == grant.link_id).with_for_update()
        ).scalar_one_or_none()
        if link is None or link.revoked_at is not None:
            raise
        row = db.execute(
            select(EnrollmentToken).where(EnrollmentToken.id == link.enrollment_token_id).with_for_update()
        ).scalar_one_or_none()
        tenant = db.get(Tenant, row.tenant_id) if row is not None else None
        if (
            row is None
            or row.revoked_at is not None
            or (row.expires_at is not None and to_utc(row.expires_at) <= now)
            or tenant is None
            or tenant.disabled_at is not None
        ):
            raise
        return EnrollLock(row, spent_grant=grant)


def bind_grant_device(db: Session, token: str, device_id: uuid.UUID) -> uuid.UUID | None:
    """Record which device a consumed install grant enrolled; returns the install link id."""
    if not token.startswith(GRANT_PREFIX):
        return None
    grant = db.execute(
        select(InstallGrant).where(InstallGrant.token_hash == hash_credential(token))
    ).scalar_one_or_none()
    if grant is None:
        return None
    grant.device_id = device_id
    return grant.link_id


def issue_session(db: Session, device: Device, generation: int) -> tuple[str, int]:
    ttl = get_settings().agent_session_ttl_s
    token = new_credential("oas")
    db.add(
        DeviceSession(
            device_id=device.id,
            tenant_id=device.tenant_id,
            token_hash=hash_credential(token),
            generation=generation,
            expires_at=utc_now() + timedelta(seconds=ttl),
        )
    )
    return token, ttl


def revoke_sessions(db: Session, device_id: uuid.UUID, reason: str) -> None:
    db.execute(
        update(DeviceSession)
        .where(DeviceSession.device_id == device_id, DeviceSession.revoked_at.is_(None))
        .values(revoked_at=utc_now(), revoke_reason=reason)
    )


def latest_generation(db: Session, device_id: uuid.UUID) -> int:
    return db.execute(
        select(func.coalesce(func.max(DeviceSession.generation), 0)).where(DeviceSession.device_id == device_id)
    ).scalar_one()


def parse_device_id(raw: str) -> uuid.UUID:
    """Only the canonical form the platform hands out (lowercase, hyphenated): another spelling of the
    same id would be another rate-limit bucket in nginx (R4-04)."""
    try:
        value = uuid.UUID(raw)
    except ValueError as exc:
        AGENT_AUTH_FAIL.labels("bad_device_id").inc()
        raise ApiError(401, "unauthorized", "invalid credentials") from exc
    if str(value) != raw:
        AGENT_AUTH_FAIL.labels("bad_device_id").inc()
        raise ApiError(401, "unauthorized", "invalid credentials")
    return value


def bearer_from_header(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[7:].strip()
    if not token or len(token) > 512:
        return None
    return token


def authenticate(db: Session, authorization: str | None, device_id_raw: str) -> AgentContext:
    """Resolve and check a device bearer for a ``/devices/{id}/...`` route."""
    device_id = parse_device_id(device_id_raw)
    token = bearer_from_header(authorization)
    if token is None:
        AGENT_AUTH_FAIL.labels("missing").inc()
        raise ApiError(401, "unauthorized", "missing bearer")
    session = db.execute(
        select(DeviceSession).where(DeviceSession.token_hash == hash_credential(token))
    ).scalar_one_or_none()
    if session is None or session.device_id != device_id:
        # Unknown bearer, or a credential of another device (another tenant's too): the same 401 whether
        # this device exists, is gone or never existed.
        AGENT_AUTH_FAIL.labels("unknown").inc()
        raise ApiError(401, "unauthorized", "invalid credentials")
    device = db.get(Device, session.device_id)
    if device is None:
        raise device_gone("device_removed")
    code = gone_code(device)
    if code is not None:
        # The bearer is one of this device's own (current or historical): its agent learns it is gone.
        # Before the session checks: its sessions were revoked with it.
        raise device_gone(code)
    if session.revoked_at is not None:
        AGENT_AUTH_FAIL.labels("revoked").inc()
        raise ApiError(401, "unauthorized", "credential revoked")
    if to_utc(session.expires_at) <= utc_now():
        AGENT_AUTH_FAIL.labels("expired").inc()
        raise ApiError(401, "unauthorized", "credential expired")
    require_usable_device(db, device)
    now = utc_now()
    if session.last_used_at is None or (now - to_utc(session.last_used_at)).total_seconds() > 60:
        session.last_used_at = now
    return AgentContext(device=device, session=session)


def require_usable_device(db: Session, device: Device) -> None:
    """403 for a blocked device, 410 + code for a gone one (superseded, deregistered, revoked), 401 for
    any other non-active device or disabled tenant."""
    if device.state == DeviceState.BLOCKED.value:
        AGENT_AUTH_FAIL.labels("blocked").inc()
        raise ApiError(403, "device_blocked", "device blocked by an administrator")
    code = gone_code(device)
    if code is not None:
        raise device_gone(code)
    if device.state != DeviceState.ACTIVE.value:
        AGENT_AUTH_FAIL.labels(device.state).inc()
        raise ApiError(401, "unauthorized", "device is not active")
    tenant = db.get(Tenant, device.tenant_id)
    if tenant is None or tenant.disabled_at is not None:
        AGENT_AUTH_FAIL.labels("tenant_disabled").inc()
        raise ApiError(401, "unauthorized", "device is not active")
