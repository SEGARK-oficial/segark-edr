"""Service accounts as principals of the public API v1 (docs/features/api-v1.md, migration 0067).

A service account authenticates with its ``oedrsvc_`` bearer and acts through its **shadow user** (``app_user`` with
``is_service``, same id as the account, role = ``max_role``). Every route of ``/api/v1`` is an existing console route
(same validation, roles and audit), gated by the account's **scopes**; the console routes keep refusing the token.

Guardrails for the response actions (``routes_v1.create_action``): the device groups the account may act on, devices
tagged ``segark.protected=true`` (never contained or remediated by automation), a cap of containment/remediation
actions per rolling hour and the tenant's pause switch (``policy_settings.automation_paused``). A service account
never approves anything: there is no approval route in v1.

Rate limit: a token bucket per account **in each API worker process** (``RATE_PER_MINUTE``, burst ``RATE_BURST``);
with N workers the effective ceiling is N times higher. nginx still limits per address in front."""

import threading
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import ip_address, ip_network
from typing import Literal

from fastapi import Request
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from openedr.credentials import hash_credential
from openedr.http import ApiError, client_ip
from openedr.models import ROLE_RANK, PolicySettings, Role, ServiceAccount, Tenant
from openedr.timeutil import utc_now

TOKEN_PREFIX = "oedrsvc_"  # noqa: S105 - the public prefix of every service token, not a secret
TOKEN_LENGTH = len(TOKEN_PREFIX) + 43
# Not an Argon2 hash: verify_password never accepts anything for a shadow user.
SHADOW_PASSWORD = "!service-account"  # noqa: S105 - a placeholder that matches no password

Scope = Literal[
    "alerts:read",
    "alerts:write",
    "cases:read",
    "cases:write",
    "devices:read",
    "events:read",
    "actions:read",
    "response:contain",
    "response:remediate",
    "response:collect",
]
SCOPES: tuple[str, ...] = Scope.__args__  # type: ignore[attr-defined]
# The least role the shadow user needs for the routes a scope opens (the console's own role checks).
SCOPE_ROLE: dict[str, Role] = {
    "alerts:read": Role.VIEWER,
    "events:read": Role.VIEWER,
    "devices:read": Role.VIEWER,
    "actions:read": Role.VIEWER,
    "cases:read": Role.ANALYST,
    "alerts:write": Role.ANALYST,
    "cases:write": Role.ANALYST,
    "response:contain": Role.RESPONDER,
    "response:remediate": Role.RESPONDER,
    "response:collect": Role.RESPONDER,
}
MAX_ROLES = (Role.VIEWER.value, Role.ANALYST.value, Role.RESPONDER.value)
# The response actions v1 offers, by the scope that allows them. RunCommands, UpdateNow, DownloadFile, Cancel and the
# Live Response terminal stay in the console.
KIND_SCOPE: dict[tuple[str, str], str] = {
    ("ISOLATION", "Isolation"): "response:contain",
    ("ISOLATION", "ContainerIsolation"): "response:contain",
    ("CORE", "KillProcess"): "response:remediate",
    ("CORE", "DeleteFile"): "response:remediate",
    ("AV", "ScanNow"): "response:remediate",
    ("AV", "ThreatClear"): "response:remediate",
    ("AV", "QuarantineRestore"): "response:remediate",
    ("AV", "QuarantineDelete"): "response:remediate",
    ("AV", "RansomwareRollback"): "response:remediate",
    ("AV", "RansomwareRelease"): "response:remediate",
    ("CORE", "UploadFile"): "response:collect",
    ("CORE", "UploadFolder"): "response:collect",
    ("CORE", "UploadSafestoreFile"): "response:collect",
    ("CORE", "CollectDiagnostics"): "response:collect",
    ("LiveQuery", "LiveQuery"): "response:collect",
}
# Counted against ``action_cap_per_hour`` and refused on a protected device.
CAPPED_SCOPES = frozenset({"response:contain", "response:remediate"})
PROTECTED_TAG = ("segark.protected", "true")
RATE_PER_MINUTE = 120
RATE_BURST = 60
LAST_USED_EVERY = timedelta(minutes=1)
ROTATION_OVERLAP = timedelta(hours=24)
MAX_ROTATION_OVERLAP = timedelta(days=7)


def required_role(scopes: list[str]) -> Role:
    """The least role that every scope of the list needs."""
    return max((SCOPE_ROLE[s] for s in scopes), key=lambda r: ROLE_RANK[r], default=Role.VIEWER)


def shadow_username(slug: str, account_id: uuid.UUID) -> str:
    return f"svc-{slug}-{account_id.hex[:12]}"


def lookup(db: Session, token: str) -> ServiceAccount | None:
    """The live account of a bearer: its current secret, or the previous one inside the rotation overlap."""
    if not (token.startswith(TOKEN_PREFIX) and len(token) == TOKEN_LENGTH):
        return None
    digest, now = hash_credential(token), utc_now()
    return db.scalar(
        select(ServiceAccount)
        .join(Tenant, Tenant.id == ServiceAccount.tenant_id)
        .where(
            or_(
                ServiceAccount.token_hash == digest,
                (ServiceAccount.previous_token_hash == digest) & (ServiceAccount.previous_expires_at > now),
            ),
            ServiceAccount.revoked_at.is_(None),
            ServiceAccount.expires_at > now,
            Tenant.disabled_at.is_(None),
        )
    )


def check_network(request: Request, account: ServiceAccount) -> None:
    if not account.ip_allowlist:
        return
    client = client_ip(request)
    try:
        permitted = client is not None and any(ip_address(client) in ip_network(n) for n in account.ip_allowlist)
    except ValueError:
        permitted = False
    if not permitted:
        raise ApiError(403, "forbidden", "service account source network denied")


def touch(db: Session, request: Request, account: ServiceAccount) -> None:
    """``last_used_at``/``last_used_ip``, at most once a minute (committed on its own)."""
    now = utc_now()
    if account.last_used_at is not None and now - account.last_used_at < LAST_USED_EVERY:
        return
    ip = client_ip(request)
    db.execute(update(ServiceAccount).where(ServiceAccount.id == account.id).values(last_used_at=now, last_used_ip=ip))
    db.commit()


@dataclass
class _Bucket:
    tokens: float
    at: float


_buckets: dict[uuid.UUID, _Bucket] = {}
_lock = threading.Lock()


def rate_limit(account_id: uuid.UUID) -> tuple[int, int]:
    """Take one request from the account's bucket: (limit, remaining) or 429 with ``Retry-After``."""
    rate = RATE_PER_MINUTE / 60.0
    now = time.monotonic()
    with _lock:
        b = _buckets.get(account_id)
        if b is None:
            b = _buckets[account_id] = _Bucket(tokens=float(RATE_BURST), at=now)
        b.tokens = min(float(RATE_BURST), b.tokens + (now - b.at) * rate)
        b.at = now
        if b.tokens < 1:
            wait = max(1, int((1 - b.tokens) / rate) + 1)
            raise ApiError(
                429,
                "rate_limited",
                "too many requests for this service account",
                headers={
                    "Retry-After": str(wait),
                    "X-RateLimit-Limit": str(RATE_PER_MINUTE),
                    "X-RateLimit-Remaining": "0",
                },
            )
        b.tokens -= 1
        return RATE_PER_MINUTE, int(b.tokens)


def reset_rate_limits() -> None:
    """Tests only."""
    with _lock:
        _buckets.clear()


def automation_paused(db: Session, tenant_id: uuid.UUID) -> bool:
    row = db.get(PolicySettings, tenant_id)
    return bool(row and row.automation_paused)
