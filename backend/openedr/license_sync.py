"""Outbound EDR license sync. No client accounts or credentials other than the local license.

A short transaction claims a due job across API workers. The lease survives a
crash for two minutes. No database connection or admission lock is held during
HTTP. Changes to the local license or mode cancel the lease and fence late
responses. Exactly one automatic signed report waits for acknowledgement.
"""

import asyncio
import json
import logging
import secrets
import uuid
from datetime import timedelta
from typing import Any, Literal

import httpx
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit, install_identity, license_bundle, licensing, seats, usage_report
from openedr.db import session_scope
from openedr.models import PlatformLicense
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

logger = logging.getLogger("openedr.license_sync")
PORTAL = "https://www.segark.com/api/licensing/v1/sync/edr"
INTERVAL = timedelta(hours=6)
LEASE = timedelta(minutes=2)
POLL_SECONDS = 15
OPERATOR = "system:license-sync"


class SyncError(Exception):
    def __init__(self, code: str, delay: int = 0):
        self.code = code
        self.delay = delay


def view(row: PlatformLicense | None) -> dict[str, Any]:
    allowed = get_settings().license_sync_enabled
    enabled = bool(allowed and row and row.token and row.sync_enabled)
    return {
        "allowed": allowed,
        "enabled": enabled,
        "default_enabled": allowed
        and (row is None or (row.sync_enabled is not False and (not row.token or bool(row.sync_enabled)))),
        "next_at": iso(row.sync_next_at) if enabled and row and not row.sync_lease else None,
        "running": bool(enabled and row and row.sync_lease),
        "overdue": bool(enabled and row and row.sync_next_at and utc_now() > row.sync_next_at + LEASE),
        "validated_at": iso(row.sync_validated_at) if row else None,
        "sent_at": iso(row.sync_sent_at) if row else None,
        "error": row.sync_error if enabled and row else None,
        "pending_seq": row.sync_pending_seq if enabled and row else None,
    }


def configure(row: PlatformLicense, enabled: bool, *, replacing: bool = False) -> None:
    """Called under the installation lock. Explicit offline actions cancel automatic delivery.
    The signed documents themselves stay in the local archive, available for manual use.
    """
    enabled = enabled and get_settings().license_sync_enabled and bool(row.token)
    if not enabled or not row.sync_enabled or replacing:
        # Do not report history from a different operator, account or offline period.
        if enabled:
            row.usage_last_end = utc_now().replace(microsecond=0)
            row.usage_refusals_mark = row.seat_refused_total
        row.sync_pending_seq = None
        row.sync_validated_at = row.sync_sent_at = None
    row.sync_enabled = enabled
    row.sync_next_at = utc_now() if enabled else None
    row.sync_lease = None
    row.sync_failures = 0
    row.sync_error = None


def _post(path: Literal["register", "usage"], token: str, doc: dict[str, Any]) -> dict[str, Any]:
    # Do not forward the bearer to redirects, configurable services or environment proxies.
    with (
        httpx.Client(timeout=httpx.Timeout(12, connect=5), trust_env=False, follow_redirects=False) as client,
        client.stream(
            "POST",
            f"{PORTAL}/{path}",
            json=doc,
            headers={"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"},
        ) as response,
    ):
        if response.status_code in (401, 403, 409):
            raise SyncError("conflict" if response.status_code == 409 else "refused")
        if response.status_code == 429:
            delay = response.headers.get("Retry-After", "")
            raise SyncError(
                "rate_limit",
                min(86400, int(delay)) if delay.isascii() and delay.isdigit() and len(delay) < 9 else 300,
            )
        if response.status_code != 200:
            raise SyncError("unavailable")
        raw = bytearray()
        for chunk in response.iter_bytes():
            if len(raw) + len(chunk) > license_bundle.MAX_BUNDLE_BYTES:
                raise SyncError("invalid_response")
            raw.extend(chunk)
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise SyncError("invalid_response") from exc
    if not isinstance(data, dict):
        raise SyncError("invalid_response")
    return data


def _claim() -> uuid.UUID | None:
    if not get_settings().license_sync_enabled:
        return None
    with session_scope() as db:
        now = utc_now()
        row = db.scalar(
            select(PlatformLicense)
            .where(
                PlatformLicense.id == 1,
                PlatformLicense.sync_enabled.is_(True),
                PlatformLicense.token.is_not(None),
                PlatformLicense.sync_next_at <= now,
            )
            .with_for_update(skip_locked=True)
        )
        if row is None:
            return None
        row.sync_lease = uuid.uuid4()
        row.sync_next_at = now + LEASE
        return row.sync_lease


def _owner(db: Session, lease: uuid.UUID) -> PlatformLicense | None:
    row = seats.lock_installation(db)
    if not (row.sync_lease == lease and row.token and row.sync_enabled and get_settings().license_sync_enabled):
        return None
    return row


def _register(lease: uuid.UUID) -> tuple[str, dict[str, Any]] | None:
    with session_scope() as db:
        row = _owner(db, lease)
        if not row or not row.token:
            return None
        cap = seats.capacity(row, get_settings(), utc_now())
        if cap.cause != "ok" or not row.jti or not cap.license or cap.license.jti != row.jti:
            raise SyncError("local_license")
        token = row.token
        request = install_identity.build_request(db)
    bundle = _post("register", token, request)
    with session_scope() as db:
        row = _owner(db, lease)
        if row is None or row.token != token:
            return None
        plan = license_bundle.plan(db, bundle)
        lic = plan.license
        if (
            not lic.jti
            or not lic.inst
            or lic.subject != row.subject
            or (row.jti == lic.jti and row.token != plan.license_token)
        ):
            raise SyncError("invalid_response")
        if plan.license_token != row.token or plan.maintenance_token != row.maintenance_token or plan.accepted_keys:
            license_bundle.apply(db, plan, user_id=None, tenant_id=None, ip=None, operator=OPERATOR, connected=True)
            licensing.check_limit(db)
        # Store the document and the pending sequence in one transaction before any upload.
        if row.sync_pending_seq is None:
            report = usage_report.generate(db, None, user_id=None, tenant_id=None, ip=None, operator=OPERATOR)
            row.sync_pending_seq = report["payload"]["seq"]
        else:
            report = usage_report.fetch(db, row.sync_pending_seq)
            if report is None:
                raise SyncError("missing_report")
        row.sync_validated_at = utc_now()
        return plan.license_token, report


def _finish(lease: uuid.UUID, error: SyncError | None) -> None:
    with session_scope() as db:
        row = _owner(db, lease)
        if row is None:
            return
        now = utc_now()
        row.sync_lease = None
        previous = row.sync_error
        seq = row.sync_pending_seq
        if error is None:
            row.sync_sent_at = now
            row.sync_pending_seq = None
            row.sync_error = None
            row.sync_failures = 0
            row.sync_next_at = now + INTERVAL
        else:
            row.sync_error = error.code
            row.sync_failures += 1
            delay = min(21600, 60 * 2 ** min(9, row.sync_failures - 1)) + secrets.randbelow(30)
            if error.code in ("conflict", "refused", "local_license", "missing_report"):
                delay = 21600
            row.sync_next_at = now + timedelta(seconds=max(delay, error.delay))
        if error is None or previous != row.sync_error:
            audit.record(
                db,
                action="license.sync",
                actor_type="system",
                actor_id=OPERATOR,
                tenant_id=licensing.system_audit_tenant(db, get_settings()),
                target_type="platform_license",
                target_id=row.jti or "local",
                outcome="failure" if error else "success",
                detail={"error": row.sync_error, "seq": seq},
            )


def run_once() -> None:
    """The lease also fences simultaneous manual, startup and periodic attempts."""
    lease = _claim()
    if lease is None:
        return
    try:
        prepared = _register(lease)
        if prepared is None:
            return
        token, report = prepared
        with session_scope() as db:
            row = _owner(db, lease)
            if row is None or row.token != token:
                return
        ack = _post("usage", token, report)
        if (
            ack.get("outcome") not in ("stored", "duplicate")
            or type(ack.get("seq")) is not int
            or ack["seq"] != report["payload"]["seq"]
        ):
            raise SyncError("invalid_response")
    except SyncError as exc:
        _finish(lease, exc)
    except (httpx.HTTPError, OSError):
        _finish(lease, SyncError("network"))
    except (install_identity.IdentityError, usage_report.UsageError):
        _finish(lease, SyncError("identity"))
    except (license_bundle.BundleError, licensing.LicenseError):
        _finish(lease, SyncError("invalid_bundle"))
    else:
        _finish(lease, None)


async def worker() -> None:
    """Runs independently of admission, existing agent delivery and maintenance."""
    while True:
        try:
            await run_in_threadpool(run_once)
        except Exception as exc:  # noqa: BLE001 - a crash leaves the persisted lease to expire
            # Never log an exception body: SQL errors may include bearer tokens.
            logger.error("license synchronization failed (%s)", type(exc).__name__)
        await asyncio.sleep(POLL_SECONDS)
