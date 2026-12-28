"""Console "Licença" (Administração): the installation's SEGARK license and the agents it covers.

Who: platform administrators; in a one-company stack (``OPENEDR_MULTI_TENANT=false``, the default) also the
company's administrators. The token is write-only: no answer ever carries it (only kid, jti and a fingerprint).
Installing and removing are audited (``license.install`` / ``license.remove``); going over the seats alerts
(``openedr/licensing.py``) and, in ``enforce`` mode (``PUT /api/license/enforcement``, off by default), refuses the
enrollment of a NEW endpoint (``openedr/seats.py``): never an enrolled one.
"""

import contextlib
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from openedr import audit, install_identity, license_bundle, license_sync, licensing, release_sync, seats, usage_report
from openedr.api.security import Principal, current_principal
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import ROLE_RANK, PlatformLicense, Role
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api/license", tags=["license"])


def require_license_admin(principal: Principal = Depends(current_principal)) -> Principal:
    """The license belongs to the installation: a platform administrator, or the company's administrator when the
    stack serves one company."""
    if principal.user.is_platform_admin:
        return principal
    if not get_settings().multi_tenant and ROLE_RANK[principal.role] >= ROLE_RANK[Role.ADMIN]:
        return principal
    raise ApiError(403, "forbidden", "requires platform administrator")


class LicenseBody(BaseModel):
    token: str = Field(min_length=1, max_length=licensing.MAX_TOKEN_CHARS + 64)


class ActivationBody(LicenseBody):
    sync_enabled: bool | None = None


class SyncBody(BaseModel):
    enabled: bool


@router.put("/sync")
def set_sync(
    body: SyncBody,
    request: Request,
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Enable or stop the connected mode. No outbound I/O runs in a request."""
    if body.enabled and not get_settings().license_sync_enabled:
        raise ApiError(409, "sync_disabled", "the operator disabled connected licensing")
    try:
        row = seats.lock_installation(db)
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    if not row.token:
        raise ApiError(409, "license_absent", "install a license first")
    if body.enabled and (not row.jti or seats.capacity(row, get_settings(), utc_now()).cause != "ok"):
        raise ApiError(409, "license_invalid", "install a valid SEGARK EDR license first")
    if row.sync_enabled != body.enabled:
        license_sync.configure(row, body.enabled)
        audit.record(
            db,
            action="license.sync_mode",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="platform_license",
            target_id=row.jti,
            ip=client_ip(request),
            detail={"enabled": body.enabled},
        )
    status = licensing.check_limit(db)
    db.commit()
    return status


@router.get("")
def get_license(_: Principal = Depends(require_license_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    with contextlib.suppress(install_identity.IdentityError):
        install_identity.ensure(db)  # the installation identity is created once, the first time anyone looks
    view = licensing.check_limit(db)
    view["installation"] = licensing._installation_view(db.get(PlatformLicense, 1))
    view["content"] = release_sync.content_view(db)
    view["usage_reports"] = len(usage_report.listing(db))
    db.commit()  # a crossing of the seat limit was recorded (once)
    return view


@router.put("")
def put_license(
    body: ActivationBody,
    request: Request,
    dry_run: bool = Query(False),
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Verify the pasted license; ``dry_run`` answers what would be installed without saving it."""
    token = body.token.strip()
    try:
        lic = licensing.verify(token, keys=licensing.keyring())
        licensing.check_importable(db, lic)  # another installation's license, or an older revision, replaces nothing
    except licensing.LicenseError as exc:
        if not dry_run:
            audit.record(
                db,
                action="license.install",
                actor_type="user",
                actor_id=str(principal.user.id),
                tenant_id=principal.tenant_id,
                outcome="failure",
                target_type="platform_license",
                ip=client_ip(request),
                detail={"reason": exc.kind},
            )
            db.commit()
        raise ApiError(400, f"license_{exc.kind}", str(exc)) from exc
    if dry_run:
        return {"preview": licensing.preview(lic)}
    try:
        row = seats.lock_installation(db)
        licensing.check_importable(db, lic)
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    except licensing.LicenseError as exc:
        raise ApiError(400, f"license_{exc.kind}", str(exc)) from exc
    previous, previous_subject = row.token, row.subject
    connected = body.sync_enabled
    if connected is None:
        connected = license_sync.view(row)["default_enabled"]
    row = licensing.install(db, lic, token, principal.user.id)
    license_sync.configure(row, connected, replacing=previous_subject != lic.subject)
    audit.record(
        db,
        action="license.install",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="platform_license",
        target_id=lic.jti or lic.fingerprint,
        ip=client_ip(request),
        detail={
            "sync_enabled": row.sync_enabled,
            "kid": lic.kid,
            "jti": lic.jti,
            "fingerprint": lic.fingerprint,
            "subject": lic.subject,
            "plan": lic.plan,
            "seats": lic.seats,
            "expires_at": licensing.preview(lic)["expires_at"],
            "replaced": licensing.fingerprint(previous) if previous else None,
        },
    )
    view = licensing.check_limit(db)
    db.commit()
    return view


@router.delete("")
def delete_license(
    request: Request, principal: Principal = Depends(require_license_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    was = licensing.remove(db)
    if was is None:
        raise ApiError(404, "not_found", "no license is installed")
    license_sync.configure(db.get(PlatformLicense, 1), False)
    audit.record(
        db,
        action="license.remove",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="platform_license",
        target_id=was["jti"] or was["fingerprint"],
        ip=client_ip(request),
        detail=was,
    )
    view = licensing.check_limit(db)
    db.commit()
    return view


class EnforcementBody(BaseModel):
    """``observe`` computes and audits what would be refused and refuses nothing; ``enforce`` refuses the enrollment
    of a NEW identity above the capacity. ``enforce_from`` (observe only) schedules the switch: the cohort's
    observation window. Rollback: ``observe`` with no date."""

    mode: Literal["observe", "enforce"]
    enforce_from: datetime | None = None


@router.put("/enforcement")
def put_enforcement(
    body: EnforcementBody,
    request: Request,
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The seat-admission switch (openedr/seats.py). Takes the installation lock, is audited
    (``license.enforcement``) and changes no device, session or policy: only what a NEW enrollment meets."""
    if body.enforce_from is not None and body.mode == "enforce":
        raise ApiError(400, "invalid_request", "enforce_from only applies to observe mode")
    when = to_utc(body.enforce_from) if body.enforce_from is not None else None
    try:
        seats.set_enforcement(
            db,
            mode=body.mode,
            enforce_from=when,
            actor=principal.user.id,
            tenant_id=principal.tenant_id,
            ip=client_ip(request),
        )
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    view = licensing.check_limit(db)
    db.commit()
    return view


# ------------------------------------------------------------------------------ rollout: postpone


class PostponeBody(BaseModel):
    days: int = Field(ge=1, le=seats.MAX_POSTPONE_DAYS)


@router.post("/enforcement/postpone")
def post_postpone(
    body: PostponeBody,
    request: Request,
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Postpone the end of the observation window (legacy cohort) by ``days``; audited
    (``license.enforcement_postponed``). Changes no device, session or policy."""
    try:
        seats.postpone_enforcement(
            db, days=body.days, actor=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc)) from exc
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    view = licensing.check_limit(db)
    db.commit()
    return view


# ------------------------------------------------------------------------------ offline request (contract §3)


@router.post("/request")
def post_request(
    request: Request, principal: Principal = Depends(require_license_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """The signed offline request (``segark-edr-request.json``): generated here, shown in full by the console and
    downloaded by the operator, who carries it to the portal. Nothing is sent. The installation identity is created
    the first time (once). Audited ``license.request``."""
    try:
        document = install_identity.build_request(db)
    except install_identity.IdentityError as exc:
        raise ApiError(503, "identity_unavailable", str(exc)) from exc
    payload = document["payload"]
    audit.record(
        db,
        action="license.request",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="platform_license",
        target_id=payload["install_id"],
        ip=client_ip(request),
        detail={"install_id": payload["install_id"], "seats_in_use": payload["seats_in_use"]},
    )
    db.commit()
    return document


# ------------------------------------------------------------------------------ bundle import (contract §5)


class BundleBody(BaseModel):
    bundle: str = Field(min_length=2, max_length=license_bundle.MAX_BUNDLE_BYTES + 1024)


@router.post("/bundle")
def post_bundle(
    body: BundleBody,
    request: Request,
    dry_run: bool = Query(False),
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Import ``segark-edr-bundle.json``. ``dry_run`` verifies everything and answers the diff (seats, validity,
    maintenance window, rev) without saving; the console shows it and asks for confirmation, which is the same call
    without ``dry_run``. Audited ``license.bundle_import`` (failures too)."""
    try:
        prepared = license_bundle.plan(db, body.bundle)
    except license_bundle.BundleError as exc:
        if not dry_run:
            audit.record(
                db,
                action="license.bundle_import",
                actor_type="user",
                actor_id=str(principal.user.id),
                tenant_id=principal.tenant_id,
                outcome="failure",
                target_type="platform_license",
                ip=client_ip(request),
                detail={"reason": exc.code},
            )
            db.commit()
        raise ApiError(400, f"bundle_{exc.code}", str(exc)) from exc
    if dry_run:
        return {"preview": prepared.diff}
    try:
        diff = license_bundle.apply(
            db, prepared, user_id=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except license_bundle.BundleError as exc:
        db.rollback()
        raise ApiError(400, f"bundle_{exc.code}", str(exc)) from exc
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    view = licensing.check_limit(db)
    db.commit()
    return {"imported": diff, "license": view}


# ------------------------------------------------------------------------------ maintenance credential (contract §4)


@router.put("/maintenance")
def put_maintenance(
    body: LicenseBody,
    request: Request,
    dry_run: bool = Query(False),
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Store a maintenance credential like the license. It grants no seat; it is the release importer's bearer for its
    scope when the commercial license no longer authorizes the import. ``dry_run`` answers what it says."""
    s = get_settings()
    row = db.get(PlatformLicense, 1)
    token = body.token.strip()
    try:
        cred = licensing.verify_maintenance(
            token,
            keys=licensing.maintenance_keyring(s, (row.trusted_keys or {}) if row is not None else {}),
            local=licensing.local_binding(row),
        )
        before = licensing.maintenance_state(row, s, utc_now())
        if before is not None and cred.expires_at < before.expires_at and cred.published_until < before.published_until:
            raise licensing.LicenseError("stale_revision", "older than the installed maintenance credential")
    except licensing.LicenseError as exc:
        if not dry_run:
            audit.record(
                db,
                action="license.maintenance_install",
                actor_type="user",
                actor_id=str(principal.user.id),
                tenant_id=principal.tenant_id,
                outcome="failure",
                target_type="platform_license",
                ip=client_ip(request),
                detail={"reason": exc.kind},
            )
            db.commit()
        raise ApiError(400, f"maintenance_{exc.kind}", str(exc)) from exc
    detail = {
        "kid": cred.kid,
        "jti": cred.jti,
        "scope": list(cred.scope),
        "window_ends_at": iso(cred.expires_at),
        "published_until": iso(cred.published_until),
    }
    if dry_run:
        return {"preview": detail}
    try:
        licensing.install_maintenance(db, cred, token)
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    audit.record(
        db,
        action="license.maintenance_install",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="platform_license",
        target_id=cred.jti,
        ip=client_ip(request),
        detail={**detail, "fingerprint": cred.fingerprint},
    )
    view = licensing.check_limit(db)
    db.commit()
    return view


@router.delete("/maintenance")
def delete_maintenance(
    request: Request, principal: Principal = Depends(require_license_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    was = licensing.remove_maintenance(db)
    if was is None:
        raise ApiError(404, "not_found", "no maintenance credential is installed")
    audit.record(
        db,
        action="license.maintenance_remove",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="platform_license",
        target_id=was["jti"],
        ip=client_ip(request),
        detail=was,
    )
    view = licensing.check_limit(db)
    db.commit()
    return view


# ------------------------------------------------------------------------------ usage report (contract §6)


class GapBody(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    from_: str = Field(alias="from", max_length=40)
    to: str = Field(max_length=40)
    reason: Literal["restore", "missing"]


class UsageBody(BaseModel):
    gaps: list[GapBody] = Field(default_factory=list, max_length=usage_report.MAX_GAPS)

    def declared(self) -> list[dict[str, str]]:
        return usage_report.parse_gaps([{"from": g.from_, "to": g.to, "reason": g.reason} for g in self.gaps])


def _usage_error(exc: usage_report.UsageError) -> ApiError:
    status = 409 if exc.code in ("no_identity", "no_license") else 400
    return ApiError(status, f"usage_{exc.code}", str(exc))


@router.post("/usage-report/preview")
def post_usage_preview(
    body: UsageBody, _: Principal = Depends(require_license_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """What the next report would say, in full and unsigned. Consumes no sequence number and sends nothing."""
    try:
        return {"payload": usage_report.preview(db, body.declared())}
    except usage_report.UsageError as exc:
        raise _usage_error(exc) from exc


@router.post("/usage-report")
def post_usage_report(
    body: UsageBody,
    request: Request,
    principal: Principal = Depends(require_license_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Generate, sign and store the next report (monotonic ``seq``); the console downloads what it just showed. The
    worker never sends this manual export. Audited ``license.usage_report``."""
    try:
        document = usage_report.generate(
            db, body.declared(), user_id=principal.user.id, tenant_id=principal.tenant_id, ip=client_ip(request)
        )
    except usage_report.UsageError as exc:
        raise _usage_error(exc) from exc
    except install_identity.IdentityError as exc:
        raise ApiError(503, "identity_unavailable", str(exc)) from exc
    except seats.LockUnavailable as exc:
        raise ApiError(503, "unavailable", "try again in a moment", headers={"Retry-After": "5"}) from exc
    db.commit()
    return document


@router.get("/usage-reports")
def get_usage_reports(_: Principal = Depends(require_license_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"reports": usage_report.listing(db)}


@router.get("/usage-reports/{seq}")
def get_usage_report(
    seq: int, _: Principal = Depends(require_license_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    document = usage_report.fetch(db, seq)
    if document is None:
        raise ApiError(404, "not_found", "no such report")
    return document
