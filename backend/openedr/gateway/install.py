"""Thin installer on the agent port (docs/features/installer.md).

* ``GET /install/<secret>.sh`` — the install script of the link's tenant. Each download counts one use
  of the link, is audited and mints a single-use enrollment credential (an install grant) for the
  script. Unknown, expired, revoked and exhausted links (and links whose enrollment token or tenant is
  no longer usable) all get the same 404 as any unknown path.
* ``GET /install/payload/<grant id>/<sha256>.tar.gz`` — the signed agent payload the script asked for, while its
  grant is valid AND unused (the script downloads before it enrolls; the enrollment consumes the grant) and only
  the payloads the grant's install plan selected (``install_grant.allowed_sha256``). The script checks the SHA-256
  it embeds; ``sensor-installer`` checks the Ed25519 signature. Every refusal is the 404 of an unknown path,
  audited (``install_payload.download``, outcome ``denied``, with the reason) and rate-limited per source.
  It serves the Linux payloads only (a Windows host installs from the MSI).
* ``POST /install/windows/claim`` — the Windows MSI's setup claims its signed provisioning document with the
  install link's secret in the JSON body (contract C2, openedr/windows_install.py). The same 404 as any unknown
  path for an unusable link; 503 + Retry-After when the document cannot be signed now.
* ``GET /install/check/<grant id>`` — 200 while the script's credential can still enroll (unused,
  unexpired, link and token usable, tenant enabled); the same 404 as any unknown path otherwise. The
  thin and full installers call it first: it proves DNS, route, TLS (CA, name, pin) and the link before
  any large download, so the host gets a precise error instead of a failed 100 MB transfer.

nginx publishes ``/install/`` with its own rate limit and keeps the secret out of its access log.
"""

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit, release_rings, seats, windows_install
from openedr.agent_release import ARCHES
from openedr.credentials import hash_credential, new_credential
from openedr.db import _session_factory
from openedr.gateway import pkg_access
from openedr.http import ApiError, client_ip, read_body_limited
from openedr.install_links import (
    ACTIVE,
    link_status,
    parse_uuid,
    release_file,
    release_ref,
    secret_digest,
)
from openedr.install_script import GRANT_PREFIX, InstallerNotReady, build_site, render
from openedr.models import AgentRelease, EnrollmentToken, InstallGrant, InstallLink, Tenant
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

router = APIRouter()
HEX = set("0123456789abcdef")


def _not_found() -> ApiError:
    # Byte for byte the answer of an unmatched route (Starlette 404), whatever the reason.
    return ApiError(404, "not_found", "Not Found")


def _db() -> Session:
    return _session_factory()()


def _script(secret: str, ip: str | None) -> bytes:
    digest = secret_digest(secret)
    if digest is None:
        raise _not_found()
    with _db() as db:
        link = db.execute(
            select(InstallLink).where(InstallLink.secret_digest == digest).with_for_update()
        ).scalar_one_or_none()
        if link is None:
            raise _not_found()
        token = db.get(EnrollmentToken, link.enrollment_token_id)
        tenant = db.get(Tenant, link.tenant_id)
        now = utc_now()
        status = link_status(link, token, tenant, now)
        if status != ACTIVE:
            audit.record(
                db,
                action="install_link.download",
                actor_type="host",
                actor_id=None,
                tenant_id=link.tenant_id,
                outcome="denied",
                target_type="install_link",
                target_id=str(link.id),
                ip=ip,
                detail={"reason": status},
            )
            db.commit()
            raise _not_found()
        assert token is not None and tenant is not None  # link_status checked both
        plan = release_rings.install_plan(db, link.tenant_id, token.group_name)
        ring, chosen = plan.url_ring, plan.linux
        releases = [release_ref(r) for r in chosen]
        try:
            site = build_site(get_settings())
        except InstallerNotReady as exc:
            raise ApiError(503, "installer_unavailable", "installer not available, retry later") from exc
        if not releases:
            # The host learns nothing; the administrator finds the reason in the audit and on the install page.
            audit.record(
                db,
                action="install_link.download",
                actor_type="host",
                actor_id=None,
                tenant_id=link.tenant_id,
                outcome="denied",
                target_type="install_link",
                target_id=str(link.id),
                ip=ip,
                detail={"reason": "ring_offers_no_release", **plan.audit()},
            )
            db.commit()
            raise ApiError(503, "installer_unavailable", "installer not available, retry later")
        expires_at = to_utc(link.expires_at)
        if token.expires_at is not None:
            expires_at = min(expires_at, to_utc(token.expires_at))
        grant_secret = new_credential(GRANT_PREFIX)
        grant = InstallGrant(
            tenant_id=link.tenant_id,
            link_id=link.id,
            token_hash=hash_credential(grant_secret),
            expires_at=expires_at,
            allowed_sha256=sorted({r.sha256 for r in chosen}),
        )
        db.add(grant)
        db.flush()
        script = render(
            site=site,
            releases=releases,
            grant_id=str(grant.id),
            grant_token=grant_secret,
            tenant=tenant.slug,
            link_name=link.name,
            expires_at=expires_at,
            generated_at=now,
            ring=ring,
        )
        link.uses += 1
        link.last_used_at, link.last_used_ip = now, ip
        audit.record(
            db,
            action="install_link.download",
            actor_type="host",
            actor_id=None,
            tenant_id=link.tenant_id,
            target_type="install_link",
            target_id=str(link.id),
            ip=ip,
            detail={
                "grant": str(grant.id),
                "uses": link.uses,
                "releases": [f"{r.version}/{r.arch}" for r in releases],
                **plan.audit(),
            },
        )
        db.commit()
        return script.encode()


@router.get("/install/{secret}.sh")
async def install_script(secret: str, request: Request) -> Response:
    body = await run_in_threadpool(_script, secret, client_ip(request))
    return Response(
        body,
        media_type="text/x-shellscript; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="openedr-install.sh"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


def _check(grant_raw: str) -> None:
    grant_id = parse_uuid(grant_raw)
    if grant_id is None:
        raise _not_found()
    now = utc_now()
    with _db() as db:
        grant = db.get(InstallGrant, grant_id)
        if grant is None or grant.used_at is not None or to_utc(grant.expires_at) <= now:
            raise _not_found()
        link = db.get(InstallLink, grant.link_id)
        token = db.get(EnrollmentToken, link.enrollment_token_id) if link is not None else None
        tenant = db.get(Tenant, grant.tenant_id)
        if (
            link is None
            or link.revoked_at is not None
            or to_utc(link.expires_at) <= now
            or token is None
            or token.revoked_at is not None
            or (token.expires_at is not None and to_utc(token.expires_at) <= now)
            or tenant is None
            or tenant.disabled_at is not None
        ):
            raise _not_found()
        # Indicative seat preflight (openedr/seats.py): the script learns BEFORE the download that this installation
        # would refuse a new endpoint. Enforce mode only; the grant stays usable; /enroll decides for real.
        refusal = seats.preflight(db, grant.tenant_id, None, "preflight_linux")
        if refusal is not None:
            raise refusal.error(seats.PREFLIGHT_RETRY_AFTER_S)


@router.get("/install/check/{grant_id}")
async def install_check(grant_id: str) -> Response:
    await run_in_threadpool(_check, grant_id)
    return Response(
        b'{"status":"ok"}\n',
        media_type="application/json",
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def _allowed_payloads(db: Session, grant: InstallGrant, token: EnrollmentToken | None) -> set[str]:
    """The payload SHA-256s ``grant`` may download: the ones its install plan selected when it was minted. A grant
    minted before migration 0045 has none recorded: its plan is recomputed (never "any release of any tenant")."""
    if grant.allowed_sha256 is not None:
        return {str(h) for h in grant.allowed_sha256}
    plan = release_rings.install_plan(db, grant.tenant_id, token.group_name if token is not None else None)
    return {r.sha256 for r in plan.linux}


def _payload_refusal(
    db: Session, grant_id: uuid.UUID, sha256: str, now: datetime
) -> tuple[str | None, uuid.UUID | None]:
    """``(reason, tenant)``: why this request is refused (None = serve it). Only the audit sees the reason."""
    grant = db.get(InstallGrant, grant_id)
    if grant is None:
        return "unknown_grant", None
    tenant_id = grant.tenant_id
    # The script downloads its payload BEFORE it enrolls (the enrollment consumes the grant), so a used grant has
    # nothing left to fetch: no grace window.
    if grant.used_at is not None:
        return "grant_used", tenant_id
    if to_utc(grant.expires_at) <= now:
        return "grant_expired", tenant_id
    link = db.get(InstallLink, grant.link_id)
    token = db.get(EnrollmentToken, link.enrollment_token_id) if link is not None else None
    tenant = db.get(Tenant, grant.tenant_id)
    if (
        link is None
        or link.revoked_at is not None
        or to_utc(link.expires_at) <= now
        or token is None
        or token.revoked_at is not None
        or (token.expires_at is not None and to_utc(token.expires_at) <= now)
        or tenant is None
        or tenant.disabled_at is not None
    ):
        return "link_unusable", tenant_id
    if sha256 not in _allowed_payloads(db, grant, token):
        return "not_in_plan", tenant_id
    release = db.execute(
        select(AgentRelease).where(AgentRelease.sha256 == sha256, AgentRelease.withdrawn_at.is_(None))
    ).scalar_one_or_none()
    if release is None or release.arch not in ARCHES:
        return "release_unavailable", tenant_id
    return None, tenant_id


def _payload(grant_raw: str, sha256: str, ip: str | None = None) -> tuple[Any, int]:
    grant_id = parse_uuid(grant_raw)
    if grant_id is None or len(sha256) != 64 or not set(sha256) <= HEX:
        raise _not_found()
    now = utc_now()
    with _db() as db:
        reason, tenant_id = _payload_refusal(db, grant_id, sha256, now)
        if reason is not None:
            verdict = pkg_access.DENIALS.hit(
                f"install:{pkg_access.source_key(ip) or 'unknown'}", get_settings().pkg_denied_per_minute
            )
            if verdict.audit or verdict.rate_event:
                audit.record(
                    db,
                    action="install_payload.rate_limited" if verdict.rate_event else "install_payload.download",
                    actor_type="host",
                    actor_id=None,
                    tenant_id=tenant_id,
                    outcome="denied",
                    target_type="install_grant",
                    target_id=str(grant_id),
                    ip=ip,
                    detail={"reason": reason, "sha256": sha256},
                )
                db.commit()
            if verdict.limited:
                raise ApiError(429, "rate_limited", "too many requests", headers={"Retry-After": "60"})
            raise _not_found()
    path = release_file(sha256)
    if not path.is_file():
        raise _not_found()
    return path, path.stat().st_size


@router.get("/install/payload/{grant_id}/{sha256}.tar.gz")
async def install_payload(grant_id: str, sha256: str, request: Request) -> Response:
    path, size = await run_in_threadpool(_payload, grant_id, sha256, client_ip(request))

    def stream():  # type: ignore[no-untyped-def]
        with path.open("rb") as fh:
            while data := fh.read(1024 * 1024):
                yield data

    return StreamingResponse(
        stream(),
        media_type="application/gzip",
        headers={"Content-Length": str(size), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


MAX_CLAIM_BODY = 8 * 1024


def _claim(raw: bytes, ip: str | None) -> dict[str, str]:
    try:
        body = windows_install.ClaimBody.model_validate_json(raw)
    except ValidationError as exc:
        raise ApiError(400, "invalid_request", "invalid claim") from exc
    try:
        return windows_install.claim(body, ip).answer
    except windows_install.ClaimRefused as exc:
        raise _not_found() from exc
    except windows_install.ClaimSeatRefused as exc:
        raise exc.decision.error(seats.PREFLIGHT_RETRY_AFTER_S) from exc
    except windows_install.ClaimUnavailable as exc:
        raise ApiError(
            503,
            "installer_unavailable",
            "installer not available, retry later",
            headers={"Retry-After": str(windows_install.RETRY_AFTER_S)},
        ) from exc


@router.post("/install/windows/claim")
async def install_windows_claim(request: Request) -> Response:
    raw = await read_body_limited(request, MAX_CLAIM_BODY)
    answer = await run_in_threadpool(_claim, raw, client_ip(request))
    return JSONResponse(answer, headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
