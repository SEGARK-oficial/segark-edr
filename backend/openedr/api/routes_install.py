"""Thin installer: install links bound to an enrollment token and agent releases. Owner: Installer team
(docs/features/installer.md).

* Agent releases are platform-wide, like the update packages: a platform administrator uploads the
  signed payload; the API verifies its Ed25519 manifest signature with a configured release key and
  every file (agent_release.verify_payload) before storing it. Tenant administrators only list them.
  The release-sync service imports the releases the agent's CI publishes the same way
  (openedr/release_sync.py, docs/features/agent-releases.md).
* Which release install scripts use is chosen per architecture (``/api/agent-releases/selection``:
  channel, latest / N-1 / pinned, auto-promotion); platform administrators change it and promote
  imported releases.
* An install link is a secret URL on the agent port (``GET /install/<secret>.sh``, gateway) that returns
  the install script. Only the SHA-256 of the secret is stored; the URL and the commands are shown once.
* Windows (contracts C1/C2): ``windows-x86_64`` releases are uploaded and selected like the Linux ones (target =
  ``arch``); a release's MSI is imported by release-sync or uploaded here (``POST /api/agent-releases/{id}/msi``)
  and downloaded by tenant administrators (``GET /api/agent-releases/windows-msi``: the MSI is generic, the
  tenant comes from the install link's secret on the ``msiexec`` line, shown once when the link is created).
  The host claims its provisioning document on the gateway (``POST /install/windows/claim``,
  openedr/windows_install.py). ``GET /api/install/status`` has a ``windows`` section.
"""

import contextlib
import hashlib
import logging
import os
import re
import tempfile
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Literal

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from starlette.types import Receive, Scope, Send

from openedr import (
    agent_updates,
    audit,
    onboarding,
    platform_keys,
    release_airgap,
    release_keys,
    release_rings,
    release_sync,
)
from openedr.agent_release import (
    ARCHES,
    MAX_MSI_BYTES,
    WINDOWS_TARGET,
    ReleaseError,
    check_msi,
    msi_name,
    msi_stored_name,
    release_dir,
    stored_name,
    target_os,
    verify_payload,
    version_key,
)
from openedr.api.security import Principal, require_platform_admin, require_role
from openedr.credentials import hash_credential, new_credential
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.install_links import (
    Selection,
    link_status,
    msi_file,
    release_file,
    release_ref,
    selection_gaps,
    selections,
)
from openedr.install_script import (
    GRANT_PREFIX,
    LINK_PREFIX,
    InstallerNotReady,
    Site,
    build_site,
    commands,
    gaps,
    render,
    render_full,
    windows_commands,
)
from openedr.models import AgentRelease, AgentReleaseSelection, EnrollmentToken, InstallGrant, InstallLink, Tenant
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now
from openedr.updates import package_dir

logger = logging.getLogger(__name__)

# The answer to an unreadable release bundle, by its stable code: a fixed text, never the exception's own (CodeQL
# py/stack-trace-exposure). The detail (e.g. the member's name) goes to the server log.
BUNDLE_ERROR_MESSAGES = {
    "too_many_members": "the archive has more members than a release bundle",
    "unsafe_member": "the archive has a member that is not a plain file",
    "too_large": "a member of the archive is larger than the limits",
    "not_a_tar": "the file is not a readable tar archive",
    "incomplete": "the archive is missing members of a release bundle",
    "bad_timestamp": "timestamp.json is not valid or names no known track",
}

router = APIRouter(prefix="/api", tags=["install"])

PREVIEW_CREDENTIAL = "PREVIEW-ONLY-NOT-A-CREDENTIAL"
PREVIEW_GRANT_ID = "00000000-0000-0000-0000-000000000000"


# ------------------------------------------------------------------------------ releases


def release_view(r: AgentRelease, usage: release_rings.Usage) -> dict[str, Any]:
    contents = r.contents or {}
    where = usage.view(r)
    return {
        "channel": r.channel,
        "source": r.source,
        "source_ref": r.source_ref,
        "published_at": iso(r.published_at),
        "promoted": r.promoted_at is not None,
        "promoted_at": iso(r.promoted_at),
        "id": str(r.id),
        "version": r.version,
        "arch": r.arch,
        "target": r.arch,
        "os": target_os(r.arch),
        "msi_sha256": r.msi_sha256,
        "msi_size": r.msi_size,
        "msi_name": msi_name(r.version) if r.msi_sha256 else None,
        "sha256": r.sha256,
        "size": r.size,
        "manifest_sha256": r.manifest_sha256,
        "installer_sha256": r.installer_sha256,
        "release_key": r.release_key,
        "mode": r.mode,
        "engine_abi": r.engine_abi,
        "files": sum(len(v) for v in contents.values()),
        "units": contents.get("systemd", []),
        "binaries": contents.get("bin", []),
        "drivers": contents.get("drivers", []),
        "configs": contents.get("etc", []),
        "uploaded_at": iso(r.uploaded_at),
        "withdrawn_at": iso(r.withdrawn_at),
        # Three facts, never one "in use" (docs/features/agent-releases.md): what the selection resolves to, the
        # rings whose catalog offers it, and the hosts that report running it. ``active`` (kept for older
        # consoles): some ring offers it, i.e. an install or an update can deliver it now.
        **where,
        "active": bool(where["rings"]),
    }


def _usage(db: Session, principal: Principal) -> release_rings.Usage:
    """Host counts are the administrator's tenant's, the platform's for a platform administrator (audit M2)."""
    return release_rings.usage(db, None if principal.user.is_platform_admin else principal.tenant_id)


def _refresh_catalogs(db: Session, principal: Principal, request: Request, reason: str) -> None:
    """What the per-arch update catalogs offer follows the selection: rebuild them in the same
    transaction as the change (docs/features/updates.md)."""
    agent_updates.refresh_catalogs(
        db,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        reason=reason,
        ip=client_ip(request),
    )


@router.get("/agent-releases")
def list_releases(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = db.execute(select(AgentRelease)).scalars().all()
    rows = sorted(rows, key=lambda r: (r.arch, version_key(r.version)), reverse=True)
    rows.sort(key=lambda r: r.arch)
    usage = _usage(db, principal)
    # keep: imported releases kept per arch, channel and source; older ones are withdrawn by the importer (their package
    # is deleted, the row stays: a host can still report that version).
    return {"items": [release_view(r, usage) for r in rows], "keep": get_settings().agent_release_keep}


@router.post("/agent-releases", status_code=201)
def upload_release(
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    if not settings.agent_release_public_keys:
        raise ApiError(503, "not_configured", "OPENEDR_AGENT_RELEASE_PUBLIC_KEYS is not set")
    target_dir = release_dir(package_dir())
    target_dir.mkdir(parents=True, exist_ok=True)
    limit = settings.max_agent_release_bytes
    digest = hashlib.sha256()
    size = 0
    fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".upload-")
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise ApiError(413, "payload_too_large", f"release exceeds {limit} bytes")
                digest.update(chunk)
                out.write(chunk)
        sha = digest.hexdigest()
        try:
            # roots minus revoked plus the keys learned by rotation (release_keys): a B-signed upload is accepted
            # once B is trusted, and an upload signed by a revoked key is refused like the importer refuses it
            verified = verify_payload(Path(tmp), release_keys.load(db, settings.agent_release_public_keys).trusted)
        except ReleaseError as exc:
            audit.record(
                db,
                action="agent_release.upload",
                actor_type="user",
                actor_id=str(principal.user.id),
                tenant_id=principal.tenant_id,
                outcome="denied",
                ip=client_ip(request),
                detail={"sha256": sha, "size": size, "reason": str(exc)[:200]},
            )
            db.commit()
            raise ApiError(400, "invalid_release", str(exc)) from exc
        clash = db.execute(
            select(AgentRelease).where(
                (AgentRelease.sha256 == sha)
                | ((AgentRelease.version == verified.version) & (AgentRelease.arch == verified.arch))
            )
        ).scalar_one_or_none()
        if clash is not None:
            raise ApiError(409, "conflict", f"release {clash.version} ({clash.arch}) is already registered")
        os.replace(tmp, target_dir / stored_name(sha))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    now = utc_now()
    release = AgentRelease(
        version=verified.version,
        arch=verified.arch,
        sha256=sha,
        size=size,
        manifest_sha256=verified.manifest_sha256,
        installer_sha256=verified.installer_sha256,
        release_key=verified.release_key,
        mode=verified.mode,
        contents=verified.contents,
        uploaded_by=principal.user.id,
        uploaded_at=now,
        # An upload is a platform administrator's explicit act: stable and promoted at once.
        channel="stable",
        source="upload",
        promoted_at=now,
        promoted_by=principal.user.id,
    )
    db.add(release)
    db.flush()
    audit.record(
        db,
        action="agent_release.upload",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="agent_release",
        target_id=str(release.id),
        ip=client_ip(request),
        detail={"version": release.version, "arch": release.arch, "sha256": sha, "release_key": release.release_key},
    )
    _refresh_catalogs(db, principal, request, "agent_release.upload")
    db.commit()
    return release_view(release, _usage(db, principal))


@router.post("/agent-releases/{release_id}/withdraw")
def withdraw_release(
    release_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    release = db.get(AgentRelease, release_id, with_for_update=True)
    if release is None:
        raise ApiError(404, "not_found", "release not found")
    if release.withdrawn_at is None:
        release.withdrawn_at, release.withdrawn_by = utc_now(), principal.user.id
        audit.record(
            db,
            action="agent_release.withdraw",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="agent_release",
            target_id=str(release.id),
            ip=client_ip(request),
            detail={"version": release.version, "arch": release.arch},
        )
        _refresh_catalogs(db, principal, request, "agent_release.withdraw")
        db.commit()
    return release_view(release, _usage(db, principal))


class PromoteBody(BaseModel):
    # "stable" also moves a beta release to the stable channel; null keeps its channel.
    channel: Literal["stable", "beta"] | None = None


@router.post("/agent-releases/{release_id}/promote")
def promote_release(
    release_id: uuid.UUID,
    request: Request,
    body: PromoteBody | None = None,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Make an imported release an install candidate of its channel (or of ``stable``)."""
    release = db.get(AgentRelease, release_id, with_for_update=True)
    if release is None:
        raise ApiError(404, "not_found", "release not found")
    if release.withdrawn_at is not None:
        raise ApiError(409, "withdrawn", "a withdrawn release cannot be promoted")
    target = (body.channel if body else None) or release.channel
    if release.channel == "stable" and target == "beta":
        raise ApiError(409, "conflict", "a stable release is not moved back to beta")
    if release.promoted_at is None or target != release.channel:
        previous = {"channel": release.channel, "promoted": release.promoted_at is not None}
        release.channel = target
        release.promoted_at, release.promoted_by = utc_now(), principal.user.id
        audit.record(
            db,
            action="agent_release.promote",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="agent_release",
            target_id=str(release.id),
            ip=client_ip(request),
            detail={"version": release.version, "arch": release.arch, "channel": target, "previous": previous},
        )
        _refresh_catalogs(db, principal, request, "agent_release.promote")
        db.commit()
    return release_view(release, _usage(db, principal))


@router.post("/agent-releases/{release_id}/msi")
def upload_msi(
    release_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The MSI (``OpenEDRAgent-<v>-windows-x86_64.msi``, contract C2) of a Windows release, for a platform that
    does not import from the agent's CI. Checked to be an MSI package (``check_msi``); once per release: the
    same bytes again are a no-op, other bytes are refused. Platform administrators only, audited."""
    release = db.get(AgentRelease, release_id, with_for_update=True)
    if release is None:
        raise ApiError(404, "not_found", "release not found")
    if release.arch != WINDOWS_TARGET:
        raise ApiError(409, "conflict", "only a windows-x86_64 release has an MSI")
    target_dir = release_dir(package_dir())
    target_dir.mkdir(parents=True, exist_ok=True)
    limit = MAX_MSI_BYTES
    digest = hashlib.sha256()
    size = 0
    fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".upload-")
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise ApiError(413, "payload_too_large", f"MSI exceeds {limit} bytes")
                digest.update(chunk)
                out.write(chunk)
        sha = digest.hexdigest()
        try:
            check_msi(Path(tmp))
        except ReleaseError as exc:
            audit.record(
                db,
                action="agent_release.msi_upload",
                actor_type="user",
                actor_id=str(principal.user.id),
                tenant_id=principal.tenant_id,
                outcome="denied",
                target_type="agent_release",
                target_id=str(release.id),
                ip=client_ip(request),
                detail={"sha256": sha, "size": size, "reason": str(exc)[:200]},
            )
            db.commit()
            raise ApiError(400, "invalid_msi", str(exc)) from exc
        if release.msi_sha256 == sha:
            os.unlink(tmp)
            return release_view(release, _usage(db, principal))
        if release.msi_sha256 is not None:
            raise ApiError(409, "conflict", f"release {release.version} already has another MSI")
        os.replace(tmp, target_dir / msi_stored_name(sha))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    release.msi_sha256, release.msi_size = sha, size
    audit.record(
        db,
        action="agent_release.msi_upload",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="agent_release",
        target_id=str(release.id),
        ip=client_ip(request),
        detail={"version": release.version, "arch": release.arch, "msi_sha256": sha, "size": size},
    )
    db.commit()
    return release_view(release, _usage(db, principal))


@router.get("/agent-releases/windows-msi")
def download_msi(
    request: Request,
    group: str | None = Query(default=None, max_length=128),
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    """The MSI of the ``windows-x86_64`` release the hosts of ``group`` install (contract C2): the release of the
    group's ring in the install plan (``release_rings.install_plan``; no ``group``: the default ring), the same one
    that ring's update catalog offers. Generic: it carries no credential and counts no link use (the tenant comes
    from the install link's secret on the msiexec line). Tenant administrators, audited
    (``agent_release.msi_download``, with the ring)."""
    plan = release_rings.install_plan(db, principal.tenant_id, _group(group))
    release = plan.windows
    if release is None:
        raise ApiError(409, "not_ready", plan.problem((WINDOWS_TARGET,)))
    if release.msi_sha256 is None or release.msi_size is None:
        raise ApiError(
            409, "not_ready", f"the windows-x86_64 release {release.version} of the {plan.ring} ring has no MSI"
        )
    try:
        fh = msi_file(release.msi_sha256).open("rb")
    except OSError as exc:
        raise ApiError(409, "not_ready", f"the MSI file of {release.version} is missing") from exc
    try:
        if os.fstat(fh.fileno()).st_size != release.msi_size:
            raise ApiError(409, "not_ready", f"the MSI file of {release.version} is missing or incomplete")
        audit.record(
            db,
            action="agent_release.msi_download",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="agent_release",
            target_id=str(release.id),
            ip=client_ip(request),
            detail={"version": release.version, "msi_sha256": release.msi_sha256, "ring": plan.ring, "group": group},
        )
        db.commit()
    except BaseException:
        fh.close()
        raise
    name = msi_name(release.version)
    return PayloadStream(
        b"",
        [fh],
        media_type="application/x-msi",
        headers={
            "Content-Length": str(release.msi_size),
            "Content-Disposition": f'attachment; filename="{name}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Checksum-Sha256": release.msi_sha256,
        },
    )


def selection_view(sel: Selection) -> dict[str, Any]:
    r = sel.release
    return {
        "arch": sel.arch,
        "target": sel.arch,
        "os": target_os(sel.arch),
        "channel": sel.channel,
        "mode": sel.mode,
        "release_id": str(sel.release_id) if sel.release_id else None,
        "auto_promote": sel.auto_promote,
        "configured": sel.configured,
        "updated_at": iso(sel.updated_at),
        "active_release": (
            {"id": str(r.id), "version": r.version, "channel": r.channel, "source": r.source} if r else None
        ),
        "notes": sel.notes,
    }


@router.get("/agent-releases/selection")
def get_selection(_: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    sels = selections(db, default_auto_promote=get_settings().agent_release_auto_promote)
    return {"items": [selection_view(sels[a]) for a in sorted(sels)]}


class SelectionBody(BaseModel):
    arch: Literal["x86_64", "aarch64", "windows-x86_64"]
    channel: Literal["stable", "beta"] = "stable"
    mode: Literal["latest", "n_minus_1", "pinned"] = "latest"
    release_id: uuid.UUID | None = None
    # Omitted (or null): keep the architecture's saved value; for an architecture without a saved
    # selection, the platform default (OPENEDR_AGENT_RELEASE_AUTO_PROMOTE), as GET shows it.
    auto_promote: bool | None = None


@router.put("/agent-releases/selection")
def put_selection(
    body: SelectionBody,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    release_id = body.release_id if body.mode == "pinned" else None
    pinned = None
    if body.mode == "pinned":
        pinned = db.get(AgentRelease, body.release_id) if body.release_id else None
        if pinned is None or pinned.arch != body.arch:
            raise ApiError(400, "invalid_request", f"mode pinned needs the id of a {body.arch} release")
        if pinned.withdrawn_at is not None:
            raise ApiError(409, "withdrawn", "a withdrawn release cannot be pinned")
    # Serialise concurrent edits of the same architecture (the row may not exist yet).
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('agent_release_selection'))"))
    row = db.get(AgentReleaseSelection, body.arch, with_for_update=True)
    before = sorted(selections(db).items())
    previous = None
    if row is None:
        auto_promote = get_settings().agent_release_auto_promote if body.auto_promote is None else body.auto_promote
        row = AgentReleaseSelection(arch=body.arch)
        db.add(row)
    else:
        auto_promote = row.auto_promote if body.auto_promote is None else body.auto_promote
        previous = {
            "channel": row.channel,
            "mode": row.mode,
            "release_id": str(row.release_id) if row.release_id else None,
            "auto_promote": row.auto_promote,
        }
    row.channel, row.mode, row.release_id, row.auto_promote = body.channel, body.mode, release_id, auto_promote
    row.updated_by, row.updated_at = principal.user.id, utc_now()
    db.flush()
    after = selections(db)
    was = dict(before)[body.arch].release
    now_active = after[body.arch].release
    audit.record(
        db,
        action="agent_release.select",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="agent_release_selection",
        target_id=body.arch,
        ip=client_ip(request),
        detail={
            "channel": body.channel,
            "mode": body.mode,
            "release": f"{pinned.version}/{pinned.arch}" if pinned else None,
            "auto_promote": auto_promote,
            "previous": previous,
            "active_before": was.version if was else None,
            "active_after": now_active.version if now_active else None,
        },
    )
    _refresh_catalogs(db, principal, request, "agent_release.select")
    db.commit()
    return selection_view(selections(db, default_auto_promote=get_settings().agent_release_auto_promote)[body.arch])


@router.get("/agent-releases/sync")
def sync_status(_: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    """The release importer (release-sync service): source, last run, counts and refusals."""
    return release_sync.status_view(db)


@router.post("/agent-releases/bundle")
def import_release_bundle(
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Air-gap import of a ``/v1/bundle/<track>/<release-id>.tar`` file (contract §5): the same verification as the
    connected importer (release.json signature, signed track timestamp, asset digests and sizes, version rules) and no
    network. The archive is untrusted: flat regular members only, size-capped. Platform administrators, audited."""
    limit = 2 * get_settings().max_agent_release_bytes
    fd, tmp = tempfile.mkstemp(prefix="openedr-bundle-upload-")
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise ApiError(413, "payload_too_large", f"bundle exceeds {limit} bytes")
                out.write(chunk)
        result = release_airgap.import_bundle(Path(tmp))
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
    audit.record(
        db,
        action="agent_release.bundle_import",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        outcome="success" if result["outcome"] in ("ok", "partial") else "failure",
        target_type="agent_release_sync",
        target_id="1",
        ip=client_ip(request),
        detail={"outcome": result["outcome"], "counts": result.get("counts", {}), "size": size},
    )
    db.commit()
    if result["outcome"] == "busy":
        raise ApiError(409, "busy", "another import is running; try again in a moment")
    if "code" in result:
        code = str(result["code"])
        logger.info("release bundle refused (%s): %r", code, result.get("error"))
        raise ApiError(400, f"bundle_{code}", BUNDLE_ERROR_MESSAGES.get(code, "the file is not a valid release bundle"))
    return result


@router.post("/agent-releases/sync", status_code=202)
def sync_now(
    request: Request, principal: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Ask the release-sync service for a run now. The API holds no source token: the service, under
    its lease, picks the request up within seconds (``release_sync.POLL_S``)."""
    release_sync.request_run(db, principal.user.id)
    audit.record(
        db,
        action="agent_release.sync_request",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="agent_release_sync",
        target_id="1",
        ip=client_ip(request),
    )
    db.commit()
    return release_sync.status_view(db)


# ------------------------------------------------------------------------------ readiness


def _site_or_problem() -> tuple[Site | None, str | None]:
    try:
        return build_site(get_settings()), None
    except InstallerNotReady as exc:
        return None, str(exc)


@router.get("/install/status")
def install_status(
    group: str | None = Query(default=None, max_length=128),
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Readiness of the installer and the install plan of ``group`` (no ``group``: the default ring): the releases
    listed here are the ones that group's install script, MSI and update catalog deliver."""
    site, problem = _site_or_problem()
    sels = selections(db)
    plan = release_rings.install_plan(db, principal.tenant_id, _group(group))
    chosen = plan.linux
    releases = [release_ref(r) for r in chosen]
    keys = len(get_settings().agent_release_public_keys)
    anchors = bool(site and site.anchors_pem)
    found = (
        gaps(site, problem, releases, keys)
        + selection_gaps(sels)
        + _plan_gaps(plan)
        + agent_updates.update_gaps(db, site_ready=site is not None, anchors=anchors)
    )
    return {
        "ready": not any(g["severity"] == "blocking" for g in found),
        "gateway_url": site.gateway_url if site else get_settings().public_gateway_url,
        "pins": len(site.pins) if site else 0,
        "management_cidrs": site.management_cidrs if site else [],
        "update_anchors": anchors,
        # How installed hosts update themselves (docs/features/updates.md): the catalog of their architecture.
        "auto_update": {
            "mode": "ed25519",
            "catalogs": [
                {
                    "arch": c["arch"],
                    "status": c["catalog"]["status"] if c["catalog"] else None,
                    "exp": c["catalog"]["exp"] if c["catalog"] else None,
                    "packages": len(c["catalog"]["packages"]) if c["catalog"] else 0,
                }
                for c in agent_updates.status(db)
            ],
        },
        "releases": [
            {"arch": r.arch, "version": r.version, "mode": r.mode, "channel": r.channel, "source": r.source}
            for r in sorted(chosen, key=lambda r: r.arch)
        ],
        "release_keys": keys,
        "gaps": found,
        "plan": plan.view(),
        "windows": _windows_status(sels[WINDOWS_TARGET], plan, site is not None),
    }


_PLAN_REASON = {
    "pinned_missing": "is pinned to a release that no longer exists",
    "awaiting_base": "is new and waits for the previous ring to pass its gate (promote a release into it)",
    release_rings.NO_RELEASE: "has no usable release (none selected, or it was withdrawn with nothing below it)",
}


def _plan_gaps(plan: release_rings.InstallPlan) -> list[dict[str, str]]:
    """The targets the plan's ring cannot install, each with its reason (never a silent fallback to another
    release). A ring with nothing at all is the selection's own gap, reported there."""
    out = []
    for missing in plan.missing():
        if missing.reason == release_rings.NO_RELEASE:
            continue  # nothing selected or usable: ``selection_gaps`` and the Windows card already say it
        out.append(
            {
                "code": f"ring_{missing.reason}",
                "severity": "warning",
                "message": f"the {plan.ring} ring {_PLAN_REASON[missing.reason or release_rings.NO_RELEASE]}: "
                f"{missing.target} hosts of this group cannot be installed or updated",
            }
        )
    return out


def _group(value: str | None) -> str | None:
    if value is not None and (not value.strip() or any(not c.isprintable() for c in value)):
        raise ApiError(400, "invalid_group", "group must be printable text")
    return value


def _windows_status(sel: Selection, plan: release_rings.InstallPlan, site_ready: bool) -> dict[str, Any]:
    """The Windows side of the install page (contracts C1/C2): the release the plan's ring installs and its MSI,
    the install-provision key that signs the claim answers (public half, for the console and the agent CI)."""
    r = plan.windows
    keys = platform_keys.install_provision_keys(Path(get_settings().keyrings_dir))
    gaps_w: list[dict[str, str]] = []
    if r is None:
        gaps_w.append(
            {
                "code": "no_windows_release",
                "severity": "info",
                "message": "no windows-x86_64 agent release: upload one, or promote an imported one",
            }
        )
    elif r.msi_sha256 is None:
        gaps_w.append(
            {
                "code": "no_windows_msi",
                "severity": "info",
                "message": f"the windows-x86_64 release {r.version} has no MSI ({msi_name(r.version)})",
            }
        )
    if not keys["configured"]:
        gaps_w.append(
            {
                "code": "install_provision_key_not_configured",
                "severity": "warning",
                "message": "the signer has no install-provision key (OPENEDR_SIGNER_INSTALL_PROVISION_KEY): Windows "
                "hosts cannot claim their provisioning document (POST /install/windows/claim answers 503)",
            }
        )
    ready = site_ready and r is not None and r.msi_sha256 is not None and keys["configured"]
    return {
        "target": WINDOWS_TARGET,
        "site_ready": site_ready,
        "release": (
            {
                "id": str(r.id),
                "version": r.version,
                "channel": r.channel,
                "source": r.source,
                "sha256": r.sha256,
                "size": r.size,
                "msi": r.msi_sha256 is not None,
                "msi_name": msi_name(r.version) if r.msi_sha256 else None,
                "msi_sha256": r.msi_sha256,
                "msi_size": r.msi_size,
            }
            if r is not None
            else None
        ),
        "selection_notes": sel.notes,
        "install_provision_key": keys,
        "ready": ready,
        "gaps": gaps_w,
    }


@router.get("/install/preview", response_class=PlainTextResponse)
def install_preview(
    group: str | None = Query(default=None, max_length=128),
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> PlainTextResponse:
    """The script a host of ``group`` would receive (the same install plan as the real one), with a placeholder
    instead of the single-use credential."""
    site, problem = _site_or_problem()
    plan = release_rings.install_plan(db, principal.tenant_id, _group(group))
    releases = [release_ref(r) for r in plan.linux]
    if site is None or not releases:
        raise ApiError(409, "not_ready", problem or plan.problem(ARCHES))
    now = utc_now()
    script = render(
        site=site,
        releases=releases,
        grant_id=PREVIEW_GRANT_ID,
        grant_token=PREVIEW_CREDENTIAL,
        tenant=principal.tenant.slug,
        link_name="preview",
        expires_at=now,
        generated_at=now,
        ring=plan.url_ring,
    )
    return PlainTextResponse(script, media_type="text/plain; charset=utf-8")


# ------------------------------------------------------------------------------ onboarding file (agent contract K4)


# The token in the file is a multi-use secret that lands in configuration management: bounded uses and at most a
# week of life (security review M4, 05/11/2026). It is an ordinary enrollment token: listed and revocable under
# Enrollment tokens.
ONBOARDING_MAX_HOURS = 7 * 24
ONBOARDING_MAX_USES = 100_000


class OnboardingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group: str | None = Field(default=None, max_length=128)
    update_mode: Literal["cloud", "package"] = "cloud"
    expires_in_hours: int = Field(default=72, ge=1, le=ONBOARDING_MAX_HOURS)
    max_uses: int = Field(ge=1, le=ONBOARDING_MAX_USES)  # required: never an unlimited token


@router.post("/install/onboarding.json")
def onboarding_file(
    body: OnboardingRequest,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """The onboarding file of the agent's deb/rpm packages (``/etc/openedr-agent/onboarding.json``, agent contract
    K4): the same site files as the thin installer plus a NEW multi-use enrollment token (``group``, ``max_uses``
    required, valid ``expires_in_hours`` up to 7 days) for a fleet. POST: it mints a credential. Tenant
    administrators, audited; the token is never logged, and it is revocable under Enrollment tokens."""
    group, update_mode, expires_in_hours, max_uses = (
        body.group,
        body.update_mode,
        body.expires_in_hours,
        body.max_uses,
    )
    _group(group)
    site, problem = _site_or_problem()
    plan = release_rings.install_plan(db, principal.tenant_id, group)
    ring, linux = plan.url_ring, plan.linux
    if site is None or not linux:
        raise ApiError(409, "not_ready", problem or plan.problem(ARCHES))
    now = utc_now()
    expires_at = now + timedelta(hours=expires_in_hours)
    secret = new_credential("oet")
    token = EnrollmentToken(
        tenant_id=principal.tenant_id,
        name=f"onboarding {now.strftime('%Y-%m-%d %H:%M')} UTC",
        token_hash=hash_credential(secret),
        display_prefix=secret[:10],
        group_name=group,
        tags={},
        max_uses=max_uses,
        expires_at=expires_at,
        created_by=principal.user.id,
    )
    db.add(token)
    db.flush()
    doc = onboarding.document(
        site=site,
        releases=linux,
        ring=ring,
        token=secret,
        update_mode=update_mode,
        group=group,
        tenant=principal.tenant.slug,
        generated_at=now,
        expires_at=expires_at,
    )
    audit.record(
        db,
        action="install.onboarding_download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="enrollment_token",
        target_id=str(token.id),
        ip=client_ip(request),
        detail={
            "prefix": token.display_prefix,
            "group": group,
            "update_mode": update_mode,
            "expires_at": iso(expires_at),
            "max_uses": max_uses,
            "releases": [f"{r.version}/{r.arch}" for r in linux],
            **plan.audit(),
        },
    )
    db.commit()
    return JSONResponse(
        doc,
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": 'attachment; filename="onboarding.json"',
            "X-Content-Type-Options": "nosniff",
            # the token's id (never the secret): the console links to it to revoke it
            "X-Enrollment-Token-Id": str(token.id),
        },
    )


# ------------------------------------------------------------------------------ install links


# The Windows one-liner carries the link's secret as the MSI property OPENEDR_TOKEN, i.e. on the msiexec command
# line, where any local process can read it while msiexec runs (the agent MSI has no file or registry channel:
# installer/windows/msi/README.md). Hidden keeps it out of the MSI log, not out of the process list. So a link is
# single-use and short-lived unless the administrator asks for more (a GPO/Intune rollout sets ``max_uses`` and
# revokes the link afterwards; ``"max_uses": null`` is an unlimited link).
DEFAULT_LINK_HOURS = 8
DEFAULT_LINK_MAX_USES = 1


class LinkCreate(BaseModel):
    enrollment_token_id: uuid.UUID
    name: str = Field(min_length=1, max_length=128)
    expires_in_hours: int = Field(default=DEFAULT_LINK_HOURS, ge=1, le=720)
    max_uses: int | None = Field(default=DEFAULT_LINK_MAX_USES, ge=1, le=100_000)


def link_view(link: InstallLink, token: EnrollmentToken | None, tenant: Tenant | None) -> dict[str, Any]:
    return {
        "id": str(link.id),
        "name": link.name,
        "enrollment_token_id": str(link.enrollment_token_id),
        "enrollment_token_name": token.name if token else None,
        "enrollment_token_prefix": token.display_prefix if token else None,
        "created_at": iso(link.created_at),
        "expires_at": iso(link.expires_at),
        "revoked_at": iso(link.revoked_at),
        "max_uses": link.max_uses,
        "uses": link.uses,
        "last_used_at": iso(link.last_used_at),
        "last_used_ip": link.last_used_ip,
        "status": link_status(link, token, tenant, utc_now()),
    }


@router.get("/install-links")
def list_links(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.execute(
        select(InstallLink, EnrollmentToken)
        .join(EnrollmentToken, EnrollmentToken.id == InstallLink.enrollment_token_id)
        .where(InstallLink.tenant_id == principal.tenant_id)
        .order_by(InstallLink.created_at.desc())
        .limit(500)
    ).all()
    return {"items": [link_view(link, token, principal.tenant) for link, token in rows]}


@router.post("/install-links", status_code=201)
def create_link(
    body: LinkCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    token = db.get(EnrollmentToken, body.enrollment_token_id)
    if token is None or token.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "enrollment token not found")
    now = utc_now()
    if (
        token.revoked_at is not None
        or (token.expires_at is not None and to_utc(token.expires_at) <= now)
        or (token.max_uses is not None and token.uses >= token.max_uses)
    ):
        raise ApiError(409, "token_unusable", "the enrollment token is revoked, expired or exhausted")
    site, problem = _site_or_problem()
    plan = release_rings.install_plan(db, principal.tenant_id, token.group_name)
    windows = plan.windows
    if site is None or not (plan.linux or windows is not None):
        raise ApiError(409, "not_ready", problem or plan.problem(release_rings.ARCHES))
    expires_at = now + timedelta(hours=body.expires_in_hours)
    if token.expires_at is not None and to_utc(token.expires_at) < expires_at:
        expires_at = to_utc(token.expires_at)  # a link never outlives its token
    secret = new_credential(LINK_PREFIX)
    link = InstallLink(
        tenant_id=principal.tenant_id,
        enrollment_token_id=token.id,
        name=body.name,
        secret_digest=hash_credential(secret),
        created_by=principal.user.id,
        expires_at=expires_at,
        max_uses=body.max_uses,
        uses=0,
    )
    db.add(link)
    db.flush()
    audit.record(
        db,
        action="install_link.create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="install_link",
        target_id=str(link.id),
        ip=client_ip(request),
        detail={
            "name": body.name,
            "enrollment_token": token.display_prefix,
            "expires_at": iso(expires_at),
            "max_uses": body.max_uses,
            **plan.audit(),
        },
    )
    db.commit()
    url = f"{site.gateway_url}/install/{secret}.sh"
    # Contract C2: the same secret is the Windows OPENEDR_TOKEN (the MSI name is the one of the release the
    # token's group installs, or the pattern while its ring has no Windows release with an MSI).
    msi = msi_name(windows.version) if windows is not None and windows.msi_sha256 else msi_name("<versão>")
    return {
        **link_view(link, token, principal.tenant),
        "url": url,
        "commands": commands(site, url),
        # What this link installs now (the plan is resolved again at each use: when its ring moves, so does it).
        "plan": plan.view(),
        "group": token.group_name,
        "windows": {
            **windows_commands(site, secret, msi),
            "msi_available": windows is not None and windows.msi_sha256 is not None,
            "secret_on_command_line": True,
            "warning": "OPENEDR_TOKEN is on the msiexec command line and visible to local processes while it runs; "
            "this link is single-use and short-lived by default. For a GPO/Intune rollout create the link with "
            "an explicit max_uses and revoke it when the rollout ends.",
        },
        "note": "shown once",
    }


@router.get("/install-links/{link_id}/full-installer")
def full_installer(
    link_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    """The FULL installer of an active link: the install script with both architectures' signed payloads
    inside (docs/features/agent-releases.md). Like a script download from the gateway it counts one use
    of the link and carries its own single-use enrollment grant, valid until the link (or its token)
    expires; the host installs without reaching /install/payload and registers with the platform."""
    link = db.get(InstallLink, link_id, with_for_update=True)
    if link is None or link.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "install link not found")
    token = db.get(EnrollmentToken, link.enrollment_token_id)
    tenant = db.get(Tenant, link.tenant_id)
    now = utc_now()
    status = link_status(link, token, tenant, now)
    if status != "active":
        raise ApiError(409, "link_unusable", f"the install link is not usable ({status})")
    assert token is not None and tenant is not None  # link_status checked both
    site, problem = _site_or_problem()
    plan = release_rings.install_plan(db, link.tenant_id, token.group_name)
    ring, chosen = plan.url_ring, plan.linux
    if site is None or not chosen:
        raise ApiError(409, "not_ready", problem or plan.problem(ARCHES))
    # Opened before anything is committed: a missing or unreadable file is reported without using the
    # link, and a prune or withdrawal that deletes a file after the commit cannot cut the stream short.
    handles = _open_payloads(chosen)
    try:
        return _full_installer_response(db, principal, request, link, token, tenant, site, chosen, handles, now, ring)
    except BaseException:
        _close_all(handles)  # nothing streams them (the response class closes them otherwise)
        raise


def _full_installer_response(
    db: Session,
    principal: Principal,
    request: Request,
    link: InstallLink,
    token: EnrollmentToken,
    tenant: Tenant,
    site: Site,
    chosen: list[AgentRelease],
    handles: list[BinaryIO],
    now: datetime,
    ring: str | None = None,
) -> StreamingResponse:
    expires_at = to_utc(link.expires_at)
    if token.expires_at is not None:
        expires_at = min(expires_at, to_utc(token.expires_at))
    grant_secret = new_credential(GRANT_PREFIX)
    grant = InstallGrant(
        tenant_id=link.tenant_id,
        link_id=link.id,
        token_hash=hash_credential(grant_secret),
        expires_at=expires_at,
        allowed_sha256=[],
    )
    db.add(grant)
    db.flush()
    header = render_full(
        site=site,
        releases=[release_ref(r) for r in chosen],
        grant_id=str(grant.id),
        grant_token=grant_secret,
        tenant=tenant.slug,
        link_name=link.name,
        expires_at=expires_at,
        generated_at=now,
        ring=ring,
    )
    total = len(header) + sum(r.size for r in chosen)
    ip = client_ip(request)
    link.uses += 1
    link.last_used_at, link.last_used_ip = now, ip
    audit.record(
        db,
        action="install_link.full_download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="install_link",
        target_id=str(link.id),
        ip=ip,
        detail={
            "grant": str(grant.id),
            "uses": link.uses,
            "releases": [f"{r.version}/{r.arch}" for r in chosen],
            "size": total,
            "ring": ring,
        },
    )
    db.commit()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", tenant.slug)[:64]
    return PayloadStream(
        header,
        handles,
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(total),
            "Content-Disposition": f'attachment; filename="openedr-install-full-{name}.sh"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


def _close_all(handles: list[BinaryIO]) -> None:
    for fh in handles:
        with contextlib.suppress(OSError):
            fh.close()


def _open_payloads(chosen: list[AgentRelease]) -> list[BinaryIO]:
    """Open every chosen payload, checking it has the registered size. An open file keeps its bytes when
    a concurrent prune or withdrawal unlinks it (POSIX), so the stream stays whole once this returned."""
    handles: list[BinaryIO] = []
    try:
        for r in chosen:
            try:
                fh = release_file(r.sha256).open("rb")
            except FileNotFoundError as exc:
                raise ApiError(409, "not_ready", f"the payload file of {r.version} ({r.arch}) is missing") from exc
            except OSError as exc:
                raise ApiError(409, "not_ready", f"the payload file of {r.version} ({r.arch}) cannot be read") from exc
            handles.append(fh)
            if os.fstat(fh.fileno()).st_size != r.size:
                raise ApiError(409, "not_ready", f"the payload file of {r.version} ({r.arch}) is missing or incomplete")
    except BaseException:
        _close_all(handles)
        raise
    return handles


class PayloadStream(StreamingResponse):
    """The full installer's body: the script, then the already open payloads. The handles are closed
    however the response ends: sent in full, client gone (either ASGI disconnect style) or an error."""

    def __init__(self, header: bytes, handles: list[BinaryIO], **kwargs: Any) -> None:
        self.handles = handles
        super().__init__(self._chunks(header, handles), **kwargs)

    @staticmethod
    def _chunks(header: bytes, handles: list[BinaryIO]) -> Iterator[bytes]:
        yield header
        for fh in handles:
            while data := fh.read(1024 * 1024):
                yield data

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            _close_all(self.handles)


@router.post("/install-links/{link_id}/revoke")
def revoke_link(
    link_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    link = db.get(InstallLink, link_id, with_for_update=True)
    if link is None or link.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "install link not found")
    if link.revoked_at is None:
        link.revoked_at = utc_now()
        audit.record(
            db,
            action="install_link.revoke",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="install_link",
            target_id=str(link.id),
            ip=client_ip(request),
        )
        db.commit()
    token = db.get(EnrollmentToken, link.enrollment_token_id)
    return link_view(link, token, principal.tenant)
