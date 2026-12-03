"""Update channel administration (platform administrators): upload SDD3 packages, publish the catalog."""

import contextlib
import hashlib
import os
import tempfile
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from openedr import agent_updates, audit, av_content
from openedr.api.security import Principal, require_platform_admin
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import AvContentPack, UpdateCatalog, UpdatePackage
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now
from openedr.updates import SDD3_SCOPE, catalog_body, package_dir, valid_component_name

router = APIRouter(prefix="/api/updates", tags=["updates"])


def package_view(p: UpdatePackage) -> dict[str, Any]:
    return {
        "id": str(p.id),
        "name": p.name,
        "version": p.version,
        "sequence": p.sequence,
        "kind": p.kind,
        "path": p.path,
        "sha256": p.sha256,
        "size": p.size,
        "uploaded_at": iso(p.uploaded_at),
    }


@router.post("/packages", status_code=201)
def upload_package(
    request: Request,
    file: UploadFile = File(...),
    name: str = Form(...),
    version: str = Form(...),
    sequence: int = Form(..., ge=1),
    kind: str = Form(..., pattern=r"^(product|supplement)$"),
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not valid_component_name(name) or not valid_component_name(version):
        raise ApiError(400, "invalid_request", "name and version must match [A-Za-z0-9_.-]{1,64}")
    highest = db.execute(select(func.max(UpdatePackage.sequence)).where(UpdatePackage.name == name)).scalar_one()
    if highest is not None and sequence <= highest:
        raise ApiError(409, "rollback", f"sequence must be greater than {highest} (agent anti-rollback)")
    limit = get_settings().max_package_bytes
    target_dir = package_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    fd, tmp = tempfile.mkstemp(dir=target_dir, prefix=".upload-")
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise ApiError(413, "payload_too_large", f"package exceeds {limit} bytes")
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise ApiError(400, "invalid_request", "empty package")
        sha = digest.hexdigest()
        path = f"{sha}.dat"
        os.replace(tmp, target_dir / path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    existing = db.execute(select(UpdatePackage).where(UpdatePackage.path == path)).scalar_one_or_none()
    if existing is not None:
        raise ApiError(409, "conflict", f"this file is already registered as {existing.name} {existing.version}")
    package = UpdatePackage(
        name=name,
        version=version,
        sequence=sequence,
        kind=kind,
        path=path,
        sha256=sha,
        size=size,
        uploaded_by=principal.user.id,
    )
    db.add(package)
    db.flush()
    audit.record(
        db,
        action="update.package_upload",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="update_package",
        target_id=str(package.id),
        ip=client_ip(request),
        detail={"name": name, "version": version, "sequence": sequence, "sha256": sha},
    )
    db.commit()
    return package_view(package)


@router.get("/packages")
def list_packages(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.execute(select(UpdatePackage).order_by(UpdatePackage.name, UpdatePackage.sequence.desc())).scalars()
    return {"items": [package_view(p) for p in rows]}


class CatalogPublish(BaseModel):
    package_ids: list[uuid.UUID] = Field(min_length=1, max_length=256)


@router.post("/catalog", status_code=201)
def publish_catalog(
    body: CatalogPublish,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    packages = db.execute(select(UpdatePackage).where(UpdatePackage.id.in_(body.package_ids))).scalars().all()
    if len(packages) != len(set(body.package_ids)):
        raise ApiError(404, "not_found", "unknown package id")
    try:
        raw = catalog_body(
            [
                {
                    "name": p.name,
                    "version": p.version,
                    "sequence": p.sequence,
                    "kind": p.kind,
                    "path": p.path,
                    "sha256": p.sha256,
                    "size": p.size,
                }
                for p in packages
            ]
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_request", str(exc)) from exc
    # Only the SDD3 catalog: the per-arch agent catalogs (scope agent:<arch>) are the platform's own.
    # One active row per scope (unique index): concurrent publications take turns.
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('update_catalog:sdd3'))"))
    db.execute(
        update(UpdateCatalog)
        .where(UpdateCatalog.active.is_(True), UpdateCatalog.scope == SDD3_SCOPE)
        .values(active=False)
    )
    catalog = UpdateCatalog(
        scope=SDD3_SCOPE,
        body=raw,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
        created_by=principal.user.id,
    )
    db.add(catalog)
    db.flush()
    db.execute(text("SELECT pg_notify('openedr_sign', 'update')"))
    audit.record(
        db,
        action="update.catalog_publish",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="update_catalog",
        target_id=str(catalog.id),
        ip=client_ip(request),
        detail={"packages": [f"{p.name}@{p.version}" for p in packages]},
    )
    db.commit()
    return {"id": str(catalog.id), "status": catalog.status, "sha256": catalog.sha256}


@router.get("/catalog")
def current_catalog(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    catalog = db.execute(
        select(UpdateCatalog)
        .where(UpdateCatalog.active.is_(True), UpdateCatalog.scope == SDD3_SCOPE)
        .order_by(UpdateCatalog.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if catalog is None:
        return {"catalog": None}
    return {
        "catalog": {
            "id": str(catalog.id),
            "status": catalog.status,
            "sha256": catalog.sha256,
            "iat": catalog.iat,
            "exp": catalog.exp,
            "kid": catalog.kid,
            "error": catalog.error,
            "signed_at": iso(catalog.signed_at),
        }
    }


# ----------------------------------------------------------------------------- Ed25519 per-arch catalogs


@router.get("/agent-catalogs")
def agent_catalogs(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Per architecture, the active automatic-update catalog (agent payload + AV content) and its signature
    status (docs/features/updates.md)."""
    return {"items": agent_updates.status(db)}


@router.get("/content-packs")
def content_packs(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    """AV content packs imported from the agent's releases, newest sequence first per channel; ``offered``
    marks the ones the catalogs list."""
    offered = agent_updates.offered_pack_ids(db)
    rows = db.execute(select(AvContentPack).order_by(AvContentPack.channel, AvContentPack.sequence.desc())).scalars()
    return {"items": [av_content.pack_view(p, offered) for p in rows]}


@router.post("/content-packs/{pack_id}/withdraw")
def withdraw_content_pack(
    pack_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Withdraw an AV content pack (a bad pack, or one the vendor pulled): the catalogs stop listing it in
    the same transaction (the next-highest pack of its channel that is not withdrawn takes its place),
    ``/pkg`` stops serving it, and its file is deleted once that committed. Hosts that already installed
    it keep it: the agent refuses a lower sequence (docs/features/updates.md §4). Audited
    ``av_content.withdraw``; idempotent."""
    pack = db.get(AvContentPack, pack_id, with_for_update=True)
    if pack is None:
        raise ApiError(404, "not_found", "content pack not found")
    if pack.withdrawn_at is None:
        pack.withdrawn_at = utc_now()
        audit.record(
            db,
            action="av_content.withdraw",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="av_content_pack",
            target_id=str(pack.id),
            ip=client_ip(request),
            detail={"channel": pack.channel, "sequence": pack.sequence, "version": pack.version, "sha256": pack.sha256},
        )
        agent_updates.refresh_catalogs(
            db,
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            reason="av_content.withdraw",
            ip=client_ip(request),
        )
        db.commit()
    # Only now: a rolled-back withdrawal leaves the pack listed, so its file must still be there.
    with contextlib.suppress(FileNotFoundError):
        av_content.content_file(pack.sha256).unlink()
    return av_content.pack_view(pack, agent_updates.offered_pack_ids(db))
