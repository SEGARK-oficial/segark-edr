"""Files collected by response actions (agent contract resposta-remota.md §3.1): list and download.

The bytes arrive through the gateway's single-use upload URL (``gateway/app.py`` ``put_file``); the console
lists them per device and a responder downloads them here, audited. Every query is scoped to the caller's tenant.
"""

import asyncio
import hashlib
import os
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from openedr import audit, file_transfers, staged_files
from openedr.actions import require_supported
from openedr.api.routes_admin import page
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import DeviceState, FileTransfer, StagedFile
from openedr.timeutil import to_utc, utc_now

router = APIRouter(prefix="/api", tags=["collected-files"])


@router.post("/devices/{device_id}/staged-files", status_code=201)
async def stage_file(
    device_id: uuid.UUID,
    request: Request,
    filename: str,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Raw body, length required, 64 MiB ceiling, 120 s deadline; never queues an action itself."""
    device = tenant_device(db, principal, device_id)
    if device.state != DeviceState.ACTIVE.value:
        raise ApiError(409, "invalid_state", "device must be active")
    require_supported(device.os, "CORE", "DownloadFile", device.status_snapshot.get("capabilities") or {})
    length = request.headers.get("content-length", "")
    if not length.isdigit() or len(length) > 10:
        raise ApiError(411, "length_required", "Content-Length is required")
    stage = await run_in_threadpool(
        staged_files.reserve, db, principal.tenant_id, device.id, principal.user.id, filename, int(length)
    )
    stage_id = stage.id
    tmp, final = staged_files.path_of(stage, partial=True), staged_files.path_of(stage)
    failure = True
    try:
        await run_in_threadpool(lambda: tmp.parent.mkdir(mode=0o700, parents=True, exist_ok=True))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        size, digest = 0, hashlib.sha256()
        with os.fdopen(fd, "wb") as fh:
            async with asyncio.timeout(120):
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > int(length):
                        raise ApiError(413, "too_large", "body exceeds reserved Content-Length")
                    digest.update(chunk)
                    await run_in_threadpool(fh.write, chunk)
        if size != int(length):
            raise ApiError(400, "invalid_size", "body does not match Content-Length")
        await run_in_threadpool(file_transfers.commit_file, tmp, final)
        db.expire_all()
        stage = db.get(StagedFile, stage_id, with_for_update=True)
        if stage is None or stage.state != "receiving" or to_utc(stage.expires_at) <= utc_now():
            raise ApiError(409, "staged_file_unavailable", "upload reservation expired")
        stage.state, stage.sha256 = "stored", digest.hexdigest()
        audit.record(
            db,
            action="staged_file.create",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="staged_file",
            target_id=str(stage.id),
            ip=client_ip(request),
            detail={"device": str(device_id), "bytes": size, "sha256": stage.sha256},
        )
        db.commit()
        failure = False
        return staged_files.view(stage)
    except TimeoutError:
        raise ApiError(408, "upload_timeout", "upload exceeded its 120 second deadline") from None
    except ClientDisconnect:
        raise ApiError(400, "upload_interrupted", "upload was interrupted") from None
    finally:
        if failure:
            tmp.unlink(missing_ok=True)
            final.unlink(missing_ok=True)
            db.rollback()
            stage = db.get(StagedFile, stage_id)
            if stage is not None:
                stage.state = "failed"
                db.commit()


@router.get("/collected-files")
def list_collected_files(
    device_id: uuid.UUID | None = None,
    limit: int = 50,
    offset: int = 0,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    base = select(FileTransfer).where(
        FileTransfer.tenant_id == principal.tenant_id, FileTransfer.kind != "DownloadFile"
    )
    if device_id:
        base = base.where(FileTransfer.device_id == device_id)
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(FileTransfer.created_at.desc()).limit(limit).offset(offset)).scalars().all()
    return {"items": [file_transfers.view(t) for t in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/collected-files/{file_id}/content")
def download_collected_file(
    file_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> FileResponse:
    """The stored bytes as an attachment (never rendered by the browser). Collected files can hold anything the
    host had, so only a responder downloads them, and each download is audited."""
    t = db.execute(
        select(FileTransfer).where(
            FileTransfer.id == file_id,
            FileTransfer.tenant_id == principal.tenant_id,
            FileTransfer.kind != "DownloadFile",
        )
    ).scalar_one_or_none()
    if t is None:
        raise ApiError(404, "not_found", "collected file not found")
    path = file_transfers.stored_path(t)
    if t.state != "stored" or not path.is_file():
        raise ApiError(409, "not_stored", "the file was not received (see its state)")
    view = file_transfers.view(t)
    audit.record(
        db,
        action="collected_file.download",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="collected_file",
        target_id=str(t.id),
        ip=client_ip(request),
        detail={"device": str(t.device_id), "action": str(t.action_id), "sha256": t.sha256},
    )
    db.commit()
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=view["filename"],
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )
