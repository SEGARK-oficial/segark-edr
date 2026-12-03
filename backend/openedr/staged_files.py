"""Private staging, reservations and single-use delivery. No signing keys or executable flag here.

Each upload reserves quota before reading the body. The same lock protects quota reclamation;
expired reservations include partial files. No transaction is held while receiving network bytes.
"""

import hashlib
import os
import secrets
import stat
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any, BinaryIO

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from openedr import file_transfers
from openedr.http import ApiError
from openedr.models import Action, FileTransfer, StagedFile
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

MAX_BYTES = 64 * 1024 * 1024


def expire_due(db: Session) -> int:
    """Called by the API's existing 30 s maintenance loop and before a new reservation."""
    db.execute(text("SELECT pg_advisory_xact_lock(20261103, 34)"))
    expired = db.scalars(
        select(StagedFile).where(StagedFile.expires_at <= utc_now(), StagedFile.state != "expired").limit(256)
    ).all()
    for old in expired:
        for partial in (True, False):
            path_of(old, partial=partial).unlink(missing_ok=True)
        old.state = "expired"
    db.flush()
    return len(expired)


def path_of(stage: StagedFile, *, partial: bool = False) -> Path:
    suffix = "part" if partial else "bin"
    return file_transfers.storage_root() / "staging" / str(stage.tenant_id) / f"{stage.id}.{suffix}"


def view(stage: StagedFile) -> dict[str, Any]:
    return {
        "id": str(stage.id),
        "filename": stage.filename,
        "size_bytes": stage.size_bytes,
        "sha256": stage.sha256,
        "expires_at": iso(stage.expires_at),
        "state": stage.state,
    }


def reserve(
    db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, user_id: uuid.UUID, filename: str, size: int
) -> StagedFile:
    if not 0 <= size <= MAX_BYTES:
        raise ApiError(413, "too_large", "file staging is limited to 64 MiB")
    if not filename or len(filename) > 255 or any(ord(c) < 32 or c in "/\\" for c in filename):
        raise ApiError(400, "invalid_filename", "provide a filename without a path or control characters")
    s = get_settings()
    if not s.public_gateway_url:
        raise ApiError(503, "storage_unavailable", "file delivery needs a public gateway URL")
    # A short global lock makes concurrent reservations count one another (not a snapshot race).
    expire_due(db)
    live = StagedFile.state.in_(["receiving", "stored", "claimed"])
    total = db.scalar(select(func.coalesce(func.sum(StagedFile.size_bytes), 0)).where(live))
    tenant = db.scalar(
        select(func.coalesce(func.sum(StagedFile.size_bytes), 0)).where(live, StagedFile.tenant_id == tenant_id)
    )
    count = db.scalar(select(func.count()).select_from(StagedFile).where(live, StagedFile.tenant_id == tenant_id))
    if (
        total + size > s.staged_file_total_quota_bytes
        or tenant + size > s.staged_file_tenant_quota_bytes
        or count >= 128
    ):
        raise ApiError(429, "staging_quota", "file staging quota is exhausted; wait for existing uploads to expire")
    stage = StagedFile(
        tenant_id=tenant_id,
        device_id=device_id,
        created_by=user_id,
        filename=filename,
        size_bytes=size,
        state="receiving",
        expires_at=utc_now() + timedelta(seconds=900),
    )
    db.add(stage)
    db.flush()
    db.commit()
    return stage


def mint_download(db: Session, action: Action, payload: dict[str, Any], user_id: uuid.UUID) -> dict[str, Any]:
    base = get_settings().public_gateway_url
    if not base:
        raise ApiError(503, "storage_unavailable", "file delivery needs a public gateway URL")
    stage_id = uuid.UUID(payload["stagedFileId"])
    stage = db.scalar(
        select(StagedFile)
        .where(
            StagedFile.id == stage_id,
            StagedFile.tenant_id == action.tenant_id,
            StagedFile.device_id == action.device_id,
            StagedFile.created_by == user_id,
        )
        .with_for_update()
    )
    if stage is None:
        raise ApiError(404, "not_found", "staged file not found")
    if stage.state != "stored" or stage.action_id is not None or to_utc(stage.expires_at) <= utc_now():
        raise ApiError(409, "staged_file_unavailable", "staged file is expired, claimed or incomplete")
    token = secrets.token_urlsafe(32)
    expires = min(
        to_utc(stage.expires_at),
        to_utc(action.expires_at),
        utc_now() + timedelta(seconds=get_settings().file_transfer_ttl_s),
    )
    stage.state, stage.action_id = "claimed", action.id
    db.add(
        FileTransfer(
            tenant_id=action.tenant_id,
            device_id=action.device_id,
            action_id=action.id,
            kind="DownloadFile",
            label=stage.filename,
            token_hash=file_transfers.token_hash(token),
            max_bytes=stage.size_bytes,
            state="stored",
            created_by=user_id,
            expires_at=expires,
            size_bytes=stage.size_bytes,
            sha256=stage.sha256,
            stored_at=utc_now(),
        )
    )
    return {
        "url": f"{base.rstrip('/')}/files/{token}?Expires={int(expires.timestamp())}",
        "destinationPath": payload["destinationPath"],
        "sha256": stage.sha256,
        "sizeBytes": stage.size_bytes,
        "executable": False,
    }


def claim_download(db: Session, token: str, expires: str | None) -> tuple[BinaryIO, int, str]:
    gone = ApiError(404, "not_found", "unknown or used download URL")
    if not file_transfers.TOKEN_RE.fullmatch(token) or not (expires or "").isdigit() or len(expires or "") > 12:
        raise gone
    row = db.execute(
        update(FileTransfer)
        .where(
            FileTransfer.token_hash == file_transfers.token_hash(token),
            FileTransfer.kind == "DownloadFile",
            FileTransfer.state == "stored",
            FileTransfer.used_at.is_(None),
            FileTransfer.expires_at > utc_now(),
        )
        .values(used_at=utc_now())
        .returning(FileTransfer.id)
    ).first()
    if row is None:
        raise gone
    transfer = db.get(FileTransfer, row[0])
    db.commit()  # consume before opening bytes, even a failed attempt never restores the URL
    if int(to_utc(transfer.expires_at).timestamp()) != int(expires):
        raise gone
    stage = db.scalar(
        select(StagedFile).where(StagedFile.action_id == transfer.action_id, StagedFile.state == "claimed")
    )
    if stage is None:
        raise gone
    try:
        fh = os.fdopen(os.open(path_of(stage), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK), "rb")
    except OSError:
        raise gone from None
    try:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != stage.size_bytes or info.st_nlink != 1:
            raise gone
        digest = hashlib.file_digest(fh, "sha256").hexdigest()
        if digest != stage.sha256:
            raise gone
        fh.seek(0)
        return fh, stage.size_bytes, digest
    except BaseException:
        fh.close()
        raise
