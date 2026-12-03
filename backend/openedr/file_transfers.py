"""Files the agents send for response actions (agent contract ``docs/contratos/resposta-remota.md`` §1, §3.1).

The deploy has no object store, so the gateway itself is the pre-signed endpoint:

* creating an ``UploadFile``/``UploadFolder``/``UploadSafestoreFile``/``CollectDiagnostics`` action mints a
  single-use token (256 bits; only its SHA-256 is stored) and puts ``https://<gateway>/files/<token>?Expires=<epoch>``
  into the signed payload (validity ``file_transfer_ttl_s`` <= 900 s, the agent checks it before opening anything);
* the agent ``PUT``s the body there (no other credential: the URL is it). The first request claims the token,
  whatever happens next; the body is streamed to the collected-files volume with a size ceiling and hashed;
* the agent's ``action_result`` reports the SHA-256 it sent: ``verified`` when both agree;
* the console lists the files and downloads them through the API (responder, audited).

The URL is a credential: ``actions.SECRET_FIELDS`` redacts it from every API view.
"""

import hashlib
import json
import os
import re
import secrets
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from openedr.http import ApiError
from openedr.models import Action, FileTransfer
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")  # secrets.token_urlsafe(32)
# Where the agent reports the SHA-256 of what it sent (action_runtime.rs result ``data``).
AGENT_SHA_FIELD = {
    "UploadFile": "sha256",
    "UploadFolder": "archiveSha256",
    "UploadSafestoreFile": "sha256",
    "CollectDiagnostics": "sha256",
}
SUFFIX = {"UploadFolder": ".tar.gz", "CollectDiagnostics": ".tar.gz"}


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def storage_root() -> Path:
    return Path(get_settings().collected_files_dir)


def stored_path(transfer: FileTransfer) -> Path:
    return storage_root() / str(transfer.tenant_id) / f"{transfer.id}.bin"


def label_of(kind: str, payload: dict[str, Any]) -> str:
    if kind == "UploadFile":
        return str(payload.get("sourcePath", ""))
    if kind == "UploadFolder":
        return str(payload.get("folderPath", ""))
    if kind == "UploadSafestoreFile":
        return f"safestore:{payload.get('guid', '')}"
    return "diagnostics"


def mint_upload(db: Session, action: Action, payload: dict[str, Any], created_by: uuid.UUID | None) -> dict[str, Any]:
    """Record the transfer of ``action`` (already flushed) and return its payload with ``url`` and the size
    ceiling the platform accepts (``maxSizeBytes`` never above ``collected_file_max_bytes``)."""
    s = get_settings()
    if not s.public_gateway_url:
        raise ApiError(
            503, "storage_unavailable", "file collection needs OPENEDR_PUBLIC_GATEWAY_URL (the agent-facing URL)"
        )
    ceiling = s.collected_file_max_bytes
    requested = payload.get("maxSizeBytes")
    max_bytes = min(requested, ceiling) if isinstance(requested, int) else ceiling
    token = secrets.token_urlsafe(32)
    now = utc_now()
    expires = now + timedelta(seconds=s.file_transfer_ttl_s)
    db.add(
        FileTransfer(
            tenant_id=action.tenant_id,
            device_id=action.device_id,
            action_id=action.id,
            kind=action.kind,
            label=label_of(action.kind, payload)[:4096],
            token_hash=token_hash(token),
            max_bytes=max_bytes,
            state="pending",
            created_at=now,
            created_by=created_by,
            expires_at=expires,
        )
    )
    base = s.public_gateway_url.rstrip("/")
    return {**payload, "url": f"{base}/files/{token}?Expires={int(expires.timestamp())}", "maxSizeBytes": max_bytes}


def claim(db: Session, token: str, expires_param: str | None) -> FileTransfer:
    """The first PUT with ``token`` claims it (single use, even if the body later fails). 404 for anything
    unknown, used, expired or with another ``Expires`` (never says which)."""
    gone = ApiError(404, "not_found", "unknown or used upload URL")
    if not TOKEN_RE.match(token) or not (expires_param or "").isdigit() or len(expires_param or "") > 12:
        raise gone
    now = utc_now()
    row = db.execute(
        update(FileTransfer)
        .where(
            FileTransfer.token_hash == token_hash(token),
            FileTransfer.used_at.is_(None),
            FileTransfer.state == "pending",
            FileTransfer.expires_at > now,
        )
        .values(used_at=now)
        .returning(FileTransfer.id)
    ).first()
    if row is None:
        raise gone
    transfer = db.get(FileTransfer, row[0])
    if transfer is None or int(to_utc(transfer.expires_at).timestamp()) != int(expires_param or "0"):
        if transfer is not None:
            transfer.state, transfer.failure = "failed", "Expires parameter does not match"
        db.commit()
        raise gone
    db.commit()
    return transfer


def finish(db: Session, transfer_id: uuid.UUID, *, size: int | None, sha256: str | None, failure: str | None) -> None:
    transfer = db.get(FileTransfer, transfer_id)
    if transfer is None:
        return
    if failure is None:
        transfer.state, transfer.size_bytes, transfer.sha256, transfer.stored_at = "stored", size, sha256, utc_now()
    else:
        transfer.state, transfer.failure = "failed", failure[:512]
    db.commit()


def write_part(transfer: FileTransfer) -> tuple[Path, Path]:
    """Temporary and final paths of ``transfer`` (the tenant directory is created 0700)."""
    final = stored_path(transfer)
    final.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return final.with_suffix(f".part-{secrets.token_hex(4)}"), final


def commit_file(tmp: Path, final: Path) -> None:
    fd = os.open(tmp, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, final)


def record_agent_result(db: Session, action: Action, data: str) -> None:
    """The SHA-256 the agent says it sent, from the ``action_result`` row's ``data``."""
    field = AGENT_SHA_FIELD.get(action.kind)
    if field is None:
        return
    transfer = db.execute(select(FileTransfer).where(FileTransfer.action_id == action.id)).scalar_one_or_none()
    if transfer is None:
        return
    try:
        parsed = json.loads(data or "{}")
    except ValueError:
        return
    sha = parsed.get(field) if isinstance(parsed, dict) else None
    if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):
        transfer.agent_sha256 = sha


def state_of(t: FileTransfer) -> str:
    if t.state == "pending" and to_utc(t.expires_at) <= utc_now():
        return "expired"
    return t.state


def view(t: FileTransfer) -> dict[str, Any]:
    return {
        "id": str(t.id),
        "device_id": str(t.device_id),
        "action_id": str(t.action_id),
        "kind": t.kind,
        "label": t.label,
        "state": state_of(t),
        "created_at": iso(t.created_at),
        "expires_at": iso(t.expires_at),
        "stored_at": iso(t.stored_at),
        "size_bytes": t.size_bytes,
        "max_bytes": t.max_bytes,
        "sha256": t.sha256,
        "agent_sha256": t.agent_sha256,
        # the agent's hash is of what it sent; the platform's of what it stored
        "verified": t.sha256 is not None and t.sha256 == t.agent_sha256,
        "failure": t.failure,
        "filename": f"{t.kind}-{t.id}{SUFFIX.get(t.kind, '.bin')}",
    }
