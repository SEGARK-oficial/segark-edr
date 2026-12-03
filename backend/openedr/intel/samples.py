"""Levels 2 and 3: which files may go to the intel as samples (contract K7).

Only a file ALREADY on the platform is ever sent: one an operator collected (``UploadFile``) or uploaded
from the agent's quarantine (``UploadSafestoreFile``), stored, and verified (the agent's SHA-256 equals the
one the gateway computed). This module never asks an agent for anything; the automatic collection of SEGARK Labs
phase 1 (``collect``, contract C2, off by default) queues those same actions with ``purpose: "sample"``, and the file
they bring is picked here like any other, under the same binding to the alert.

Automatic (level 2): the file's hash is in an antimalware alert of the tenant that is not a false positive
and has no active allow entry. Manual (level 3): the analyst's ``intel_submission``. In both, the file must have
been collected FROM THE ALERT'S DEVICE and AFTER the platform raised the alert (security review M5, 05/11/2026):
the hash in an alert is what the agent says, so without that binding an agent could name the hash of any file an
operator collected elsewhere in the tenant (from another host, for a forensic case) and have it sent. Both: at most
``OPENEDR_INTEL_MAX_SAMPLE_BYTES`` (32 MiB) and a sendable type by content (``filetype.classify``: ELF, sh,
py, php, jar; never documents). Each hash goes once per tenant.
"""

import hashlib
import uuid

from sqlalchemy import and_, exists, select
from sqlalchemy.orm import Session

from openedr.file_transfers import stored_path
from openedr.intel.filetype import classify
from openedr.models import Alert, FileTransfer, HashListEntry, IntelExport

SAMPLE_KINDS = ("UploadFile", "UploadSafestoreFile")
MAX_PER_CYCLE = 20


def _usable():  # type: ignore[no-untyped-def]
    return and_(
        FileTransfer.kind.in_(SAMPLE_KINDS),
        FileTransfer.state == "stored",
        FileTransfer.sha256.is_not(None),
        FileTransfer.agent_sha256 == FileTransfer.sha256,
    )


SKIP_PREFIX = "skip:"


def _already_exported(tenant_id: uuid.UUID):  # type: ignore[no-untyped-def]
    """Sent, queued, or looked at and skipped (not sendable): never picked again. Rows discarded by a
    revocation or a lower level do not count, so a new consent may send the file again."""
    return exists().where(
        IntelExport.tenant_id == tenant_id,
        IntelExport.kind == "sample",
        IntelExport.sample_sha256 == FileTransfer.sha256,
        (IntelExport.state != "discarded") | IntelExport.error.startswith(SKIP_PREFIX),
    )


def automatic_candidates(db: Session, tenant_id: uuid.UUID, max_bytes: int) -> list[FileTransfer]:
    sha = Alert.summary["sha256"].astext
    # A Core exists() is not an ORM statement: it filters deleted alerts itself (openedr.models).
    detected = exists().where(
        Alert.tenant_id == tenant_id,
        Alert.deleted_at.is_(None),
        Alert.source.in_(("detection", "av")),
        sha == FileTransfer.sha256,
        Alert.status != "false_positive",
        Alert.device_id == FileTransfer.device_id,
        FileTransfer.created_at >= Alert.created_at,
    )
    allowed = exists().where(
        HashListEntry.tenant_id == tenant_id,
        HashListEntry.sha256 == FileTransfer.sha256,
        HashListEntry.list == "allow",
        HashListEntry.state == "active",
    )
    return list(
        db.execute(
            select(FileTransfer)
            .where(
                FileTransfer.tenant_id == tenant_id,
                _usable(),
                FileTransfer.size_bytes <= max_bytes,
                detected,
                ~allowed,
                ~_already_exported(tenant_id),
            )
            .order_by(FileTransfer.stored_at.desc())
            .limit(MAX_PER_CYCLE)
        ).scalars()
    )


def transfer_for(db: Session, alert: Alert, sha256: str, max_bytes: int) -> FileTransfer | None:
    """The newest usable stored copy of this hash collected from the alert's device after the alert (level 3)."""
    return db.execute(
        select(FileTransfer)
        .where(
            FileTransfer.tenant_id == alert.tenant_id,
            FileTransfer.device_id == alert.device_id,
            FileTransfer.created_at >= alert.created_at,
            FileTransfer.sha256 == sha256,
            _usable(),
            FileTransfer.size_bytes <= max_bytes,
        )
        .order_by(FileTransfer.stored_at.desc())
        .limit(1)
    ).scalar_one_or_none()


def read(transfer: FileTransfer, max_bytes: int) -> tuple[bytes, str] | None:
    """The file's bytes and type, or None when it is gone, changed on disk, too big or not sendable."""
    path = stored_path(transfer)
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != transfer.sha256:
        return None
    kind = classify(data)
    return (data, kind) if kind else None
