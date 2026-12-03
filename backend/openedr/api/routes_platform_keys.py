"""Console "Chaves da plataforma" (platform administrators): the signer's public keys and the offline
backup acknowledgement (docs/features/updates.md §6). No private key ever goes through this API."""

from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import audit, platform_keys
from openedr.api.security import Principal, require_platform_admin
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import PlatformKeyAck, User
from openedr.settings import get_settings
from openedr.timeutil import iso

router = APIRouter(prefix="/api/platform/keys", tags=["platform"])


def _ack_view(db: Session, ack: PlatformKeyAck | None) -> dict[str, Any] | None:
    if ack is None:
        return None
    user = db.get(User, ack.acknowledged_by) if ack.acknowledged_by else None
    return {
        "acknowledged_at": iso(ack.acknowledged_at),
        "acknowledged_by": user.username if user else None,
        "key_set": ack.key_set,
    }


def keys_view(db: Session) -> dict[str, Any]:
    inv = platform_keys.inventory(Path(get_settings().keyrings_dir))
    current_set = platform_keys.key_set(inv["keys"]) if inv["keys"] else None
    for_this_set = (
        db.execute(
            select(PlatformKeyAck)
            .where(PlatformKeyAck.key_set == current_set)
            .order_by(PlatformKeyAck.acknowledged_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        if current_set
        else None
    )
    last = db.execute(
        select(PlatformKeyAck).order_by(PlatformKeyAck.acknowledged_at.desc()).limit(1)
    ).scalar_one_or_none()
    return {
        **inv,
        "key_set": current_set,
        "backup_confirmed": for_this_set is not None,
        "acknowledgement": _ack_view(db, for_this_set),
        "last_acknowledgement": _ack_view(db, last),
    }


@router.get("")
def get_keys(_: Principal = Depends(require_platform_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return keys_view(db)


class BackupAck(BaseModel):
    # Both statements must be confirmed explicitly.
    env_offline: Literal[True]
    dr_backup: Literal[True]


@router.post("/backup-ack", status_code=201)
def acknowledge_backup(
    body: BackupAck,
    request: Request,
    principal: Principal = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Record that the signer keys of ``deploy/.env`` (and the reserve seeds) and the DR backup are stored
    offline, for the CURRENT set of key fingerprints. Audited (``platform_keys.backup_ack``)."""
    inv = platform_keys.inventory(Path(get_settings().keyrings_dir))
    if not inv["keys"]:
        raise ApiError(409, "not_ready", "the signer's public keys are not exported (openedr-signer export-keyrings)")
    current_set = platform_keys.key_set(inv["keys"])
    summary = [
        {"purpose": k["purpose"], "role": k["role"], "key_id": k["key_id"], "fingerprint": k["fingerprint"]}
        for k in inv["keys"]
    ]
    ack = PlatformKeyAck(key_set=current_set, keys=summary, acknowledged_by=principal.user.id)
    db.add(ack)
    db.flush()
    audit.record(
        db,
        action="platform_keys.backup_ack",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="platform_key_ack",
        target_id=str(ack.id),
        ip=client_ip(request),
        detail={"key_set": current_set, "keys": summary, "env_offline": body.env_offline, "dr_backup": body.dr_backup},
    )
    db.commit()
    return keys_view(db)
