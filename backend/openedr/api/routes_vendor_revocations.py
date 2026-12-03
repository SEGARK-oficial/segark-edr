"""Tenant administrators revoke supplier keys with fresh MFA; no un-revoke or root creation API.

Every revocation the API creates carries its Ed25519 authorization (revocation_authz.py): the signer refuses
to deliver a revocation without one, so a row written past this route (SQL injection with the application
role) never reaches the agents."""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from openedr import audit, platform_keys, revocation_authz, vendor_revocations
from openedr.api.routes_maintenance import check_fresh_code, require_mfa_account
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import VendorKeyRevocation
from openedr.policy.compiler import compile_tenant
from openedr.settings import get_settings
from openedr.timeutil import iso

router = APIRouter(prefix="/api/updates/vendor-revocations", tags=["updates"])

# Invisible direction overrides would let a reason read differently in the audit than it was typed.
BIDI_CONTROLS = frozenset("؜‎‏‪‫‬‭‮⁦⁧⁨⁩")


class Revoke(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    reason: str = Field(min_length=8, max_length=512)
    mfa_code: str = Field(pattern=r"^[0-9]{6}$")
    # Explicit operator consent for the two irreversible edge cases (see `revoke`).
    acknowledge: list[Literal["unknown_key", "last_known_root"]] = Field(default_factory=list, max_length=2)

    @field_validator("reason")
    @classmethod
    def valid_reason(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 8 or any(ord(c) < 32 or ord(c) == 127 or c in BIDI_CONTROLS for c in value):
            raise ValueError("reason must contain at least 8 characters and no control or direction characters")
        return value


def known_roots() -> set[str]:
    """Fingerprints of the supplier release keys this platform verifies agent packages with."""
    return {platform_keys.fingerprint(k) for k in get_settings().agent_release_public_keys}


def view(row: VendorKeyRevocation, public: list[str]) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "fingerprint": row.fingerprint,
        "reason": row.reason,
        "created_at": iso(row.created_at),
        "created_by": str(row.created_by),
        # False for a row without a valid authorization of this API's key (from before migration 0029, or
        # written past the API): the compiler leaves it out and the signer refuses it, so it is not delivered.
        "authorized": vendor_revocations.is_authorized(row, public),
    }


@router.get("")
def list_revocations(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = db.scalars(
        select(VendorKeyRevocation)
        .where(VendorKeyRevocation.tenant_id == principal.tenant_id)
        .order_by(VendorKeyRevocation.created_at, VendorKeyRevocation.id)
        .limit(vendor_revocations.MAX_KEYS)
    ).all()
    public = vendor_revocations.api_public_keys()
    return {"items": [view(row, public) for row in rows], "limit": vendor_revocations.MAX_KEYS}


def require_acknowledged(body: Revoke, revoked: set[str]) -> None:
    """409 unless the operator confirmed what this revocation implies (nothing to confirm on a repeat)."""
    if body.fingerprint in revoked:
        return
    roots = known_roots()
    if body.fingerprint not in roots and "unknown_key" not in body.acknowledge:
        raise ApiError(
            409,
            "unknown_key",
            "this fingerprint is not one of the supplier release keys this platform verifies packages with; "
            "confirm (acknowledge unknown_key) only for a root pinned in the agent build, such as a reserve",
        )
    if (
        body.fingerprint in roots
        and roots <= revoked | {body.fingerprint}
        and "last_known_root" not in body.acknowledge
    ):
        raise ApiError(
            409,
            "last_known_root",
            "revoking it leaves no known supplier root: automatic updates stop on the tenant's agents until a new "
            "root reaches them through a trusted channel; confirm (acknowledge last_known_root) to proceed",
        )


@router.post("")
def revoke(
    body: Revoke, request: Request, principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    seed = get_settings().revocation_authz_secret()
    if not seed:
        # Checked before the MFA code is consumed. Without the key no revocation could reach the agents.
        raise ApiError(
            503,
            "revocation_authorization_unavailable",
            "supplier-key revocation needs OPENEDR_REVOCATION_AUTHZ_KEY on the API and its public key on the signer",
        )
    public = [revocation_authz.public_key_hex(seed)]
    # Checked before the MFA code is consumed, so confirming does not cost a second code.
    require_acknowledged(body, set(vendor_revocations.fingerprints(db, principal.tenant_id)))
    require_mfa_account(principal, "vendor key revocation")
    check_fresh_code(db, principal, body.mfa_code, request, "vendor_key.revoke.mfa")
    # Serialize duplicate requests and the cumulative count with the same tenant. No global fleet lock.
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"vendor-revocations:{principal.tenant_id}"},
    )
    keys = vendor_revocations.fingerprints(db, principal.tenant_id)
    # Again under the lock: two concurrent revocations of the last two roots each saw the other still active.
    require_acknowledged(body, set(keys))
    existing = db.scalar(
        select(VendorKeyRevocation).where(
            VendorKeyRevocation.tenant_id == principal.tenant_id, VendorKeyRevocation.fingerprint == body.fingerprint
        )
    )
    if existing is not None:
        # Retry is idempotent; retain the original operator, reason and time. The fresh MFA it consumed is
        # audited too.
        audit.record(
            db,
            action="vendor_key.revoke.repeat",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="vendor_key",
            target_id=body.fingerprint,
            ip=client_ip(request),
            detail={"reason": body.reason, "original_id": str(existing.id)},
        )
        db.commit()
        return {**view(existing, public), "created": False, "policies_queued": 0}
    if len(keys) >= vendor_revocations.MAX_KEYS:
        raise ApiError(409, "revocation_limit", "cumulative supplier-key revocation limit reached")
    row_id = uuid.uuid4()
    row = VendorKeyRevocation(
        id=row_id,
        tenant_id=principal.tenant_id,
        fingerprint=body.fingerprint,
        reason=body.reason,
        created_by=principal.user.id,
        authz_signature=revocation_authz.sign(seed, principal.tenant_id, body.fingerprint, row_id, principal.user.id),
    )
    db.add(row)
    db.flush()
    queued = compile_tenant(db, principal.tenant_id)
    audit.record(
        db,
        action="vendor_key.revoke",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="vendor_key",
        target_id=body.fingerprint,
        ip=client_ip(request),
        detail={"reason": body.reason, "policies_queued": queued, "acknowledged": sorted(body.acknowledge)},
    )
    db.commit()
    return {**view(row, public), "created": True, "policies_queued": queued}
