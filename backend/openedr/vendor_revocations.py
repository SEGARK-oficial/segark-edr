"""Bounded append-only supplier denylist. The compiler loads it once per tenant batch."""

import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import revocation_authz
from openedr.models import VendorKeyRevocation
from openedr.settings import get_settings

MAX_KEYS = 256
logger = logging.getLogger("openedr.vendor_revocations")


def fingerprints(db: Session, tenant_id: uuid.UUID) -> list[str]:
    """Every revocation row of the tenant (count, limit and idempotency of the API)."""
    keys = list(
        db.scalars(
            select(VendorKeyRevocation.fingerprint)
            .where(VendorKeyRevocation.tenant_id == tenant_id)
            .order_by(VendorKeyRevocation.fingerprint)
            .limit(MAX_KEYS + 1)
        )
    )
    if len(keys) > MAX_KEYS:
        raise ValueError("vendor revocations exceed the agent's cumulative limit")
    return keys


def api_public_keys() -> list[str]:
    """The public key of this API's authorization seed (empty without OPENEDR_REVOCATION_AUTHZ_KEY)."""
    seed = get_settings().revocation_authz_secret()
    return [revocation_authz.public_key_hex(seed)] if seed else []


def is_authorized(row: VendorKeyRevocation, public: list[str]) -> bool:
    return revocation_authz.verify(public, row.authz_signature, row.tenant_id, row.fingerprint, row.id, row.created_by)


def authorized_fingerprints(db: Session, tenant_id: uuid.UUID) -> list[str]:
    """What the compiler ships: only revocations carrying a valid API authorization. A row without one
    (from before migration 0029, or written past the API) is left out and reported, so it never freezes the
    tenant's whole policy at the signer, which stays the enforcing gate; the console shows it as not delivered."""
    rows = db.scalars(
        select(VendorKeyRevocation)
        .where(VendorKeyRevocation.tenant_id == tenant_id)
        .order_by(VendorKeyRevocation.fingerprint)
        .limit(MAX_KEYS + 1)
    ).all()
    if len(rows) > MAX_KEYS:
        raise ValueError("vendor revocations exceed the agent's cumulative limit")
    public = api_public_keys()
    keys = [r.fingerprint for r in rows if public and is_authorized(r, public)]
    if len(keys) != len(rows):
        logger.warning(
            "vendor revocations without a valid authorization are not delivered",
            extra={"tenant_id": str(tenant_id), "unauthorized": len(rows) - len(keys)},
        )
    return keys
