"""Signed authorization of supplier-key revocations (review finding on #18).

A revocation is irreversible on the agents (they union it into their own trust store) and the database role
of the application may INSERT into ``vendor_key_revocation``: a SQL injection alone could revoke every
supplier root of a tenant's fleet, past MFA and the audit trail (whose hash chain has no secret). The API
therefore signs each revocation it creates, after the role, fresh-MFA and audit checks, with an Ed25519 key
that lives only in its environment (``OPENEDR_REVOCATION_AUTHZ_KEY``, never in the database). The signer
holds only the public keys (``OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS``) and refuses to sign a policy
whose ``vendor_revocations`` chunk names a fingerprint without a valid authorization for that device's
tenant: such a manifest fails visibly instead of reaching the agents.

The signed message binds the tenant, the fingerprint, the row id and the requesting user; the signer
(``signer/src/policy.rs``, ``revocation_authz_message``) builds the same bytes.
"""

from __future__ import annotations

import re
import uuid
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b"openedr-vendor-revocation-authz-v1\n"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")


def message(tenant_id: uuid.UUID, fingerprint: str, row_id: uuid.UUID, created_by: uuid.UUID) -> bytes:
    if not HEX64.match(fingerprint):
        raise ValueError("fingerprint must be 64 lowercase hex characters")
    return DOMAIN + f"{tenant_id}\n{fingerprint}\n{row_id}\n{created_by}\n".encode()


@lru_cache(maxsize=4)
def _private(seed_hex: str) -> Ed25519PrivateKey:
    if not HEX64.match(seed_hex):
        raise ValueError("OPENEDR_REVOCATION_AUTHZ_KEY: an Ed25519 seed of 64 lowercase hex characters")
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))


def check_key(seed_hex: str) -> str:
    """The seed, validated (settings)."""
    _private(seed_hex)
    return seed_hex


def check_public_key(public_hex: str) -> str:
    """A public key given to the CLI (rotation), validated: 64 lowercase hex characters of an Ed25519 key."""
    if not HEX64.match(public_hex):
        raise ValueError("an Ed25519 public key of 64 lowercase hex characters")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    return public_hex


def public_key_hex(seed_hex: str) -> str:
    raw = _private(seed_hex).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


def sign(seed_hex: str, tenant_id: uuid.UUID, fingerprint: str, row_id: uuid.UUID, created_by: uuid.UUID) -> str:
    """Hex Ed25519 signature (128 characters) stored in ``vendor_key_revocation.authz_signature``."""
    return _private(seed_hex).sign(message(tenant_id, fingerprint, row_id, created_by)).hex()


def verify(
    public_keys_hex: list[str],
    authorization: str | None,
    tenant_id: uuid.UUID,
    fingerprint: str,
    row_id: uuid.UUID,
    created_by: uuid.UUID,
) -> bool:
    if not authorization or not HEX128.match(authorization):
        return False
    data = message(tenant_id, fingerprint, row_id, created_by)
    for key in public_keys_hex:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(authorization), data)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def generate() -> tuple[str, str]:
    """(seed hex for the API, public key hex for the signer) — ``openedr gen-secrets``."""
    seed = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return seed.hex(), public_key_hex(seed.hex())
