"""The installation's own identity and the documents it signs (docs/licensing-contract-v2.md §3 and §6).

The platform generates, ONCE, an ``install_id`` (UUID v4) and an Ed25519 key pair. The public half and its fingerprint
are shown and sent in the offline request; the private half stays here:

* sealed with AES-256-GCM, the key derived from ``OPENEDR_MFA_KEY`` (the platform's at-rest secret, the same one the
  TOTP secrets use; a distinct derivation label keeps the two uses apart) and the ``install_id`` as associated data;
* stored in ``platform_license.install_key_sealed``; never returned by an API, never logged, never in an exception text.

Rebinding after a disaster recovery is a new request from the restored (or a new) installation plus a reissue; the old
license then reads ``bound_elsewhere`` and opens no new seats (``openedr/seats.py``), the enrolled fleet untouched.

Everything signed here is JSON canonicalised as the contract says (an RFC 8785 subset: objects with sorted keys, no
insignificant whitespace, UTF-8, only strings, integers, booleans, null and lists). Nothing in this module touches the
network: delivery, if enabled, is handled only by license_sync.
"""

import base64
import hashlib
import json
import logging
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session

from openedr import __version__
from openedr.models import PlatformLicense
from openedr.settings import Settings, get_settings
from openedr.timeutil import to_utc, utc_now

logger = logging.getLogger("openedr.install_identity")

KEY_LABEL = b"openedr/install-key/v1\0"
REQUEST_KIND = "segark-edr-request"
USAGE_KIND = "segark-edr-usage"
DOC_VERSION = 1


class IdentityError(RuntimeError):
    """The identity cannot be created or used (secret storage not configured, sealed key unreadable). The message
    never carries key material."""


# -------------------------------------------------------------------------------------------- encoding


def b64u(raw: bytes) -> str:
    """base64url without padding (the contract's encoding for keys, nonces, signatures and fingerprints)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_decode(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise ValueError("not base64url")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as exc:
        raise ValueError("not base64url") from exc


def _check_canonical(value: Any) -> None:
    if value is None or isinstance(value, str | bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, list):
        for item in value:
            _check_canonical(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("canonical JSON: object keys must be strings")
            _check_canonical(item)
        return
    raise ValueError(f"canonical JSON: {type(value).__name__} is not allowed (strings, integers, booleans, null)")


def canonical_json(value: Any) -> bytes:
    """The contract's canonical JSON: keys sorted, no whitespace, UTF-8 (not ``\\u``-escaped), no floats."""
    _check_canonical(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def key_fingerprint(public_raw: bytes) -> str:
    """``inst_key``: base64url (no padding) of SHA-256 of the 32 raw bytes of the Ed25519 public key."""
    if len(public_raw) != 32:
        raise ValueError("an Ed25519 public key has 32 bytes")
    return b64u(hashlib.sha256(public_raw).digest())


def public_raw(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def rfc3339(value: datetime) -> str:
    """UTC, whole seconds, ``Z``: the timestamp form of every document in the contract."""
    return to_utc(value).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------ signing


def sign_document(key: Ed25519PrivateKey, payload: dict[str, Any]) -> dict[str, Any]:
    """``{"payload": ..., "sig": b64url(Ed25519(canonical(payload)))}`` (contract §3)."""
    return {"payload": payload, "sig": b64u(key.sign(canonical_json(payload)))}


def verify_document(doc: Any, public_b64: str) -> dict[str, Any] | None:
    """The payload of a signed document when ``sig`` verifies with the public key, else None."""
    if not isinstance(doc, dict) or not isinstance(doc.get("payload"), dict) or not isinstance(doc.get("sig"), str):
        return None
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64u_decode(public_b64))
        pub.verify(b64u_decode(doc["sig"]), canonical_json(doc["payload"]))
    except (InvalidSignature, ValueError):
        return None
    payload: dict[str, Any] = doc["payload"]
    return payload


# ---------------------------------------------------------------------------------------- the secret


def _seal_key(settings: Settings) -> bytes:
    try:
        raw = settings.require_mfa_key()
    except ValueError as exc:
        raise IdentityError(
            "the platform secret storage is not configured: set OPENEDR_MFA_KEY (deploy/.env, `openedr gen-secrets`)"
        ) from exc
    return hashlib.sha256(KEY_LABEL + raw.encode()).digest()


def seal(private_raw: bytes, install_id: uuid.UUID, settings: Settings | None = None) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(_seal_key(settings or get_settings())).encrypt(nonce, private_raw, install_id.bytes)


def unseal(blob: bytes, install_id: uuid.UUID, settings: Settings | None = None) -> Ed25519PrivateKey:
    try:
        raw = AESGCM(_seal_key(settings or get_settings())).decrypt(blob[:12], blob[12:], install_id.bytes)
        return Ed25519PrivateKey.from_private_bytes(raw)
    except (ValueError, InvalidTag) as exc:
        raise IdentityError("the installation key cannot be unsealed (OPENEDR_MFA_KEY changed?)") from exc


@dataclass(frozen=True)
class Identity:
    """The PUBLIC side of the installation identity."""

    install_id: uuid.UUID
    pubkey: str  # b64url of the 32 raw bytes
    fingerprint: str  # ``inst_key``
    created_at: datetime

    def view(self) -> dict[str, Any]:
        return {
            "install_id": str(self.install_id),
            "install_pubkey": self.pubkey,
            "fingerprint": self.fingerprint,
            "created_at": rfc3339(self.created_at),
        }


def _public(row: PlatformLicense | None) -> Identity | None:
    if row is None or row.install_id is None or not row.install_pubkey or row.install_key_sealed is None:
        return None
    return Identity(
        install_id=row.install_id,
        pubkey=row.install_pubkey,
        fingerprint=key_fingerprint(b64u_decode(row.install_pubkey)),
        created_at=row.install_created_at or utc_now(),
    )


def current_row(row: PlatformLicense | None) -> Identity | None:
    return _public(row)


def current(db: Session) -> Identity | None:
    """The identity if it exists (no side effect)."""
    return _public(db.get(PlatformLicense, 1))


def ensure(db: Session, settings: Settings | None = None) -> Identity:
    """Generate the identity once (installation lock held, so two replicas never make two); return it. The caller
    commits. Raises :class:`IdentityError` when the secret storage is not configured (nothing is written then)."""
    from openedr import seats

    settings = settings or get_settings()
    existing = current(db)
    if existing is not None:
        return existing
    _seal_key(settings)  # fail before taking the lock when secret storage is missing
    row = seats.lock_installation(db)
    found = _public(row)
    if found is not None:
        return found
    key = Ed25519PrivateKey.generate()
    install_id = uuid.uuid4()
    raw_private = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    row.install_id = install_id
    row.install_pubkey = b64u(public_raw(key))
    row.install_key_sealed = seal(raw_private, install_id, settings)
    row.install_created_at = utc_now()
    row.updated_at = utc_now()
    db.flush()
    created = _public(row)
    if created is None:
        raise IdentityError("the identity could not be stored")
    return created


def signing_key(db: Session, settings: Settings | None = None) -> Ed25519PrivateKey:
    row = db.get(PlatformLicense, 1)
    if row is None or row.install_id is None or row.install_key_sealed is None:
        raise IdentityError("the installation has no identity yet")
    return unseal(row.install_key_sealed, row.install_id, settings)


# -------------------------------------------------------------------------------------- the request


def build_request(db: Session, *, now: datetime | None = None, settings: Settings | None = None) -> dict[str, Any]:
    """The signed offline request (contract §3): no hostname, IP, user, e-mail or EDR event. The caller commits."""
    from openedr import licensing, seats

    now = now or utc_now()
    ident = ensure(db, settings)
    row = db.get(PlatformLicense, 1)
    jti = licensing.current_jti(row)
    payload: dict[str, Any] = {
        "v": DOC_VERSION,
        "kind": REQUEST_KIND,
        "install_id": str(ident.install_id),
        "install_pubkey": ident.pubkey,
        "created_at": rfc3339(now),
        "nonce": b64u(secrets.token_bytes(16)),
        "platform_version": __version__,
        "current_license_jti": jti,
        "seats_in_use": seats.used_seats(db),
    }
    return sign_document(signing_key(db, settings), payload)
