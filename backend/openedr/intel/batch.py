"""Signed batches for the intel (contract K7 v1).

The payload is canonical JSON (sorted keys, no spaces), signed with the installation's Ed25519 key
(``OPENEDR_INTEL_SIGNING_KEY``). The envelope is ``{"payload": b64, "signature": b64, "public_key": hex}``;
the intel verifies the exact payload bytes and pins the public key per (license, tenant pseudonym) on the
first batch. A retry resends the stored bytes, so the intel sees the same ``batch_id`` and digest.
"""

import base64
import json
import time
import uuid
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from openedr.timeutil import to_utc


def private_key(seed_hex: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))


def public_key_hex(seed_hex: str) -> str:
    return (
        private_key(seed_hex)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )


def consent_block(level: int, terms_version: str, accepted_at: Any) -> dict[str, Any]:
    return {"level": level, "terms_version": terms_version, "accepted_at": int(to_utc(accepted_at).timestamp())}


def build_payload(
    *,
    batch_id: uuid.UUID,
    tenant: str,
    consent: dict[str, Any],
    kind: str,
    records: list[dict[str, Any]] | None = None,
    sample: dict[str, Any] | None = None,
    created_at: int | None = None,
) -> bytes:
    doc: dict[str, Any] = {
        "v": 1,
        "batch_id": str(batch_id),
        "created_at": created_at if created_at is not None else int(time.time()),
        "tenant": tenant,
        "consent": consent,
        "kind": kind,
    }
    if kind == "metadata":
        doc["records"] = records or []
    else:
        doc["sample"] = sample
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(seed_hex: str, payload: bytes) -> str:
    return base64.b64encode(private_key(seed_hex).sign(payload)).decode()


def envelope(payload: bytes, signature_b64: str, public_hex: str) -> dict[str, str]:
    return {"payload": base64.b64encode(payload).decode(), "signature": signature_b64, "public_key": public_hex}
