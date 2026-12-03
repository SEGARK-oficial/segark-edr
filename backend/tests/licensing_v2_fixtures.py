"""Deterministic cross-repo fixtures of docs/licensing-contract-v2.md (the billing-plane mirrors them).

Every key here is a TEST key: its seed is the SHA-256 of a public ASCII label, so anybody can regenerate it and none of
it protects anything. Ed25519 and PyJWT's EdDSA are deterministic, so the same inputs always give the same bytes:
``python -m tests.licensing_v2_fixtures`` rewrites ``tests/fixtures/licensing_v2/`` and
``tests/test_licensing_v2.py::test_committed_fixtures_are_what_the_generator_produces`` fails if the committed files
are stale. The "reference now" is fixed (2026-11-11T12:00:00Z), so these documents are valid in tests that pass
``now`` and expire in 2027.
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from openedr import install_identity as ident

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "licensing_v2"
REFERENCE_NOW = datetime(2026, 11, 11, 12, 0, 0, tzinfo=UTC)
INSTALL_ID = "2f6c0b1e-8f5a-4c3e-9a57-0d1c2b3a4f5e"
LICENSE_KID = "segark-test-license"
MAINTENANCE_KID = "segark-maint-test"
SUBJECT = "cus_test_0001"
LICENSE_JTI = "lic-test-0001"
MAINTENANCE_JTI = "mnt-test-0001"
NONCE_RAW = bytes(range(16))


def test_key(label: str) -> Ed25519PrivateKey:
    """Ed25519 key whose 32-byte seed is SHA-256 of the ASCII ``label``."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def seed_hex(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def pem(key: Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


LABELS = {
    "license": "segark-edr-test-license-key",
    "maintenance": "segark-edr-test-maintenance-key",
    "installation": "segark-edr-test-installation-key",
}


def keys() -> dict[str, Ed25519PrivateKey]:
    return {name: test_key(label) for name, label in LABELS.items()}


def ts(value: datetime) -> int:
    return int(value.timestamp())


def license_claims(fingerprint: str, /, **overrides: Any) -> dict[str, Any]:
    now = REFERENCE_NOW
    claims: dict[str, Any] = {
        "ver": 2,
        "iss": "segark-billing",
        "aud": "segark-edr",
        "product": "edr",
        "sub": SUBJECT,
        "jti": LICENSE_JTI,
        "iat": ts(now),
        "nbf": ts(now),
        "exp": ts(now + timedelta(days=365)),
        "plan": "edr_paid",
        "features": ["linux_agent", "av_content"],
        "seats": 120,
        "grace_days": 30,
        "rev": 3,
        "inst": INSTALL_ID,
        "inst_key": fingerprint,
    }
    claims.update(overrides)
    for key in [k for k, v in claims.items() if v is None]:
        del claims[key]
    return claims


def maintenance_claims(fingerprint: str, /, **overrides: Any) -> dict[str, Any]:
    now = REFERENCE_NOW
    claims: dict[str, Any] = {
        "ver": 1,
        "iss": "segark-billing",
        "aud": "segark-dist",
        "sub": SUBJECT,
        "inst": INSTALL_ID,
        "inst_key": fingerprint,
        "jti": MAINTENANCE_JTI,
        "iat": ts(now),
        "exp": ts(now + timedelta(days=365 + 180)),
        "scope": ["agent-stable", "content-stable"],
        "published_until": "2027-11-11T12:00:00Z",
    }
    claims.update(overrides)
    for key in [k for k, v in claims.items() if v is None]:
        del claims[key]
    return claims


def sign_license(key: Ed25519PrivateKey, claims: dict[str, Any], kid: str = LICENSE_KID) -> str:
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"kid": kid, "typ": "segark-license+jwt"})


def sign_maintenance(key: Ed25519PrivateKey, claims: dict[str, Any], kid: str = MAINTENANCE_KID) -> str:
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"kid": kid, "typ": "segark-maintenance+jwt"})


def request_payload(inst_pub_b64: str) -> dict[str, Any]:
    return {
        "v": 1,
        "kind": "segark-edr-request",
        "install_id": INSTALL_ID,
        "install_pubkey": inst_pub_b64,
        "created_at": "2026-11-11T12:00:00Z",
        "nonce": ident.b64u(NONCE_RAW),
        "platform_version": "0.2.0",
        "current_license_jti": None,
        "seats_in_use": 42,
    }


def usage_payload() -> dict[str, Any]:
    return {
        "v": 1,
        "kind": "segark-edr-usage",
        "install_id": INSTALL_ID,
        "license_jti": LICENSE_JTI,
        "seq": 1,
        "period_start": "2026-11-11T12:00:00Z",
        "period_end": "2026-12-11T12:00:00Z",
        "seats_start": 40,
        "seats_end": 42,
        "peak_concurrent": 45,
        "admissions": 7,
        "retirements": 5,
        "refusals": 0,
        "gaps": [{"from": "2026-11-20T00:00:00Z", "to": "2026-11-21T00:00:00Z", "reason": "restore"}],
    }


def build() -> dict[str, str]:
    """The fixture files: name -> text."""
    k = keys()
    inst_raw = ident.public_raw(k["installation"])
    inst_pub = ident.b64u(inst_raw)
    inst_key = ident.key_fingerprint(inst_raw)
    license_jws = sign_license(k["license"], license_claims(inst_key))
    maintenance_jws = sign_maintenance(k["maintenance"], maintenance_claims(inst_key))
    request = ident.sign_document(k["installation"], request_payload(inst_pub))
    usage = ident.sign_document(k["installation"], usage_payload())
    bundle = {
        "v": 1,
        "kind": "segark-edr-bundle",
        "install_id": INSTALL_ID,
        "issued_at": "2026-11-11T12:00:00Z",
        "license": license_jws,
        "maintenance": maintenance_jws,
        "keys": {MAINTENANCE_KID: pem(k["maintenance"])},
    }
    material = {
        "note": "TEST KEYS ONLY: each seed is the SHA-256 of the public label next to it. Protects nothing.",
        "reference_now": "2026-11-11T12:00:00Z",
        "install_id": INSTALL_ID,
        "license_key": {"kid": LICENSE_KID, "label": LABELS["license"], "seed_hex": seed_hex(LABELS["license"])}
        | {"public_pem": pem(k["license"])},
        "maintenance_key": {
            "kid": MAINTENANCE_KID,
            "label": LABELS["maintenance"],
            "seed_hex": seed_hex(LABELS["maintenance"]),
            "public_pem": pem(k["maintenance"]),
        },
        "installation_key": {
            "label": LABELS["installation"],
            "seed_hex": seed_hex(LABELS["installation"]),
            "public_b64u": inst_pub,
            "inst_key": inst_key,
        },
    }

    def dump(value: Any) -> str:
        return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    return {
        "keys.json": dump(material),
        "request.json": dump(request),
        "license-v2.jwt": license_jws + "\n",
        "maintenance.jwt": maintenance_jws + "\n",
        "bundle.json": dump(bundle),
        "usage.json": dump(usage),
    }


def write(directory: Path = FIXTURE_DIR) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in build().items():
        (directory / name).write_text(text)


if __name__ == "__main__":
    write()
    print(f"written to {FIXTURE_DIR}")
