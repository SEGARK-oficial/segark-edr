"""Console multi-factor authentication: TOTP (RFC 6238) and single-use recovery codes.

* The TOTP secret is stored encrypted (AES-256-GCM, key ``OPENEDR_MFA_KEY``, the user id as
  associated data), never in clear and never returned after activation.
* A code is accepted for the current 30-second step and one step either side, and never twice:
  the last accepted step is stored, so a code seen by someone else cannot be replayed.
* Recovery codes are random (80 bits), shown once, stored as SHA-256 digests and consumed on use.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from openedr.settings import get_settings

PERIOD = 30
DIGITS = 6
WINDOW = 1
RECOVERY_CODES = 10
# Label the authenticator app shows. Only the label: existing secrets keep working.
ISSUER = "SEGARK EDR"


def new_secret() -> bytes:
    return secrets.token_bytes(20)  # 160 bits, the RFC 4226 recommendation


def b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def totp(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**DIGITS).zfill(DIGITS)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // PERIOD)


def verify(secret: bytes, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """The step the code belongs to, or None (wrong, outside the window, or already used)."""
    code = code.strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    step = current_step(now)
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if last_step is not None and candidate <= last_step:
            continue
        if hmac.compare_digest(totp(secret, candidate), code):
            return candidate
    return None


def otpauth_uri(secret: bytes, account: str) -> str:
    label = urllib.parse.quote(f"{ISSUER}:{account}")
    query = urllib.parse.urlencode(
        {"secret": b32(secret), "issuer": ISSUER, "algorithm": "SHA1", "digits": DIGITS, "period": PERIOD}
    )
    return f"otpauth://totp/{label}?{query}"


def _key() -> bytes:
    raw = get_settings().require_mfa_key()
    return hashlib.sha256(raw.encode()).digest()  # any accepted secret string -> 256-bit key


def seal(secret: bytes, user_id: uuid.UUID) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(_key()).encrypt(nonce, secret, user_id.bytes)


def unseal(blob: bytes, user_id: uuid.UUID) -> bytes:
    return AESGCM(_key()).decrypt(blob[:12], blob[12:], user_id.bytes)


def new_recovery_codes() -> tuple[list[str], list[str]]:
    """(codes to show once, digests to store)."""
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = base64.b32encode(secrets.token_bytes(10)).decode().lower()
        codes.append(f"{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}")
    return codes, [_digest(c) for c in codes]


def _digest(code: str) -> str:
    return hashlib.sha256(code.strip().lower().replace(" ", "").encode()).hexdigest()


def consume_recovery_code(stored: list[str], code: str) -> list[str] | None:
    """The remaining digests if ``code`` is one of them, else None."""
    d = _digest(code)
    for i, known in enumerate(stored):
        if hmac.compare_digest(known, d):
            return stored[:i] + stored[i + 1 :]
    return None
