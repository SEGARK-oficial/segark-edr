"""Opaque credentials: generated with ``secrets``, stored only as SHA-256 digests."""

import hashlib
import secrets


def hash_credential(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_credential(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"
