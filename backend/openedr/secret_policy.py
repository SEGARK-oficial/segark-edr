"""Secret hygiene: refuse placeholders and weak values, generate strong ones.

The previous platform shipped with ``SECRET_KEY`` equal to the public ``.env.example``
placeholder and code fallbacks such as ``supersecretkey_change_me_in_prod``. Every secret the
backend reads now goes through :func:`check_secret`, and the process refuses to start when a
secret is missing, short, low-entropy or matches a known placeholder.
"""

import secrets
import string
from urllib.parse import urlsplit

# Substrings that only appear in example or default values. Matching is case-insensitive.
PLACEHOLDER_MARKERS = (
    "change_me",
    "changeme",
    "change-me",
    "replace_me",
    "replace-me",
    "example",
    "placeholder",
    "supersecret",
    "your_",
    "your-",
    "xdrpassword",
    "openedr123",
    "password",
    "default",
    "secretkey",
    "dummy",
    "insecure",
    "todo",
)

WEAK_EXACT = {"admin", "root", "postgres", "openedr", "secret", "test", "123456", "letmein"}

# Values published in documentation or in the previous code base. They look random but are public.
KNOWN_PUBLIC_SECRETS = {
    # FastAPI security tutorial key, used as the console fallback in xdr-ui/backend/auth_router.py
    "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7",
}


class WeakSecretError(ValueError):
    pass


def check_secret(name: str, value: str | None, *, min_length: int = 32) -> str:
    """Return ``value`` when it is acceptable, else raise :class:`WeakSecretError`.

    The error message never contains the value itself.
    """
    if value is None or value == "":
        raise WeakSecretError(f"{name} is required and must be set (see deploy/.env.example)")
    lowered = value.lower()
    if lowered in KNOWN_PUBLIC_SECRETS:
        raise WeakSecretError(f"{name} is a publicly known value")
    if lowered in WEAK_EXACT:
        raise WeakSecretError(f"{name} is a well-known weak value")
    for marker in PLACEHOLDER_MARKERS:
        if marker in lowered:
            raise WeakSecretError(f"{name} looks like a placeholder (contains a reserved marker)")
    if len(value) < min_length:
        raise WeakSecretError(f"{name} must have at least {min_length} characters")
    if len(set(value)) < min(16, min_length // 2):
        raise WeakSecretError(f"{name} has too little variety to be a generated secret")
    return value


def password_from_url(url: str) -> str | None:
    """Extract the password component of a DSN (``scheme://user:pass@host``), if any."""
    try:
        return urlsplit(url).password
    except ValueError:
        return None


def generate_secret(length: int = 48) -> str:
    """URL- and shell-safe random secret (no quotes, no ``$``) that passes :func:`check_secret`.

    The first character is alphanumeric: a value starting with ``-`` is read as an option by
    command-line clients (``clickhouse-client --password -x…``)."""
    alphabet = string.ascii_letters + string.digits + "-_"
    first = string.ascii_letters + string.digits
    while True:
        candidate = secrets.choice(first) + "".join(secrets.choice(alphabet) for _ in range(length - 1))
        try:
            return check_secret("generated", candidate, min_length=min(length, 32))
        except WeakSecretError:
            continue
