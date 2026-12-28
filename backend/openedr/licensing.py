"""The installation's SEGARK license (console: Administração › Licença).

The license is the EdDSA JWT the SEGARK billing-plane issues (``billing_plane/issuer.py``). It is verified fully
offline, with the same rules as the billing-plane's own verifier (``billing_plane/license_verify.py``):

* header ``alg`` pinned to EdDSA (no algorithm confusion) and ``kid`` chosen from a keyring of PUBLIC keys: the
  built-in SEGARK key (:data:`DEFAULT_PUBLIC_KEYS`), plus ``OPENEDR_LICENSE_PUBLIC_KEYS`` (JSON ``{kid: PEM}``) and
  ``OPENEDR_LICENSE_KEYRING_DIR`` (``<kid>.pem``);
* ``sub`` and ``exp`` required; ``nbf``/``iat`` with 60 s of tolerance;
* after ``exp`` the license is in its SIGNED grace window (``grace_days``, at most :data:`MAX_GRACE_DAYS`), then
  expired.

Business rule (owner's decision, 11/2026): EVERY installation holds a SEGARK license, the free tier included. The
free license (:data:`FREE_SEATS` = 50 endpoints) is issued by the SEGARK portal after signing up
(``OPENEDR_LICENSE_SIGNUP_URL``, https://www.segark.com/pt-br/signup); a paid one carries more ``seats``. WITHOUT a
valid EDR license (none, invalid, expired past its grace, or a license of another product) the installation has NO
allowance for NEW endpoints: the console says why (``banner`` and ``signup_url``) and the release importer
(``release_sync``) imports no agent release (:func:`release_import_allowed`). What the license can do is bounded: it
admits or refuses the enrollment of a NEW identity (``openedr/seats.py``, ``POST /enroll``) and nothing else.
Devices already enrolled keep working in every license state (expired, absent, revoked, clock skew, downgrade): no
session is revoked, no shutdown is sent, refresh, policy, telemetry and signed actions go on, and so do the releases
already imported.

Which tokens are an EDR license (:func:`entitlement`; the criteria are the issuer's, ``billing_plane/edr.py`` and
``issuer.py``. The Pipeline JWT has the same signature and keyring, so a good signature proves nothing about the
product):

1. a ``product`` claim, when present, decides: ``edr`` is an EDR license (capacity = the signed ``seats`` EXACTLY,
   no floor); anything else is another product (0 seats).
2. no ``product`` claim (every token issued so far; the issuer does not emit the claim yet):

   a. plan ``edr_free``: the free EDR license, capacity ``max(FREE_SEATS, seats)`` (the issuer signs 50);
   b. any other ``edr_*`` plan, or an ``openedr-*``/``openedr_*`` plan (the manual issuance profile used before
      ``edr_free`` existed: production ledger, 2026-11-06, plan ``openedr-free`` with ``linux_agent``/``av_content``),
      "legacy EDR": ``max(FREE_SEATS, seats)`` when issued
      before :data:`LEGACY_FLOOR_ISSUED_BEFORE` (the explicit transition of the old floor of 50), the exact signed
      ``seats`` afterwards;
   c. another plan carrying an EDR entitlement feature (``linux_agent``/``av_content``) and no product: AMBIGUOUS (a
      Pipeline token that carries the agent feature, or an EDR token issued by hand). 0 seats for new enrollments,
      ``reissue_recommended`` in the status; enrolled devices are never touched;
   d. everything else (starter, mssp, enterprise, community, business...): another product, 0 seats.

License v2 (docs/licensing-contract-v2.md §2, Phase 2): ``ver`` = 2 with header ``typ`` ``segark-license+jwt``, ``iss``
``segark-billing``, ``aud`` ``segark-edr``, ``product`` ``edr``; capacity is the signed ``seats`` EXACTLY (0 allowed, no
floor). ``inst`` + ``inst_key`` bind it to ONE installation: another installation reads ``bound_elsewhere`` (0 new
seats, the fleet untouched). ``rev`` only grows per (``sub``, ``inst``): an older one is refused at import
(``stale_revision``). v1 (no ``ver``) keeps the Phase 1 rules above.

The maintenance credential (contract §4, :func:`verify_maintenance`) is a second, separate artifact: ``typ``
``segark-maintenance+jwt``, its own keyring (kid prefix ``segark-maint-``), no seats. It is the bearer of the release
importer for the tracks in its ``scope`` when the commercial license no longer authorizes the import
(:func:`import_authorization`).

The stored token is the ONLY bearer of the release importer (``release_sync``) for the tracks of the SEGARK
distribution server: ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` is ignored there and serves third-party indexes only
(:func:`import_authorization`, :func:`index_token_warning`; owner's decision 11/2026, after a stale license copy in
``deploy/.env`` kept being sent once the license was reissued). It is also the fallback bearer of the intel exporter
when ``deploy/.env`` sets none (:func:`stored_token`, :func:`intel_settings`). Nothing here logs or returns it.
"""

import hashlib
import logging
import math
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from openedr import audit
from openedr.models import LicenseRevision, PlatformLicense, Tenant, User
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso, utc_now

logger = logging.getLogger("openedr.licensing")

#: Agents the FREE license covers (the floor of any license). Not an allowance of an installation without a license.
FREE_SEATS = 50
#: Same ceiling as the billing-plane issuer and the product verifier: a larger ``grace_days`` is clamped.
MAX_GRACE_DAYS = 45
ALLOWED_ALGORITHMS = ["EdDSA"]
MAX_TOKEN_CHARS = 8192
LEEWAY_S = 60
KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
#: Tokens issued before this instant with an ``edr_*`` plan and no ``product`` claim keep the old floor of 50 seats.
LEGACY_FLOOR_ISSUED_BEFORE = datetime(2026, 11, 12, tzinfo=UTC)
PRODUCT_EDR = "edr"
#: Contract v2 (docs/licensing-contract-v2.md §1, §2, §4).
LICENSE_TYP = "segark-license+jwt"
MAINTENANCE_TYP = "segark-maintenance+jwt"
ISSUER = "segark-billing"
LICENSE_AUDIENCE = "segark-edr"
MAINTENANCE_AUDIENCE = "segark-dist"
MAINTENANCE_KID_PREFIX = "segark-maint-"
MAINTENANCE_SCOPES = frozenset({"agent-stable", "content-stable"})
#: Entitlement kinds that are an EDR license (they may pull releases); the others import nothing new.
EDR_KINDS = frozenset({"edr_free", "edr", "edr_legacy"})
EDR_FREE_PLAN = "edr_free"
EDR_PLAN_PREFIX = "edr_"
#: Plans of the manual issuance profile from before ``edr_free`` (the product was called OpenEDR then).
LEGACY_EDR_PLAN_PREFIXES = ("openedr-", "openedr_")
#: Features the EDR issuer grants (the dist server's ``agent`` and ``content`` tracks read them).
EDR_FEATURES = frozenset({"linux_agent", "av_content"})
#: Usage at or above this share of the seats is a warning (the console meter turns amber).
WARNING_RATIO = 0.8

#: The SEGARK license issuer's public keys (billing-plane). ``segark-lic-2026-12`` signs every license issued since
#: 2026-12-02, when the issuer rotated to a new key. ``segark-2026-11`` stays trusted so the licenses it signed keep
#: verifying until they expire.
DEFAULT_PUBLIC_KEYS: dict[str, str] = {
    "segark-lic-2026-12": (
        "-----BEGIN PUBLIC KEY-----\n"
        "MCowBQYDK2VwAyEA3KRf/t3jIU0DirbR1Qef1npBJgTm0vsaZmtX5/nM+mU=\n"
        "-----END PUBLIC KEY-----\n"
    ),
    "segark-2026-11": (
        "-----BEGIN PUBLIC KEY-----\n"
        "MCowBQYDK2VwAyEARd/6fsAiVP06gybEZkW0kdTgCQMPjLAUuBBrJyA3HW4=\n"
        "-----END PUBLIC KEY-----\n"
    ),
}

# Stable error kinds (the API answers ``license_<kind>``; the console translates them).
KINDS = (
    "absent",
    "malformed",
    "algorithm",
    "unknown_kid",
    "expired",
    "not_yet_valid",
    "invalid",
    "stale_revision",
    "bound_elsewhere",
)
_MESSAGES = {
    "stale_revision": "a newer revision of this license was already imported (rev is lower)",
    "bound_elsewhere": "this document is bound to another installation (inst / inst_key do not match this one)",
    "absent": "no license token (empty or larger than 8192 characters)",
    "malformed": "not a JWT: the header cannot be read",
    "algorithm": "the license must be signed with EdDSA",
    "unknown_kid": "the license was signed with a key this platform does not trust (unknown kid)",
    "expired": "the license has expired and its grace period is over",
    "not_yet_valid": "the license is not valid yet (nbf/iat in the future)",
    "invalid": "the license signature or claims are invalid",
}


class LicenseError(ValueError):
    """The token is not a valid license. ``kind`` is one of :data:`KINDS`; the message never has the token."""

    def __init__(self, kind: str, detail: str | None = None) -> None:
        assert kind in KINDS
        super().__init__(detail or _MESSAGES[kind])
        self.kind = kind


# ------------------------------------------------------------------------------------------- keys


def load_public_key(pem: str | bytes) -> Ed25519PublicKey:
    data = pem.encode() if isinstance(pem, str) else pem
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return key


def public_bytes(key: Ed25519PublicKey) -> bytes:
    """The 32 raw bytes of an Ed25519 public key (to compare two keys)."""
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def check_public_key(kid: str, pem: str) -> None:
    """Settings validation of ``OPENEDR_LICENSE_PUBLIC_KEYS`` (the message never echoes the key)."""
    if not KID_RE.match(kid):
        raise ValueError(f"OPENEDR_LICENSE_PUBLIC_KEYS: kid {kid[:64]!r} must match {KID_RE.pattern}")
    try:
        load_public_key(pem)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"OPENEDR_LICENSE_PUBLIC_KEYS[{kid}]: not an Ed25519 public key in PEM") from exc


def keyring(settings: Settings | None = None) -> dict[str, Ed25519PublicKey]:
    """Trusted license keys by kid: built-in, then the settings' JSON, then ``<kid>.pem`` of the keyring dir (a later
    source replaces a kid of an earlier one). A bad file is skipped (it never takes the other keys down)."""
    s = settings or get_settings()
    keys = {kid: load_public_key(pem) for kid, pem in DEFAULT_PUBLIC_KEYS.items()}
    for kid, pem in s.license_public_keys.items():
        keys[kid] = load_public_key(pem)
    if s.license_keyring_dir:
        directory = Path(s.license_keyring_dir)
        try:
            files = sorted(directory.glob("*.pem"))
        except OSError:
            files = []
        for path in files:
            if not KID_RE.match(path.stem):
                continue
            try:
                keys[path.stem] = load_public_key(path.read_bytes())
            except (OSError, TypeError, ValueError):
                logger.warning("license keyring: %s is not an Ed25519 public key; skipped", path.name)
    return keys


def maintenance_keyring(
    settings: Settings | None = None, learned: dict[str, str] | None = None
) -> dict[str, Ed25519PublicKey]:
    """Trusted MAINTENANCE keys by kid (never mixed with the license keyring): ``OPENEDR_MAINTENANCE_PUBLIC_KEYS``, the
    ``<kid>.pem`` files of ``OPENEDR_MAINTENANCE_KEYRING_DIR`` and the ``learned`` keys a verified bundle added
    (``platform_license.trusted_keys``). Only kids with the ``segark-maint-`` prefix count; a bad entry is skipped."""
    s = settings or get_settings()
    keys: dict[str, Ed25519PublicKey] = {}

    def add(kid: str, pem: str | bytes) -> None:
        if not (KID_RE.match(kid) and kid.startswith(MAINTENANCE_KID_PREFIX)):
            return
        try:
            keys[kid] = load_public_key(pem)
        except (TypeError, ValueError):
            logger.warning("maintenance keyring: %s is not an Ed25519 public key; skipped", kid[:64])

    for kid, pem in (learned or {}).items():
        add(kid, pem)
    for kid, pem in s.maintenance_public_keys.items():
        add(kid, pem)
    if s.maintenance_keyring_dir:
        try:
            files = sorted(Path(s.maintenance_keyring_dir).glob("*.pem"))
        except OSError:
            files = []
        for path in files:
            try:
                add(path.stem, path.read_bytes())
            except OSError:
                continue
    return keys


# ----------------------------------------------------------------------------------- verification


def fingerprint(token: str) -> str:
    """Short, non-reversible reference of a token (shown in the console instead of the token)."""
    return hashlib.sha256(token.strip().encode()).hexdigest()[:16]


@dataclass(frozen=True)
class License:
    kid: str
    subject: str
    plan: str
    features: list[str]
    seats: int | None
    max_organizations: int | None
    jti: str | None
    issued_at: datetime | None
    expires_at: datetime
    grace_days: int
    fingerprint: str
    claims: dict[str, Any] = field(repr=False, default_factory=dict)

    @property
    def version(self) -> int:
        """2 for a contract-v2 license (``ver`` claim), 1 for every token issued before."""
        return 2 if self.claims.get("ver") == 2 else 1

    @property
    def inst(self) -> str | None:
        value = self.claims.get("inst")
        return value if isinstance(value, str) else None

    @property
    def inst_key(self) -> str | None:
        value = self.claims.get("inst_key")
        return value if isinstance(value, str) else None

    @property
    def rev(self) -> int | None:
        value = self.claims.get("rev")
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @property
    def grace_until(self) -> datetime:
        return self.expires_at + timedelta(days=self.grace_days)

    def state(self, now: datetime | None = None) -> str:
        """``valid`` until ``exp`` (with the clock tolerance), ``grace`` within the signed grace window, then
        ``expired``."""
        now = now or utc_now()
        if now <= self.expires_at + timedelta(seconds=LEEWAY_S):
            return "valid"
        if now <= self.grace_until + timedelta(seconds=LEEWAY_S):
            return "grace"
        return "expired"


@dataclass(frozen=True)
class Entitlement:
    """What a verified token entitles the EDR to. ``kind``: ``edr_free`` | ``edr`` | ``edr_legacy`` | ``ambiguous`` |
    ``other_product``. ``seats``: endpoints it covers (0 = none). ``reason``: a stable code for the console."""

    kind: str
    seats: int
    reason: str
    reissue_recommended: bool = False


def entitlement(lic: License) -> Entitlement:
    """Classify a verified token by the issuer's criteria (module docstring). Pure: no clock, no database."""
    claims = lic.claims or {}
    plan = lic.plan
    signed = lic.seats or 0
    if lic.version == 2:
        # Contract §2: the capacity of THIS installation, exactly, with no floor (0 is a legitimate value).
        total = claims.get("seats")
        return Entitlement("edr", int(total) if isinstance(total, int) else 0, "ok")
    if "product" in claims:
        if claims.get("product") != PRODUCT_EDR:
            return Entitlement("other_product", 0, "other_product")
        if plan == EDR_FREE_PLAN:
            return Entitlement("edr_free", signed or FREE_SEATS, "ok")
        if signed < 1:
            return Entitlement("edr", 0, "seats_missing", reissue_recommended=True)
        return Entitlement("edr", signed, "ok")
    if plan == EDR_FREE_PLAN:
        return Entitlement("edr_free", max(FREE_SEATS, signed), "ok")
    if plan.startswith(EDR_PLAN_PREFIX) or plan.startswith(LEGACY_EDR_PLAN_PREFIXES):
        if lic.issued_at is None or lic.issued_at < LEGACY_FLOOR_ISSUED_BEFORE:
            return Entitlement("edr_legacy", max(FREE_SEATS, signed), "ok")
        if signed < 1:
            return Entitlement("edr_legacy", 0, "seats_missing", reissue_recommended=True)
        return Entitlement("edr_legacy", signed, "ok")
    if EDR_FEATURES & set(lic.features):
        return Entitlement("ambiguous", 0, "ambiguous", reissue_recommended=True)
    return Entitlement("other_product", 0, "other_product")


def _positive_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return None


def _ts(value: Any) -> datetime | None:
    if isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value):
        try:
            return datetime.fromtimestamp(int(value), UTC)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def verify(
    token: str,
    *,
    keys: dict[str, Ed25519PublicKey] | None = None,
    now: datetime | None = None,
    accept_expired: bool = False,
) -> License:
    """Verify a license JWT; :class:`LicenseError` when it is not one. ``accept_expired`` returns an expired
    license (state ``expired``) instead of refusing it: the status of the stored license."""
    if not isinstance(token, str) or not token.strip() or len(token.strip()) > MAX_TOKEN_CHARS:
        raise LicenseError("absent")
    token = token.strip()
    now = now or utc_now()
    keys = keys if keys is not None else keyring()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise LicenseError("malformed") from exc
    if header.get("alg") not in ALLOWED_ALGORITHMS:
        raise LicenseError("algorithm")
    if header.get("typ") == MAINTENANCE_TYP:
        raise LicenseError("invalid", "a maintenance credential is not a license (typ)")
    kid = header.get("kid")
    if not isinstance(kid, str) or not KID_RE.match(kid) or kid not in keys:
        raise LicenseError("unknown_kid")
    try:
        # exp is checked below (the grace window is signed in the token, PyJWT knows nothing of it); nbf/iat here.
        claims = jwt.decode(
            token,
            keys[kid],
            algorithms=ALLOWED_ALGORITHMS,
            leeway=LEEWAY_S,
            options={"require": ["exp", "sub"], "verify_exp": False, "verify_aud": False},
        )
    except jwt.ImmatureSignatureError as exc:
        raise LicenseError("not_yet_valid") from exc
    except jwt.PyJWTError as exc:
        raise LicenseError("invalid") from exc
    iat = _ts(claims.get("iat"))
    if iat is not None and iat > now + timedelta(seconds=LEEWAY_S):
        raise LicenseError("not_yet_valid")
    nbf = _ts(claims.get("nbf"))
    if nbf is not None and nbf > now + timedelta(seconds=LEEWAY_S):
        raise LicenseError("not_yet_valid")
    expires_at = _ts(claims.get("exp"))
    sub = claims.get("sub")
    if expires_at is None or not isinstance(sub, str) or not sub.strip() or claims.get("typ") == "revocation":
        raise LicenseError("invalid")
    features = claims.get("features") or []
    if not isinstance(features, list) or not all(isinstance(f, str) for f in features):
        raise LicenseError("invalid", "the features claim must be a list of strings")
    if "ver" in claims or header.get("typ") == LICENSE_TYP:
        _check_v2(claims, header)
    plan = claims.get("plan")
    grace = claims.get("grace_days")
    grace_days = _positive_int(grace) or 0
    grace_days = min(grace_days, MAX_GRACE_DAYS)
    jti = claims.get("jti")
    lic = License(
        kid=kid,
        subject=sub.strip()[:255],
        plan=plan.strip()[:64] if isinstance(plan, str) else "",
        features=[f[:64] for f in features[:64]],
        seats=_positive_int(claims.get("seats")),
        max_organizations=_positive_int(claims.get("max_organizations")),
        jti=str(jti)[:128] if isinstance(jti, str | int) and not isinstance(jti, bool) else None,
        issued_at=iat,
        expires_at=expires_at,
        grace_days=grace_days,
        fingerprint=fingerprint(token),
        claims=claims,
    )
    if not accept_expired and lic.state(now) == "expired":
        raise LicenseError("expired")
    return lic


_INST_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def _check_v2(claims: dict[str, Any], header: dict[str, Any]) -> None:
    """Contract §2 for ``ver`` = 2: exact ``typ``/``ver``/``iss``/``aud``/``product``, the required claims, and
    ``inst``/``inst_key`` present together or absent together. Raises ``invalid`` (never a state)."""

    def bad(why: str) -> LicenseError:
        return LicenseError("invalid", f"license v2: {why}")

    if header.get("typ") != LICENSE_TYP:
        raise bad(f"header typ must be {LICENSE_TYP}")
    if claims.get("ver") != 2 or isinstance(claims.get("ver"), bool):
        raise bad("ver must be 2")
    if claims.get("iss") != ISSUER:
        raise bad(f"iss must be {ISSUER}")
    if claims.get("aud") != LICENSE_AUDIENCE:
        raise bad(f"aud must be {LICENSE_AUDIENCE}")
    if claims.get("product") != PRODUCT_EDR:
        raise bad("product must be edr")
    for name in ("jti", "plan"):
        if not isinstance(claims.get(name), str) or not claims[name].strip():
            raise bad(f"{name} is required")
    for name in ("iat", "nbf", "exp"):
        if _ts(claims.get(name)) is None:
            raise bad(f"{name} is required")
    seats = claims.get("seats")
    if not isinstance(seats, int) or isinstance(seats, bool) or seats < 0:
        raise bad("seats must be an integer >= 0")
    grace = claims.get("grace_days")
    if not isinstance(grace, int) or isinstance(grace, bool) or not 0 <= grace <= MAX_GRACE_DAYS:
        raise bad(f"grace_days must be an integer from 0 to {MAX_GRACE_DAYS}")
    rev = claims.get("rev")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
        raise bad("rev must be an integer >= 1")
    if not isinstance(claims.get("features"), list):
        raise bad("features must be a list")
    inst, inst_key = claims.get("inst"), claims.get("inst_key")
    if (inst is None) != (inst_key is None):
        raise bad("inst and inst_key come together")
    if inst is not None:
        try:
            if not isinstance(inst, str) or str(uuid.UUID(inst)) != inst.lower() or uuid.UUID(inst).version != 4:
                raise ValueError
        except ValueError as exc:
            raise bad("inst must be a UUID v4") from exc
        if not isinstance(inst_key, str) or not _INST_KEY_RE.match(inst_key):
            raise bad("inst_key must be the base64url SHA-256 of the installation public key")


def bound_to_other(lic: License, row: PlatformLicense | None) -> bool:
    """True when ``lic`` carries an ``inst`` binding and this installation is not that one (or has no identity yet)."""
    if lic.inst is None:
        return False
    if row is None or row.install_id is None or not row.install_pubkey:
        return True
    from openedr import install_identity

    try:
        local_key = install_identity.key_fingerprint(install_identity.b64u_decode(row.install_pubkey))
    except ValueError:
        return True
    return not (str(row.install_id) == lic.inst.lower() and local_key == lic.inst_key)


def current_jti(row: PlatformLicense | None) -> str | None:
    return row.jti if row is not None and row.token and row.jti else None


# ------------------------------------------------------------------------------- maintenance credential


@dataclass(frozen=True)
class Maintenance:
    """A verified maintenance credential (contract §4)."""

    kid: str
    subject: str
    jti: str
    issued_at: datetime
    expires_at: datetime
    scope: tuple[str, ...]
    published_until: datetime
    inst: str
    inst_key: str
    fingerprint: str

    def state(self, now: datetime | None = None) -> str:
        """``valid`` until ``exp`` (the end of the support window, with the clock tolerance), then ``expired``. There
        is no grace: the commercial license has its own."""
        now = now or utc_now()
        return "valid" if now <= self.expires_at + timedelta(seconds=LEEWAY_S) else "expired"


def parse_rfc3339(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def verify_maintenance(
    token: str,
    *,
    keys: dict[str, Ed25519PublicKey],
    local: tuple[str, str] | None,
    now: datetime | None = None,
    accept_expired: bool = False,
) -> Maintenance:
    """Verify a maintenance credential: ``typ`` ``segark-maintenance+jwt``, EdDSA, a kid of the MAINTENANCE keyring,
    ``ver`` 1, ``iss`` ``segark-billing``, ``aud`` ``segark-dist``, ``scope`` within the known tracks, and ``inst`` /
    ``inst_key`` equal to ``local`` = (install_id, fingerprint) of this installation (``bound_elsewhere`` otherwise,
    also when this installation has no identity yet). A license JWT is refused by its ``typ``."""
    if not isinstance(token, str) or not token.strip() or len(token.strip()) > MAX_TOKEN_CHARS:
        raise LicenseError("absent")
    token = token.strip()
    now = now or utc_now()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise LicenseError("malformed") from exc
    if header.get("alg") not in ALLOWED_ALGORITHMS:
        raise LicenseError("algorithm")
    if header.get("typ") != MAINTENANCE_TYP:
        raise LicenseError("invalid", f"a maintenance credential must have typ {MAINTENANCE_TYP}")
    kid = header.get("kid")
    if not isinstance(kid, str) or not KID_RE.match(kid) or not kid.startswith(MAINTENANCE_KID_PREFIX):
        raise LicenseError("unknown_kid")
    if kid not in keys:
        raise LicenseError("unknown_kid")
    try:
        claims = jwt.decode(
            token,
            keys[kid],
            algorithms=ALLOWED_ALGORITHMS,
            leeway=LEEWAY_S,
            options={"require": ["exp", "sub", "iat"], "verify_exp": False, "verify_aud": False},
        )
    except jwt.ImmatureSignatureError as exc:
        raise LicenseError("not_yet_valid") from exc
    except jwt.PyJWTError as exc:
        raise LicenseError("invalid") from exc

    def bad(why: str) -> LicenseError:
        return LicenseError("invalid", f"maintenance credential: {why}")

    if claims.get("ver") != 1 or isinstance(claims.get("ver"), bool):
        raise bad("ver must be 1")
    if claims.get("iss") != ISSUER or claims.get("aud") != MAINTENANCE_AUDIENCE:
        raise bad("iss/aud do not match")
    sub, jti = claims.get("sub"), claims.get("jti")
    if not isinstance(sub, str) or not sub.strip() or not isinstance(jti, str) or not jti.strip():
        raise bad("sub and jti are required")
    iat, exp = _ts(claims.get("iat")), _ts(claims.get("exp"))
    if iat is None or exp is None:
        raise bad("iat and exp are required")
    if iat > now + timedelta(seconds=LEEWAY_S):
        raise LicenseError("not_yet_valid")
    scope = claims.get("scope")
    if (
        not isinstance(scope, list)
        or not scope
        or not all(isinstance(x, str) for x in scope)
        or not set(scope) <= MAINTENANCE_SCOPES
    ):
        raise bad("scope must list only agent-stable / content-stable")
    published_until = parse_rfc3339(claims.get("published_until"))
    if published_until is None:
        raise bad("published_until must be an RFC 3339 timestamp with a zone")
    inst, inst_key = claims.get("inst"), claims.get("inst_key")
    if not isinstance(inst, str) or not isinstance(inst_key, str):
        raise bad("inst and inst_key are required")
    if local is None or inst.lower() != local[0] or inst_key != local[1]:
        raise LicenseError("bound_elsewhere")
    cred = Maintenance(
        kid=kid,
        subject=sub.strip()[:255],
        jti=jti[:128],
        issued_at=iat,
        expires_at=exp,
        scope=tuple(sorted(set(scope))),
        published_until=published_until,
        inst=inst.lower(),
        inst_key=inst_key,
        fingerprint=fingerprint(token),
    )
    if not accept_expired and cred.state(now) == "expired":
        raise LicenseError("expired")
    return cred


def local_binding(row: PlatformLicense | None) -> tuple[str, str] | None:
    """(install_id, inst_key fingerprint) of this installation, or None while it has no identity."""
    if row is None or row.install_id is None or not row.install_pubkey:
        return None
    from openedr import install_identity

    try:
        return str(row.install_id), install_identity.key_fingerprint(install_identity.b64u_decode(row.install_pubkey))
    except ValueError:
        return None


def maintenance_state(row: PlatformLicense | None, settings: Settings, now: datetime) -> Maintenance | None:
    """The stored maintenance credential, verified now (expired ones included), or None when there is none or it no
    longer verifies (bound elsewhere after a restore, key removed)."""
    if row is None or not row.maintenance_token:
        return None
    try:
        return verify_maintenance(
            row.maintenance_token,
            keys=maintenance_keyring(settings, row.trusted_keys or {}),
            local=local_binding(row),
            now=now,
            accept_expired=True,
        )
    except LicenseError:
        return None


def maintenance_view(row: PlatformLicense | None, settings: Settings, now: datetime) -> dict[str, Any]:
    """What the console shows of the maintenance credential. Never the token."""
    cred = maintenance_state(row, settings, now)
    if cred is None:
        return {"present": row is not None and bool(row.maintenance_token), "state": "none", "valid": False}
    state = cred.state(now)
    return {
        "present": True,
        "state": state,
        "valid": state == "valid",
        "kid": cred.kid,
        "jti": cred.jti,
        "subject": cred.subject,
        "scope": list(cred.scope),
        "issued_at": iso(cred.issued_at),
        "window_ends_at": iso(cred.expires_at),
        "days_left": max(0, math.ceil((cred.expires_at - now).total_seconds() / 86400)),
        "published_until": iso(cred.published_until),
        "fingerprint": cred.fingerprint,
        "installed_at": iso(row.maintenance_installed_at) if row is not None else None,
    }


def install_maintenance(db: Session, cred: Maintenance, token: str) -> PlatformLicense:
    """Store the credential (installation lock first). The caller audits and commits. Grants no seats."""
    row = _row(db, lock=True)
    row.maintenance_token = token.strip()
    row.maintenance_kid, row.maintenance_jti = cred.kid, cred.jti
    row.maintenance_expires_at, row.maintenance_published_until = cred.expires_at, cred.published_until
    row.maintenance_installed_at = utc_now()
    row.updated_at = utc_now()
    db.flush()
    return row


def remove_maintenance(db: Session) -> dict[str, Any] | None:
    row = _row(db, lock=True)
    if not row.maintenance_token:
        return None
    was = {"kid": row.maintenance_kid, "jti": row.maintenance_jti, "fingerprint": fingerprint(row.maintenance_token)}
    row.maintenance_token = row.maintenance_kid = row.maintenance_jti = None
    row.maintenance_expires_at = row.maintenance_published_until = row.maintenance_installed_at = None
    row.updated_at = utc_now()
    db.flush()
    return was


# ------------------------------------------------------------------------------- revisions (stale_revision)


def revision_key(lic: License) -> tuple[str, str]:
    return lic.subject, (lic.inst or "").lower()


def check_revision(db: Session, lic: License) -> None:
    """``stale_revision`` when ``lic`` (v2) has a ``rev`` lower than the highest imported for the same ``sub`` and
    ``inst``. Equal is fine (importing the same file again)."""
    if lic.version != 2 or lic.rev is None:
        return
    sub, inst = revision_key(lic)
    seen = db.get(LicenseRevision, (sub, inst))
    if seen is not None and lic.rev < seen.rev:
        raise LicenseError("stale_revision", f"rev {lic.rev} is lower than the imported rev {seen.rev}")


def record_revision(db: Session, lic: License) -> None:
    if lic.version != 2 or lic.rev is None:
        return
    sub, inst = revision_key(lic)
    seen = db.get(LicenseRevision, (sub, inst))
    if seen is None:
        db.add(LicenseRevision(sub=sub, inst=inst, rev=lic.rev, jti=lic.jti, updated_at=utc_now()))
    elif lic.rev >= seen.rev:
        seen.rev, seen.jti, seen.updated_at = lic.rev, lic.jti, utc_now()


def check_importable(db: Session, lic: License) -> None:
    """Refuse at import what must not replace the stored license: another installation's license (it would zero the
    capacity) and an older revision. Raises :class:`LicenseError`."""
    if bound_to_other(lic, db.get(PlatformLicense, 1)):
        raise LicenseError("bound_elsewhere")
    check_revision(db, lic)


# ------------------------------------------------------------------------------------------ store


def stored_token(db: Session) -> str | None:
    """The license pasted in the console (None when there is none). For the release importer and the exporter."""
    token = db.execute(select(PlatformLicense.token).where(PlatformLicense.id == 1)).scalar_one_or_none()
    return token or None


def read_stored_token() -> str | None:
    """:func:`stored_token` in its own session; None when the database cannot be read (the caller goes on
    without a bearer and reports its own error)."""
    from openedr.db import session_scope

    try:
        with session_scope() as db:
            return stored_token(db)
    except SQLAlchemyError:  # the importer/exporter must keep running and say why it got no token
        logger.warning("could not read the stored license")
        return None


def intel_settings(settings: Settings) -> Settings:
    """``settings`` with the stored license as ``intel_license_token`` when ``OPENEDR_INTEL_LICENSE_TOKEN`` is
    empty (the environment wins). Read from the database at each call: a license pasted later is used at once."""
    if settings.intel_license_token is not None and settings.intel_license_token.get_secret_value().strip():
        return settings
    token = read_stored_token()
    if not token:
        return settings
    return settings.model_copy(update={"intel_license_token": SecretStr(token)})


def _row(db: Session, *, lock: bool = False) -> PlatformLicense:
    db.execute(pg_insert(PlatformLicense).values(id=1, updated_at=utc_now()).on_conflict_do_nothing())
    query = select(PlatformLicense).where(PlatformLicense.id == 1)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    return db.execute(query).scalar_one()


def used_seats(db: Session) -> int:
    """Seats in use: the single definition of ``openedr.seats`` (installation-wide; active, offline and
    deregister-pending included, and blocked; deregistered, revoked and superseded devices free their seat)."""
    from openedr import seats

    return seats.used_seats(db)


def active_license(db: Session, settings: Settings | None = None, now: datetime | None = None) -> License | None:
    """The stored license when it is valid or in its grace window, else None (none, invalid or expired)."""
    s = settings or get_settings()
    token = stored_token(db)
    if not token:
        return None
    try:
        lic = verify(token, keys=keyring(s), now=now, accept_expired=True)
    except LicenseError:
        return None
    return lic if lic.state(now) in ("valid", "grace") else None


def release_import_allowed(settings: Settings | None = None) -> bool:
    """May the release importer pull releases? See :func:`import_authorization`; nothing already imported is withdrawn
    when this turns false."""
    return import_authorization_now(settings).allowed


# Distribution server tracks (contract K1): ``.../v1/<agent|content>-<stable|beta>/index.json``.
_DIST_TRACK_RE = re.compile(r"/v1/(agent|content)-(stable|beta)/index\.json$")

#: What the release importer says when ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` is set next to a distribution-server
#: track (log WARNING and the console's release-sync card). Never the token itself.
IGNORED_INDEX_VAR_NOTICE = (
    "OPENEDR_AGENT_RELEASE_INDEX_TOKEN é ignorada para o servidor de distribuição SEGARK; "
    "a licença vem de Administração → Licença"
)
IGNORED_INDEX_VAR_JWT_NOTE = " (o valor dela parece uma licença JWT: retire essa cópia da licença do deploy/.env)"
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


def dist_track(url: str) -> str | None:
    """The distribution-server track an index URL names (``agent-stable``, ``content-beta``...), else None (the index
    of a third party). The ``timestamp.json``, ``release.json`` files and payloads of a track sit on the origin of its
    index and get the index's bearer only there (``release_sync.Http``)."""
    match = _DIST_TRACK_RE.search(urlsplit(url).path)
    return f"{match[1]}-{match[2]}" if match is not None else None


def index_urls(settings: Settings) -> list[str]:
    """The configured HTTPS indexes of the release importer (agent track, then content track), without repeats."""
    urls = [settings.agent_release_index_url, settings.agent_release_content_index_url]
    return list(dict.fromkeys(u for u in urls if u))


def _operator_token_applies(settings: Settings) -> bool:
    """Whether ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` can be the bearer of anything configured: a third-party index (or
    the GitHub source, as before). When every configured source is a distribution-server track it is not even read
    (nor validated): those tracks take their credential from the database only."""
    urls = index_urls(settings)
    if settings.agent_release_github_repo or not urls:
        return True
    return any(dist_track(u) is None for u in urls)


def index_token_warning(settings: Settings) -> str | None:
    """The warning when ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` is set and a configured index is a distribution-server
    track (it is ignored there). It says whether the value looks like a license JWT; it never contains the value."""
    raw = settings.agent_release_index_token
    if raw is None or not raw.strip():
        return None
    if not any(dist_track(u) is not None for u in index_urls(settings)):
        return None
    return IGNORED_INDEX_VAR_NOTICE + (IGNORED_INDEX_VAR_JWT_NOTE if _JWT_RE.match(raw.strip()) else "")


@dataclass(frozen=True)
class ImportAuth:
    """Who authorizes the release importer, per index URL (:func:`import_authorization`).

    ``kind`` is the credential stored in the DATABASE (console: Administração › Licença), the only bearer of the
    SEGARK distribution-server tracks: ``license`` (an EDR license valid or in grace), ``maintenance`` (a valid
    maintenance credential, for the tracks in ``scope``) or ``none`` (``reason`` says why: stable codes for the console
    and the tests). ``operator_token`` is ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN``: the operator's own bearer for a
    third-party index; it never goes to, nor authorizes, a distribution-server track."""

    kind: str
    reason: str
    token: str | None = field(default=None, repr=False)
    scope: frozenset[str] = frozenset()
    operator_token: str | None = field(default=None, repr=False)

    @property
    def allowed(self) -> bool:
        """Whether anything may be pulled at all: the database credential, or the operator's token for a third-party
        index (which URLs: :meth:`covers`)."""
        return self.kind != "none" or self.operator_token is not None

    def covers(self, url: str) -> bool:
        """Whether this index URL may be pulled. A distribution-server track: by the database credential only (a
        license: every track; a maintenance credential: the stable tracks in its scope). A third-party index: with the
        operator's token, or under a license (as before: it gets no bearer); never with a maintenance credential."""
        track = dist_track(url)
        if track is not None:
            return self.kind == "license" or (self.kind == "maintenance" and track in self.scope)
        return self.operator_token is not None or self.kind == "license"

    def bearer_for(self, url: str) -> str | None:
        """The bearer to send to an index URL (None: send none). A distribution-server track gets the database
        credential when it covers the track, never ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN``; a third-party index gets the
        operator's token only, never the license (as before)."""
        if dist_track(url) is not None:
            return self.token if self.covers(url) else None
        return self.operator_token


NO_IMPORT = {
    "absent": "no license and no maintenance credential",
    "invalid": "the stored license is invalid or expired past its grace",
    "other_product": "the stored token is not an EDR license",
    "ambiguous": "the stored token is ambiguous (reissue it)",
    "bound_elsewhere": "the stored license is bound to another installation",
    "clock": "the clock is inconsistent",
}


def import_authorization(db: Session, settings: Settings | None = None, now: datetime | None = None) -> ImportAuth:
    """Who may pull releases NOW (Phase 1 gap 2, contract §4; owner's decision 11/2026: the license lives in the
    database only, set in the console). The bearer is decided per index URL (:meth:`ImportAuth.bearer_for`):

    * a track of the SEGARK distribution server (``.../v1/<agent|content>-<stable|beta>/index.json``, and its
      ``timestamp.json`` and releases on the same origin) only ever gets the credential stored in the console:

      1. the stored license, when it is an EDR license (v1 EDR kinds or v2), valid or in its signed grace, not bound
         to another installation (an inconsistent clock pauses admission, not the import). A Pipeline, foreign or
         ambiguous token imports NOTHING new (what is already imported stays);
      2. else a valid maintenance credential bound to this installation, for the stable tracks in its scope, even
         when the commercial license no longer authorizes (expired, absent, revoked locally, other product);

      ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` is ignored there, whatever it holds (:func:`index_token_warning`);
    * a third-party index gets ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN``, the operator's own bearer validated by that
      source (as before), and never the license.
    """
    s = settings or get_settings()
    now = now or utc_now()
    stored = _stored_credential(db, s, now)
    operator = s.index_token() if _operator_token_applies(s) else None
    if operator is None:
        return stored
    return ImportAuth(stored.kind, stored.reason, stored.token, stored.scope, operator)


def _stored_credential(db: Session, s: Settings, now: datetime) -> ImportAuth:
    """The database credential alone, in the order :func:`import_authorization` gives."""
    from openedr import seats

    row = db.get(PlatformLicense, 1)
    cap = seats.capacity(row, s, now)
    why = cap.cause if cap.cause in ("absent", "bound_elsewhere", "other_product", "ambiguous") else "invalid"
    # An inconsistent clock pauses ADMISSION (seats.py), not the release import (as before Phase 2).
    if (
        cap.license is not None
        and cap.state in ("valid", "grace")
        and cap.kind in EDR_KINDS
        and cap.cause != "bound_elsewhere"
    ):
        return ImportAuth("license", "ok", row.token if row is not None else None)
    cred = maintenance_state(row, s, now)
    if cred is not None and cred.state(now) == "valid" and row is not None and row.maintenance_token:
        return ImportAuth("maintenance", "ok", row.maintenance_token, frozenset(cred.scope))
    return ImportAuth("none", why)


def import_authorization_now(settings: Settings | None = None) -> ImportAuth:
    """:func:`import_authorization` in its own session. An unreadable database is ``none``/``database``: the
    distribution-server tracks wait (nothing is withdrawn); a third-party index keeps the operator's token."""
    from openedr.db import session_scope

    s = settings or get_settings()
    try:
        with session_scope() as db:
            return import_authorization(db, s)
    except SQLAlchemyError:
        logger.warning("could not read the stored license; the release import waits")
        operator = s.index_token() if _operator_token_applies(s) else None
        return ImportAuth("none", "database", operator_token=operator)


def _env_tokens(settings: Settings) -> dict[str, bool]:
    intel = settings.intel_license_token
    return {
        "release_index": bool(settings.agent_release_index_token),
        "intel": bool(intel and intel.get_secret_value().strip()),
    }


def status(db: Session, settings: Settings | None = None, now: datetime | None = None) -> dict[str, Any]:
    """What the console shows. Never the token: only kid, jti and a fingerprint."""
    from openedr import seats

    s = settings or get_settings()
    now = now or utc_now()
    row = db.get(PlatformLicense, 1)
    cap = seats.capacity(row, s, now)
    lic, state, error = cap.license, cap.state, cap.error
    if cap.cause == "clock" and lic is None:
        state = "invalid"
    seat_view = seats.view(db, row, cap, now)
    used = seat_view["used"]
    license_seats = lic.seats if lic is not None else None
    # No valid EDR license, no allowance for NEW endpoints; a valid one covers what its entitlement says
    # (``seats.capacity``: free 50, exact signed seats, explicit legacy floor).
    capacity_seats = cap.seats
    ratio = used / capacity_seats if capacity_seats else 0.0
    usage = "critical" if used > capacity_seats else "warning" if ratio >= WARNING_RATIO else "ok"
    installer = db.get(User, row.installed_by) if row is not None and row.installed_by else None
    days_left = None
    if lic is not None:
        end = lic.expires_at if state == "valid" else lic.grace_until
        days_left = max(0, math.ceil((end - now).total_seconds() / 86400))
    over_limit = used > capacity_seats
    active = lic is not None and state in ("valid", "grace") and cap.cause not in ("clock",)
    foreign = cap.cause in ("other_product", "ambiguous", "seats_missing")
    banner = (
        "absent"
        if state == "none"
        else "clock"
        if cap.cause == "clock"
        else "bound_elsewhere"
        if cap.cause == "bound_elsewhere"
        else "invalid"
        if state == "invalid"
        else "expired"
        if state == "expired"
        else "other_product"
        if foreign
        else "over_limit"
        if over_limit
        else "grace"
        if state == "grace"
        else None
    )
    from openedr import license_sync

    return {
        "sync": license_sync.view(row),
        "state": state,
        "error": error,
        # What the console banner says: ``absent`` (no license: get the free one at ``signup_url``), ``invalid``,
        # ``expired``, ``clock`` (inconsistent clock: admission paused), ``other_product`` (a token that is not an
        # EDR license), ``over_limit``, ``grace``; None when all is well.
        "banner": banner,
        "licensed": active and not foreign,
        "signup_url": s.license_signup_url,
        "plan": (lic.plan or "paid") if lic is not None else "free",
        "subject": lic.subject if lic is not None else (row.subject if row is not None else None),
        "features": lic.features if lic is not None else [],
        "seats": capacity_seats,
        "license_seats": license_seats,
        "free_seats": FREE_SEATS,
        "used": used,
        "usage": usage,
        "over_limit": over_limit,
        "over_limit_since": iso(row.over_limit_since) if row is not None else None,
        "max_organizations": lic.max_organizations if lic is not None else None,
        "kid": lic.kid if lic is not None else (row.kid if row is not None and row.token else None),
        "jti": lic.jti if lic is not None else (row.jti if row is not None and row.token else None),
        "fingerprint": fingerprint(row.token) if row is not None and row.token else None,
        "issued_at": iso(lic.issued_at) if lic is not None else None,
        "expires_at": iso(lic.expires_at) if lic is not None else None,
        "grace_days": lic.grace_days if lic is not None else None,
        "grace_until": iso(lic.grace_until) if lic is not None and lic.grace_days else None,
        "days_left": days_left,
        "installed_at": iso(row.installed_at) if row is not None and row.token else None,
        "installed_by": installer.username if installer is not None and row is not None and row.token else None,
        # deploy/.env tokens of this process (names only, never values). The intel token takes precedence over the
        # stored license; the release index token serves third-party indexes only, never the distribution server.
        "env_tokens": _env_tokens(s),
        "installation": _installation_view(row),
        "maintenance": maintenance_view(row, s, now),
        "license_version": lic.version if lic is not None else None,
        "rev": lic.rev if lic is not None else None,
        "attention": state in ("none", "grace", "expired", "invalid")
        or over_limit
        or cap.cause == "bound_elsewhere"
        or foreign
        or cap.cause == "clock"
        or seat_view["admission"]["state"] == "full",
        # Seat admission (openedr/seats.py): occupancy, capacity, the admission state with its table of visible
        # states, the observe/enforce switch and its local counters.
        "seat": seat_view,
    }


def _installation_view(row: PlatformLicense | None) -> dict[str, Any]:
    """The public identity of this installation (contract §3), or ``{"ready": False}`` before it is generated."""
    from openedr import install_identity

    ident = install_identity.current_row(row)
    return {"ready": False} if ident is None else {"ready": True, **ident.view()}


def preview(lic: License, now: datetime | None = None) -> dict[str, Any]:
    """The dry run of a pasted token (PUT ?dry_run=true): what would be installed."""
    now = now or utc_now()
    ent = entitlement(lic)
    return {
        "state": lic.state(now),
        "plan": lic.plan or "paid",
        "subject": lic.subject,
        "features": lic.features,
        "license_seats": lic.seats,
        "seats": ent.seats,
        "license_kind": ent.kind,
        "reissue_recommended": ent.reissue_recommended,
        "max_organizations": lic.max_organizations,
        "kid": lic.kid,
        "jti": lic.jti,
        "fingerprint": lic.fingerprint,
        "issued_at": iso(lic.issued_at),
        "expires_at": iso(lic.expires_at),
        "grace_days": lic.grace_days,
        "grace_until": iso(lic.grace_until) if lic.grace_days else None,
        "license_version": lic.version,
        "rev": lic.rev,
        "inst": lic.inst,
    }


def system_audit_tenant(db: Session, settings: Settings) -> uuid.UUID | None:
    """Where a system license event goes: the company's tenant in a one-company stack (its administrators read
    it in Auditoria), the platform chain in a multi-tenant one."""
    if settings.multi_tenant:
        return None
    return db.scalar(select(Tenant.id).order_by(Tenant.created_at).limit(1))


def install(db: Session, lic: License, token: str, user_id: uuid.UUID | None) -> PlatformLicense:
    row = _row(db, lock=True)
    row.token = token.strip()
    row.kid, row.jti, row.subject = lic.kid, lic.jti, lic.subject
    row.installed_by, row.installed_at = user_id, utc_now()
    row.updated_at = utc_now()
    record_revision(db, lic)
    db.flush()
    return row


def remove(db: Session) -> dict[str, Any] | None:
    """Forget the stored license; what it was (for the audit), or None when there was none."""
    row = _row(db, lock=True)
    if not row.token:
        return None
    was = {"kid": row.kid, "jti": row.jti, "subject": row.subject, "fingerprint": fingerprint(row.token)}
    row.token = row.kid = row.jti = row.subject = None
    row.installed_by = row.installed_at = None
    row.updated_at = utc_now()
    db.flush()
    return was


def check_limit(db: Session, settings: Settings | None = None, now: datetime | None = None) -> dict[str, Any]:
    """The status, after recording a crossing of the seat limit: ``license.over_limit`` once when the agents go
    over the seats, ``license.within_limit`` once when they are back under. Only alerts: nothing is blocked.
    Takes the row lock only on a transition (concurrent callers record it once). The caller commits."""
    s = settings or get_settings()
    view = status(db, s, now)
    row = db.get(PlatformLicense, 1)
    was_over = row is not None and row.over_limit_since is not None
    if view["over_limit"] == was_over:
        return view
    row = _row(db, lock=True)
    db.refresh(row)
    view = status(db, s, now)
    over, was_over = view["over_limit"], row.over_limit_since is not None
    if over == was_over:
        return view
    row.over_limit_since = (now or utc_now()) if over else None
    row.updated_at = utc_now()
    audit.record(
        db,
        action="license.over_limit" if over else "license.within_limit",
        actor_type="system",
        actor_id="license",
        tenant_id=system_audit_tenant(db, s),
        target_type="platform_license",
        target_id=view["jti"] or "free",
        detail={"used": view["used"], "seats": view["seats"], "plan": view["plan"], "state": view["state"]},
    )
    db.flush()
    view["over_limit_since"] = iso(row.over_limit_since)
    return view
