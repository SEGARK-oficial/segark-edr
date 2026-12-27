"""Bundle import (docs/licensing-contract-v2.md §5): the portal's answer to an offline request, carried as a file.

``segark-edr-bundle.json``::

    {"v":1,"kind":"segark-edr-bundle","install_id":"<uuid>","issued_at":"<RFC3339>",
     "license":"<JWS v2>","maintenance":"<JWS>","keys":{"<kid>":"<PEM>"}}

:func:`plan` verifies EVERYTHING without writing (the same checks as the connected flow: license v2 with its binding and
revision, the maintenance credential, the keys) and returns what would change (seats, validity, maintenance window,
rev); :func:`apply` stores it under the installation lock and the console confirms between the two. Nothing here touches
the network; connected licensing also verifies the same bundle before applying it.

Keys (``keys``): a bundle only ADDS public keys, never replaces a trusted one. This installation has no signed chain for
a new key, so what a bundle may add is limited to what it cannot abuse: **maintenance** keys (kid prefix
``segark-maint-``), which only decide which bearer the release importer sends to the distribution server (the server
validates it, and the releases themselves are verified with the release keys). A license key is never added by a bundle
(it would let the bundle forge capacity): a new license kid arrives through ``OPENEDR_LICENSE_PUBLIC_KEYS`` /
``OPENEDR_LICENSE_KEYRING_DIR`` or a platform release, and the preview lists it as ignored.
"""

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from openedr import audit, install_identity, licensing, seats
from openedr.models import PlatformLicense
from openedr.settings import Settings, get_settings
from openedr.timeutil import iso, utc_now

logger = logging.getLogger("openedr.license_bundle")

BUNDLE_KIND = "segark-edr-bundle"
MAX_BUNDLE_BYTES = 64 * 1024
MAX_KEYS = 16


class BundleError(ValueError):
    """The bundle cannot be imported. ``code`` is stable (the console translates it); the message never has a token."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Plan:
    license: licensing.License
    license_token: str = field(repr=False)
    maintenance: licensing.Maintenance | None
    maintenance_token: str | None = field(repr=False)
    accepted_keys: dict[str, str]
    ignored_keys: list[dict[str, str]]
    issued_at: datetime | None
    diff: dict[str, Any]


def parse(raw: bytes | str | dict[str, Any]) -> dict[str, Any]:
    """The bundle document, structurally checked (nothing is verified cryptographically yet)."""
    if isinstance(raw, dict):
        doc: Any = raw
    else:
        data = raw.encode() if isinstance(raw, str) else raw
        if len(data) > MAX_BUNDLE_BYTES:
            raise BundleError("too_large", f"a bundle is at most {MAX_BUNDLE_BYTES} bytes")
        try:
            doc = json.loads(data)
        except (ValueError, RecursionError) as exc:
            raise BundleError("not_json", "the bundle is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("kind") != BUNDLE_KIND or doc.get("v") != 1:
        raise BundleError("not_a_bundle", f"not a {BUNDLE_KIND} v1 document")
    try:
        install_id = str(uuid.UUID(str(doc.get("install_id"))))
    except ValueError as exc:
        raise BundleError("not_a_bundle", "install_id must be a UUID") from exc
    token = doc.get("license")
    if not isinstance(token, str) or not token.strip():
        raise BundleError("not_a_bundle", "the bundle has no license")
    maintenance = doc.get("maintenance")
    if maintenance is not None and not isinstance(maintenance, str):
        raise BundleError("not_a_bundle", "maintenance must be a string")
    keys = doc.get("keys") if doc.get("keys") is not None else {}
    if (
        not isinstance(keys, dict)
        or len(keys) > MAX_KEYS
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in keys.items())
    ):
        raise BundleError("not_a_bundle", f"keys must be an object of at most {MAX_KEYS} {{kid: PEM}}")
    issued = doc.get("issued_at")
    if issued is not None and licensing.parse_rfc3339(issued) is None:
        raise BundleError("not_a_bundle", "issued_at must be an RFC 3339 timestamp")
    return {
        "install_id": install_id,
        "license": token.strip(),
        "maintenance": (maintenance or "").strip() or None,
        "keys": dict(keys),
        "issued_at": licensing.parse_rfc3339(issued) if issued else None,
    }


def _license_side(lic: licensing.License | None, now: datetime) -> dict[str, Any]:
    if lic is None:
        return {"present": False}
    ent = licensing.entitlement(lic)
    return {
        "present": True,
        "jti": lic.jti,
        "plan": lic.plan,
        "seats": ent.seats,
        "rev": lic.rev,
        "state": lic.state(now),
        "expires_at": iso(lic.expires_at),
        "grace_until": iso(lic.grace_until) if lic.grace_days else None,
        "version": lic.version,
    }


def _maintenance_side(cred: licensing.Maintenance | None, now: datetime) -> dict[str, Any]:
    if cred is None:
        return {"present": False}
    return {
        "present": True,
        "jti": cred.jti,
        "state": cred.state(now),
        "window_ends_at": iso(cred.expires_at),
        "published_until": iso(cred.published_until),
        "scope": list(cred.scope),
    }


def plan(
    db: Session, raw: bytes | str | dict[str, Any], *, settings: Settings | None = None, now: datetime | None = None
) -> Plan:
    """Verify a bundle against this installation and describe what importing it would change. Writes nothing (the
    identity must already exist: the request that produced the bundle created it)."""
    s = settings or get_settings()
    now = now or utc_now()
    doc = parse(raw)
    row = db.get(PlatformLicense, 1)
    ident = install_identity.current(db)
    if ident is None:
        raise BundleError("no_identity", "this installation has no identity yet: generate the request first")
    if doc["install_id"] != str(ident.install_id):
        raise BundleError("wrong_installation", "the bundle was issued for another installation")

    try:
        lic = licensing.verify(doc["license"], keys=licensing.keyring(s), now=now)
    except licensing.LicenseError as exc:
        raise BundleError(f"license_{exc.kind}", f"license: {exc}") from exc
    if lic.version != 2:
        raise BundleError("license_not_v2", "the bundle's license must be a contract-v2 license (ver 2)")
    try:
        licensing.check_importable(db, lic)
    except licensing.LicenseError as exc:
        raise BundleError(f"license_{exc.kind}", f"license: {exc}") from exc

    # Keys: maintenance keys are added; known ones are no-ops; anything else is listed and ignored.
    trusted_license = licensing.keyring(s)
    learned: dict[str, str] = dict(row.trusted_keys or {}) if row is not None else {}
    accepted: dict[str, str] = {}
    ignored: list[dict[str, str]] = []
    for kid, pem in doc["keys"].items():
        try:
            new_key = licensing.load_public_key(pem)
            licensing.check_public_key(kid, pem)
        except (TypeError, ValueError):
            ignored.append({"kid": kid[:64], "reason": "not an Ed25519 public key in PEM"})
            continue
        if kid.startswith(licensing.MAINTENANCE_KID_PREFIX):
            current = licensing.maintenance_keyring(s, learned).get(kid)
            if current is not None and licensing.public_bytes(current) != licensing.public_bytes(new_key):
                ignored.append({"kid": kid, "reason": "a different key with this kid is already trusted"})
            elif current is None:
                accepted[kid] = pem
        elif kid in trusted_license:
            if licensing.public_bytes(trusted_license[kid]) != licensing.public_bytes(new_key):
                ignored.append({"kid": kid, "reason": "a different key with this kid is already trusted"})
        else:
            ignored.append(
                {"kid": kid, "reason": "license keys are not added by a bundle (OPENEDR_LICENSE_PUBLIC_KEYS)"}
            )

    cred: licensing.Maintenance | None = None
    if doc["maintenance"]:
        try:
            cred = licensing.verify_maintenance(
                doc["maintenance"],
                keys=licensing.maintenance_keyring(s, {**learned, **accepted}),
                local=(str(ident.install_id), ident.fingerprint),
                now=now,
            )
        except licensing.LicenseError as exc:
            raise BundleError(f"maintenance_{exc.kind}", f"maintenance credential: {exc}") from exc
        if cred.subject != lic.subject:
            raise BundleError("maintenance_invalid", "maintenance credential: sub differs from the license's")
        before_cred = licensing.maintenance_state(row, s, now)
        if (
            before_cred is not None
            and cred.expires_at < before_cred.expires_at
            and cred.published_until < before_cred.published_until
        ):
            raise BundleError("maintenance_stale_revision", "maintenance credential: older than the installed one")

    before_lic: licensing.License | None = None
    if row is not None and row.token:
        try:
            before_lic = licensing.verify(row.token, keys=licensing.keyring(s), now=now, accept_expired=True)
        except licensing.LicenseError:
            before_lic = None
    cap = seats.capacity(row, s, now)
    used = seats.used_seats(db)
    after_seats = licensing.entitlement(lic).seats
    before = {**_license_side(before_lic, now), "seats": cap.seats}
    after = _license_side(lic, now)
    before_m = _maintenance_side(licensing.maintenance_state(row, s, now), now)
    after_m = _maintenance_side(cred, now) if cred is not None else before_m
    warnings: list[str] = []
    if used > after_seats:
        warnings.append("seats_below_use")  # the fleet stays protected; only new enrollments wait
    if lic.state(now) == "grace":
        warnings.append("license_in_grace")
    if doc["maintenance"] is None:
        warnings.append("no_maintenance_credential")
    diff = {
        "license": {"before": before, "after": after},
        "maintenance": {"before": before_m, "after": after_m},
        "seats_in_use": used,
        "keys_added": sorted(accepted),
        "keys_ignored": ignored,
        "warnings": warnings,
        "changed": {
            "seats": before.get("seats") != after["seats"],
            "validity": before.get("expires_at") != after["expires_at"],
            "maintenance_window": before_m.get("window_ends_at") != after_m.get("window_ends_at"),
            "rev": before.get("rev") != after["rev"],
        },
    }
    return Plan(
        license=lic,
        license_token=doc["license"],
        maintenance=cred,
        maintenance_token=doc["maintenance"],
        accepted_keys=accepted,
        ignored_keys=ignored,
        issued_at=doc["issued_at"],
        diff=diff,
    )


def apply(
    db: Session,
    prepared: Plan,
    *,
    user_id: uuid.UUID | None,
    tenant_id: uuid.UUID | None,
    ip: str | None,
    operator: str | None = None,
    connected: bool = False,
) -> dict[str, Any]:
    """Store a verified bundle: license (with its revision), maintenance credential and added keys, audited as
    ``license.bundle_import``. The installation lock is taken first and the revision is checked again under it (two
    imports racing cannot both pass). The caller runs ``licensing.check_limit`` and commits."""
    row = seats.lock_installation(db)
    if operator and tenant_id is None:
        tenant_id = licensing.system_audit_tenant(db, get_settings())
    try:
        licensing.check_importable(db, prepared.license)
    except licensing.LicenseError as exc:
        raise BundleError(f"license_{exc.kind}", f"license: {exc}") from exc
    previous = licensing.fingerprint(row.token) if row.token else None
    licensing.install(db, prepared.license, prepared.license_token, user_id)
    if not connected:
        # Importing a file is always the isolated workflow (console and CLI).
        from openedr import license_sync

        license_sync.configure(row, False)
        db.flush()
    if prepared.maintenance is not None and prepared.maintenance_token:
        licensing.install_maintenance(db, prepared.maintenance, prepared.maintenance_token)
    if prepared.accepted_keys:
        row.trusted_keys = {**(row.trusted_keys or {}), **prepared.accepted_keys}
    lic = prepared.license
    audit.record(
        db,
        action="license.bundle_import",
        actor_type="operator" if operator else "user",
        actor_id=operator or str(user_id),
        tenant_id=tenant_id,
        target_type="platform_license",
        target_id=lic.jti or lic.fingerprint,
        ip=ip,
        detail={
            "jti": lic.jti,
            "rev": lic.rev,
            "plan": lic.plan,
            "seats": licensing.entitlement(lic).seats,
            "expires_at": iso(lic.expires_at),
            "replaced": previous,
            "maintenance_jti": prepared.maintenance.jti if prepared.maintenance else None,
            "maintenance_window_ends_at": iso(prepared.maintenance.expires_at) if prepared.maintenance else None,
            "keys_added": sorted(prepared.accepted_keys),
            "keys_ignored": [k["kid"] for k in prepared.ignored_keys],
            "changed": prepared.diff["changed"],
        },
    )
    return prepared.diff
