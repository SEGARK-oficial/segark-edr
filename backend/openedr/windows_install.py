"""Windows agent installation (contract C2, revised 2026-10-25): generic MSI + the install link's secret.

The MSI (``OpenEDRAgent-<v>-windows-x86_64.msi``, built and Authenticode-signed by the agent's CI) is the same
for every tenant. The administrator runs::

    msiexec /i OpenEDRAgent-<v>-windows-x86_64.msi OPENEDR_SERVER=https://host[:port] OPENEDR_PIN=<64 hex SPKI>
            OPENEDR_TOKEN=<install link secret> /qn /l*v openedr-install.log

and the MSI's ``openedr-setup.exe provision`` (SYSTEM custom action) claims its provisioning document from the
gateway, TLS pinned to ``OPENEDR_PIN``:

``POST /install/windows/claim`` ``{"token","hostname","machine_id","os_version","is_server","arch","msi_version"}``

* the link must be usable exactly like for ``GET /install/<secret>.sh`` (active, not revoked nor expired,
  ``max_uses``, its token and tenant usable); every other case is the same 404 as an unknown path;
* one use of the link is counted, a single-use install grant is minted (valid until the link or its token
  expires, like the full installer's), the claim is audited (``install_link.windows_claim``);
* the ``provision`` document (gateway, CA, pins, tenant, grant, keyrings, app ids; no release: the binaries come
  in the MSI) is signed by the signer's install-provision key (Ed25519 over the exact bytes; its own purpose,
  ``OPENEDR_SIGNER_INSTALL_PROVISION_KEY``) and returned as
  ``{"provision":"<base64>","sig":"<128 hex>","key_id":"<16 hex>","public_key_hex":"<64 hex>"}``.

The signature comes from the signer (the platform never holds a private key): the gateway writes a ``pending``
``install_provision`` row with the document, wakes the signer and waits for it (``SIGN_TIMEOUT_S``). The row's
bytes hold the grant secret: they are erased as soon as the answer is built or the claim gave up. When the
signer cannot sign (key not configured, timeout, refusal), the use is given back, the grant expired at once and
the claim answers 503 with ``Retry-After``: the setup exits 20 and the MSI rolls back. Any other failure after the
use was taken is undone the same way (``_give_back``, idempotent: a row holds its document exactly while its claim
is unfinished), and a claim nobody finished (the gateway died) is undone by :func:`sweep_abandoned`.
"""

import base64
import hashlib
import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, text

from openedr import audit, platform_keys, release_rings, seats
from openedr.credentials import hash_credential, new_credential
from openedr.db import session_scope
from openedr.install_links import ACTIVE, link_status, secret_digest
from openedr.install_script import GRANT_PREFIX, InstallerNotReady, Site, build_site
from openedr.logs import log_event
from openedr.models import EnrollmentToken, InstallGrant, InstallLink, InstallProvision, Tenant
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

# App ids of the commands a Windows agent takes (contract C4).
WINDOWS_APP_IDS = ["CORE", "ISOLATION", "LiveQuery", "AV", "LiveTerminal"]
SIGN_TIMEOUT_S = 10.0
POLL_S = 0.1
RETRY_AFTER_S = 30
AUDIT_ACTION = "install_link.windows_claim"
# A claim still holding its document this long after it was written was never finished (the gateway died or lost
# the database between the request and the answer): sweep_abandoned gives it back. Far above SIGN_TIMEOUT_S; the
# signer itself stops signing a request after two minutes (signer/src/db.rs PROVISION_EXPIRE).
ABANDONED_AFTER_S = 60
logger = logging.getLogger("openedr.windows_install")


class ClaimBody(BaseModel):
    """The setup's claim. Unknown fields are ignored (forward compatibility)."""

    model_config = ConfigDict(extra="ignore")
    token: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    machine_id: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=64)
    is_server: bool | None = None
    arch: str | None = Field(default=None, max_length=32)
    msi_version: str | None = Field(default=None, max_length=64)
    capabilities: list[str] = Field(default_factory=list, max_length=8)

    @field_validator("capabilities")
    @classmethod
    def _capabilities(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)) or any(
            not item or len(item) > 64 or not item.isascii() or any(not (c.isalnum() or c in "-_.") for c in item)
            for item in value
        ):
            raise ValueError("invalid capabilities")
        return value

    @field_validator("hostname", "machine_id", "os_version", "arch", "msi_version")
    @classmethod
    def _printable(cls, value: str | None) -> str | None:
        if value is not None and not value.isprintable():
            raise ValueError("must be printable text")
        return value


class ClaimRefused(Exception):
    """The uniform 404 (unknown, revoked, expired or exhausted link; the reason is only audited)."""


class ClaimSeatRefused(Exception):
    """Indicative seat preflight (openedr/seats.py, enforce mode): the platform would refuse a new endpoint now.
    Raised BEFORE the link's use is taken and the grant minted, so nothing has to be given back. ``decision.error()``
    is the 409 / 503 the setup receives (it exits with its network error, never "token refused": the link is fine)."""

    def __init__(self, decision: seats.Decision) -> None:
        super().__init__(decision.verdict)
        self.decision = decision


class ClaimUnavailable(Exception):
    """503 + Retry-After: the platform cannot answer now (site not configured, signer unavailable or refusing)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Claimed:
    answer: dict[str, str]
    grant_id: uuid.UUID
    link_id: uuid.UUID


def _keyring(site: Site, path: str) -> Any:
    return json.loads(site.files[path][0])


def build_document(
    *,
    site: Site,
    grant_id: uuid.UUID,
    grant_token: str,
    tenant: str,
    link_name: str,
    expires_at: datetime,
    generated_at: datetime,
    ring: str | None,
    capabilities: list[str] | None = None,
) -> bytes:
    """The contract C2 ``provision`` document, compact UTF-8 JSON. The keyrings are the ones the Linux script
    installs (sitebundle.site_files)."""
    doc = {
        "v": 1,
        "gateway_url": site.gateway_url,
        "ca_pem": site.ca_pem,
        "spki_pins": list(site.pins),
        "tenant": tenant,
        "link_name": link_name,
        "grant_id": str(grant_id),
        "grant_token": grant_token,
        "expires_at": iso(expires_at),
        "generated_at": iso(generated_at),
        "ring": ring,
        "keyrings": {
            "actions": _keyring(site, "etc/agentd-action-keys.json"),
            "policy": _keyring(site, "etc/policy-keys.json"),
            "sus": _keyring(site, "etc/trust/sus-keys.json"),
        },
        "app_ids": list(WINDOWS_APP_IDS),
        "agent_overlay": None,
    }
    # Legacy setup denies unknown fields in keyrings. Only a client explicitly negotiating
    # this capability receives vendor keys; the SUS/platform key is never a vendor anchor.
    if "windows-msi-updates-v1" in (capabilities or []):
        keys = get_settings().agent_release_public_keys
        if keys:
            doc["keyrings"]["release"] = {
                "keys": [
                    {"key_id": hashlib.sha256(bytes.fromhex(key)).hexdigest()[:16], "public_key_hex": key}
                    for key in dict.fromkeys(keys)
                ],
                "revoked_key_ids": [],
            }
    return json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode()


def verify_answer(answer: dict[str, str], trusted_public_keys: list[str] | None = None) -> dict[str, Any]:
    """What the setup does (contract C2): ``sig`` verifies the decoded ``provision`` bytes with ``public_key_hex``,
    whose C2 id is ``key_id``, and that key is in ``trusted_public_keys`` when given. Returns the document;
    ValueError otherwise."""
    key = answer["public_key_hex"]
    if trusted_public_keys is not None and key not in trusted_public_keys:
        raise ValueError("the provision key is not trusted")
    if platform_keys.install_provision_key_id(key) != answer["key_id"]:
        raise ValueError("key_id is not the C2 id of public_key_hex")
    raw = base64.b64decode(answer["provision"], validate=True)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(answer["sig"]), raw)
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("the provision signature does not verify") from exc
    doc: dict[str, Any] = json.loads(raw)
    return doc


def trusted_keys() -> list[str]:
    """The install-provision public keys this platform's signer exported (current first)."""
    keys = platform_keys.install_provision_keys(Path(get_settings().keyrings_dir))
    return [k["public_key_hex"] for k in ([keys["current"]] if keys["current"] else []) + keys["reserve"]]


def _audit(
    db: Any, link: InstallLink, ip: str | None, outcome: str, detail: dict[str, Any], *, actor_type: str = "host"
) -> None:
    audit.record(
        db,
        action=AUDIT_ACTION,
        actor_type=actor_type,
        actor_id=None,
        tenant_id=link.tenant_id,
        outcome=outcome,
        target_type="install_link",
        target_id=str(link.id),
        ip=ip,
        detail=detail,
    )


def _host_detail(body: ClaimBody) -> dict[str, Any]:
    return {
        "hostname": (body.hostname or "")[:64] or None,
        "os_version": body.os_version,
        "is_server": body.is_server,
        "arch": body.arch,
        "msi_version": body.msi_version,
    }


def _lock(
    db: Any, request_id: uuid.UUID, grant_id: uuid.UUID, link_id: uuid.UUID
) -> tuple[InstallGrant | None, InstallLink | None, InstallProvision | None]:
    """The claim's rows, locked in the order of ``POST /enroll`` (gateway/identity._grant_token: grant, then link,
    then the enrollment token, which nothing here needs) followed by the Windows row. The signer locks only the
    ``install_provision`` row and revocations only the link or the token, so no cycle is possible."""
    fresh = {"populate_existing": True}
    grant = db.execute(
        select(InstallGrant).where(InstallGrant.id == grant_id).with_for_update().execution_options(**fresh)
    ).scalar_one_or_none()
    link = db.execute(
        select(InstallLink).where(InstallLink.id == link_id).with_for_update().execution_options(**fresh)
    ).scalar_one_or_none()
    row = db.execute(
        select(InstallProvision).where(InstallProvision.id == request_id).with_for_update().execution_options(**fresh)
    ).scalar_one_or_none()
    return grant, link, row


def _give_back(
    db: Any,
    grant: InstallGrant | None,
    link: InstallLink | None,
    row: InstallProvision | None,
    *,
    ip: str | None,
    reason: str,
    row_error: str,
    detail: dict[str, Any],
    actor_type: str = "host",
) -> bool:
    """Undo a claim that will never be answered: the document (it holds the grant secret) is erased, the row is
    ``failed`` (a row is ``signed`` only when its document was handed out), the grant expires at once and the
    link's use is given back, audited. Idempotent: ``payload`` is not NULL exactly while the claim is unfinished
    (every way of finishing it erases the document in the same transaction), so a second call (the sweeper after a
    slow claim, a claim after the sweeper) gives nothing back twice. Returns whether it did anything."""
    if row is None or row.payload is None:
        return False
    row.payload = None
    if row.status != "failed":  # pending, or signed but never handed out
        row.status, row.error = "failed", row_error[:128]
    now = utc_now()
    if grant is not None and grant.used_at is None and to_utc(grant.expires_at) > now:
        grant.expires_at = now  # never handed out: nobody may use it
    if link is not None:
        link.uses = max(0, link.uses - 1)
        _audit(db, link, ip, "denied", {"grant": str(row.grant_id), "reason": reason, **detail}, actor_type=actor_type)
    return True


def _log_failure(message: str, exc: BaseException, request_id: uuid.UUID | None = None) -> None:
    # The exception's type only: its text or traceback may quote SQL parameters, and the claim's rows hold the
    # document with the grant secret.
    fields: dict[str, object] = {"error": type(exc).__name__}
    if request_id is not None:
        fields["install_provision_id"] = str(request_id)
    log_event(logger, logging.ERROR, message, **fields)


def _abandon(body: ClaimBody, ip: str | None, request_id: uuid.UUID, grant_id: uuid.UUID, link_id: uuid.UUID) -> None:
    """A claim that failed after it took the link's use (a database error while waiting, a dead thread): the same
    give-back as a signer timeout. Best effort: when even this fails, :func:`sweep_abandoned` finishes the row
    later (its document is still there, which is how it knows)."""
    try:
        with session_scope() as db:
            grant, link, row = _lock(db, request_id, grant_id, link_id)
            _give_back(
                db, grant, link, row, ip=ip, reason="internal_error", row_error="api_error", detail=_host_detail(body)
            )
    except Exception as exc:  # noqa: BLE001 - never mask the claim's own error (logged by type)
        _log_failure("could not give back a failed Windows claim", exc, request_id)


def sweep_abandoned(now: datetime | None = None, limit: int = 100) -> int:
    """Finish the claims nobody finished (the gateway died or lost the database between the request and the
    answer): rows older than ``ABANDONED_AFTER_S`` that still hold their document are given back like a signer
    timeout (``reason`` ``abandoned``). Called by the API's periodic maintenance; returns how many."""
    cutoff = (now or utc_now()) - timedelta(seconds=ABANDONED_AFTER_S)
    with session_scope() as db:
        stale = db.execute(
            select(InstallProvision.id, InstallProvision.grant_id, InstallProvision.link_id)
            .where(InstallProvision.payload.is_not(None), InstallProvision.created_at < cutoff)
            .order_by(InstallProvision.created_at)
            .limit(limit)
        ).all()
    done = 0
    for request_id, grant_id, link_id in stale:
        with session_scope() as db:
            grant, link, row = _lock(db, request_id, grant_id, link_id)
            if row is not None and to_utc(row.created_at) < cutoff:
                done += _give_back(
                    db,
                    grant,
                    link,
                    row,
                    ip=None,
                    reason="abandoned",
                    row_error="abandoned",
                    detail={},
                    actor_type="system",
                )
    return done


def claim(
    body: ClaimBody,
    ip: str | None,
    *,
    timeout_s: float = SIGN_TIMEOUT_S,
    poll_s: float = POLL_S,
    sleep: Callable[[float], None] = time.sleep,
) -> Claimed:
    """``POST /install/windows/claim`` (see the module docstring). Raises ClaimRefused (404) or
    ClaimUnavailable (503)."""
    digest = secret_digest(body.token)
    if digest is None:
        raise ClaimRefused
    try:
        request_id, grant_id, link_id = _request(body, ip, digest)
    except (ClaimRefused, ClaimUnavailable, ClaimSeatRefused):
        raise
    except Exception as exc:
        # Nothing was taken (the transaction rolled back; an ambiguous commit is left to sweep_abandoned).
        _log_failure("Windows claim failed before its request was written", exc)
        raise ClaimUnavailable("internal_error", "the claim failed, retry later") from exc

    # From here the use is taken and the grant exists: any failure (a database error while polling, a dead
    # worker thread) must give them back and erase the document, exactly like a signer timeout.
    try:
        deadline = time.monotonic() + timeout_s
        while True:
            with session_scope() as db:
                row = db.get(InstallProvision, request_id)
                state = row.status if row is not None else "failed"
            if state != "pending" or time.monotonic() >= deadline:
                break
            sleep(poll_s)
        return _answer(body, ip, request_id, grant_id, link_id)
    except ClaimUnavailable:
        raise
    except Exception as exc:
        _log_failure("Windows claim failed after taking a use; giving it back", exc, request_id)
        _abandon(body, ip, request_id, grant_id, link_id)
        raise ClaimUnavailable("internal_error", "the claim failed, retry later") from exc


def _request(body: ClaimBody, ip: str | None, digest: str) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """Check the link, take one use, mint the grant and write the ``pending`` document for the signer (one
    transaction, under the link's row lock). Returns the request, grant and link ids."""
    now = utc_now()
    with session_scope() as db:
        link = db.execute(
            select(InstallLink).where(InstallLink.secret_digest == digest).with_for_update()
        ).scalar_one_or_none()
        if link is None:
            raise ClaimRefused
        token = db.get(EnrollmentToken, link.enrollment_token_id)
        tenant = db.get(Tenant, link.tenant_id)
        status = link_status(link, token, tenant, now)
        if status != ACTIVE:
            _audit(db, link, ip, "denied", {"reason": status, **_host_detail(body)})
            db.commit()
            raise ClaimRefused
        assert token is not None and tenant is not None  # link_status checked both
        refusal = seats.preflight(db, link.tenant_id, body.machine_id, "preflight_windows")
        if refusal is not None:
            _audit(db, link, ip, "denied", {"reason": "seat_preflight", "verdict": refusal.verdict})
            db.commit()
            raise ClaimSeatRefused(refusal)
        try:
            site = build_site(get_settings())
        except InstallerNotReady as exc:
            raise ClaimUnavailable("installer_unavailable", "installer not available, retry later") from exc
        ring = release_rings.install_plan(db, link.tenant_id, token.group_name).url_ring
        expires_at = to_utc(link.expires_at)
        if token.expires_at is not None:
            expires_at = min(expires_at, to_utc(token.expires_at))
        grant_secret = new_credential(GRANT_PREFIX)
        grant = InstallGrant(
            tenant_id=link.tenant_id,
            link_id=link.id,
            token_hash=hash_credential(grant_secret),
            expires_at=expires_at,
            allowed_sha256=[],
        )
        db.add(grant)
        db.flush()
        document = build_document(
            site=site,
            grant_id=grant.id,
            grant_token=grant_secret,
            tenant=tenant.slug,
            link_name=link.name,
            expires_at=expires_at,
            generated_at=now,
            ring=ring,
            capabilities=body.capabilities,
        )
        del grant_secret
        request = InstallProvision(
            tenant_id=link.tenant_id,
            link_id=link.id,
            grant_id=grant.id,
            payload=document,
            payload_sha256=hashlib.sha256(document).hexdigest(),
        )
        del document
        db.add(request)
        # The use is taken now, under the link's row lock: concurrent claims never pass max_uses. It is given
        # back if the claim is not answered.
        link.uses += 1
        link.last_used_at, link.last_used_ip = now, ip
        db.flush()
        db.execute(text("SELECT pg_notify('openedr_sign', 'install_provision')"))
        return request.id, grant.id, link.id


def _answer(body: ClaimBody, ip: str | None, request_id: uuid.UUID, grant_id: uuid.UUID, link_id: uuid.UUID) -> Claimed:
    """The claim's last transaction: the signed document handed out (and erased), or everything given back."""
    with session_scope() as db:
        grant, link, row = _lock(db, request_id, grant_id, link_id)
        if row is None or link is None or row.payload is None:
            # Already finished by someone else (sweep_abandoned, after a claim this slow): it gave the use back.
            raise ClaimUnavailable("abandoned", "the claim took too long, retry later")
        raw, answer, code = row.payload, None, None
        if row.status == "signed" and row.signature and row.key_id and row.public_key_hex:
            answer = {
                "provision": base64.b64encode(raw).decode("ascii"),
                "sig": row.signature,
                "key_id": row.key_id,
                "public_key_hex": row.public_key_hex,
            }
            try:
                verify_answer(answer, trusted_keys())
            except ValueError:
                answer, code = None, "signature_invalid"
        elif row.status == "pending":
            code = "signer_timeout"
        else:
            code = row.error or "failed"
        if answer is None:
            code = code or "failed"
            row_error = "api_timeout" if code == "signer_timeout" else code
            _give_back(db, grant, link, row, ip=ip, reason=code, row_error=row_error, detail=_host_detail(body))
            db.commit()
            raise ClaimUnavailable(code, "the provisioning document could not be signed, retry later")
        row.payload = None  # never kept: it holds the grant secret
        _audit(
            db,
            link,
            ip,
            "success",
            {
                "grant": str(grant_id),
                "uses": link.uses,
                "key_id": row.key_id,
                "provision_sha256": row.payload_sha256,
                **_host_detail(body),
            },
        )
    return Claimed(answer=answer, grant_id=grant_id, link_id=link_id)
