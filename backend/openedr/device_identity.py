"""Device identity: Ed25519 proof of possession on session refresh and clone detection.

Agent contract ``docs/contratos/identidade-dispositivo.md`` (agent package D); docs/features/device-identity.md.

* **Key.** The agent generates an Ed25519 key on the host and sends the public half at enrollment
  (``device_public_key``). An agent enrolled before that registers it late: its first valid proof carries the
  public key and is self-verifying (trust on first use, ``key_source = 'late'``).
* **Proof of possession.** Every ``POST /devices/{id}/session`` of a device with a registered key must carry
  ``pop`` signed by it, its ``ts`` within ``agent_pop_window_s`` of the server clock and its ``nonce`` never
  seen in that window. A copied ``credentials.json`` (the bearer alone) no longer renews the session. Refusals
  are 401 with a ``pop_*`` code (the agent tells them from a credential 401): ``pop_clock`` and ``pop_replay``
  are transient for the agent; ``pop_required``, ``pop_invalid`` and ``pop_key_mismatch`` are not.
* **Clone.** The proof carries per-component fingerprint hashes (machine-id, DMI product_uuid, physical MACs);
  an unreadable component is absent and never counts. The baseline differs when a component readable on both
  sides changed, or every MAC did (a NIC added or removed keeps one in common). A first difference only flags
  ``fingerprint_changed`` (hardware swap, alert, operator re-baselines). The baseline seen again around the
  same time as the different fingerprint is two live copies of one image: ``cloned``. The copy (the different
  fingerprint) then gets ``410 {"code": "cloned"}``; the original, if a copy took its session, recovers it.
* **Limit.** A golden image copied after enrollment carries the key too: the proof cannot tell the copies
  apart, only the fingerprints can, and a malicious holder of the key can forge them. The fingerprint is for
  accidental clones, not a security boundary.
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr import alerts, audit
from openedr.models import Device, DeviceIdentity, DevicePopNonce
from openedr.timeutil import iso, to_utc

HEX16 = r"^[0-9a-f]{32}$"
HEX32 = r"^[0-9a-f]{64}$"
MAX_MACS = 64
CLONED = "cloned"  # 410 code to the copy (agent GoneCode::Cloned)
STATE_OK = "ok"
STATE_CHANGED = "fingerprint_changed"
STATE_CLONED = "cloned"


class Components(BaseModel):
    """Per-component fingerprint hashes (32 hex each); an absent component was unreadable on the host."""

    model_config = ConfigDict(extra="ignore")
    machine_id: str | None = Field(default=None, pattern=HEX16)
    product_uuid: str | None = Field(default=None, pattern=HEX16)
    macs: list[str] = Field(default_factory=list, max_length=MAX_MACS)

    @field_validator("macs")
    @classmethod
    def _macs(cls, value: list[str]) -> list[str]:
        if any(not re.fullmatch(HEX16, m) for m in value):
            raise ValueError("macs must be 32 hex digests")
        return sorted(set(value))

    def fingerprint(self) -> str:
        """The composite fingerprint the agent signs (contract §2.1)."""
        canonical = (
            f"agent-sensor/fingerprint/v2\nmachine_id={self.machine_id or ''}\n"
            f"product_uuid={self.product_uuid or ''}\nmacs={','.join(self.macs)}"
        )
        return hashlib.sha256(canonical.encode()).hexdigest()[:32]

    def stored(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


class PopBody(BaseModel):
    """``pop`` of ``POST /devices/{id}/session``: v2 (public key and components) or v1 (agent of 2026-11-01)."""

    model_config = ConfigDict(extra="ignore")
    v: Literal[1, 2] = 1
    public_key: str | None = Field(default=None, pattern=HEX32)
    ts: int = Field(ge=0, le=2**40)
    nonce: str = Field(min_length=16, max_length=64, pattern=r"^[0-9a-f]+$")
    boot_id: str = Field(default="", max_length=64)
    fingerprint: str = Field(pattern=HEX16)
    components: Components | None = None
    fingerprint_changed: bool = False  # informational only: never trusted (not part of the verdict)
    sig: str = Field(pattern=r"^[0-9a-f]{128}$")


def message(device_id: str, pop: PopBody) -> bytes:
    if pop.v == 2:
        return (
            f"agent-sensor/session-pop/v2\n{device_id}\n{pop.public_key}\n{pop.ts}\n{pop.nonce}\n"
            f"{pop.boot_id}\n{pop.fingerprint}"
        ).encode()
    return f"agent-sensor/session-pop/v1\n{device_id}\n{pop.ts}\n{pop.nonce}\n{pop.boot_id}\n{pop.fingerprint}".encode()


def valid_signature(public_key_hex: str, device_id: str, pop: PopBody) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(pop.sig), message(device_id, pop)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def compare(base: dict[str, Any] | None, now: dict[str, Any] | None) -> Literal["same", "changed", "unknown"]:
    """Same rule as the agent (contract §3): an absent component never counts; MACs differ only when both
    sets are non-empty and disjoint."""
    if not base or now is None:
        return "unknown"
    comparable = False
    changed = False
    for name in ("machine_id", "product_uuid"):
        a, b = base.get(name), now.get(name)
        if a and b:
            comparable = True
            changed |= a != b
    base_macs, now_macs = set(base.get("macs") or []), set(now.get("macs") or [])
    if base_macs and now_macs:
        comparable = True
        changed |= not (base_macs & now_macs)
    if not comparable:
        return "unknown"
    return "changed" if changed else "same"


def rebaselined(base: dict[str, Any] | None, now: dict[str, Any]) -> dict[str, Any]:
    """The operator accepts the current hardware: its components, with the MACs of both (a dock that comes and
    goes stays matching)."""
    merged = dict(now)
    macs = set((base or {}).get("macs") or []) | set(now.get("macs") or [])
    merged["macs"] = sorted(macs)[:MAX_MACS]
    return merged


class PopRefused(Exception):
    """A proof of possession refused with a ``pop_*`` code (401 to an authorized caller)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Proof:
    """A verified proof (signature, clock and nonce checked)."""

    pop: PopBody
    components: dict[str, Any] | None  # None = v1 (no components: no clone verdict)


def register_at_enrollment(
    db: Session, device: Device, public_key: str | None, components: Components | None, now: datetime
) -> None:
    if public_key is None:
        return
    stored = components.stored() if components is not None else None
    db.add(
        DeviceIdentity(
            device_id=device.id,
            tenant_id=device.tenant_id,
            public_key=public_key,
            key_source="enroll",
            key_registered_at=now,
            baseline_fingerprint=components.fingerprint() if components is not None else None,
            baseline_components=stored,
            baseline_set_at=now if stored is not None else None,
            baseline_seen_at=now if stored is not None else None,
        )
    )


def verify(
    db: Session, device: Device, ident: DeviceIdentity | None, pop: PopBody | None, now: datetime, window_s: int
) -> Proof | None:
    """Check ``pop`` against the device's registered key. None = nothing to check (legacy device without a key
    and without a self-verifying v2 proof). Raises :class:`PopRefused`."""
    key = ident.public_key if ident is not None else None
    if pop is None:
        if key is not None:
            raise PopRefused("pop_required")
        return None
    if key is None:
        # Late registration: only a v2 proof carries the key and verifies itself.
        if pop.v != 2 or pop.public_key is None:
            return None
        key = pop.public_key
    elif pop.v == 2 and pop.public_key != key:
        raise PopRefused("pop_key_mismatch")
    components = None
    if pop.v == 2:
        if pop.components is None or pop.components.fingerprint() != pop.fingerprint:
            raise PopRefused("pop_invalid")
        components = pop.components.stored()
    if not valid_signature(key, str(device.id), pop):
        raise PopRefused("pop_invalid")
    if abs(pop.ts - int(now.timestamp())) > window_s:
        raise PopRefused("pop_clock")
    db.execute(delete(DevicePopNonce).where(DevicePopNonce.device_id == device.id, DevicePopNonce.expires_at <= now))
    fresh = db.execute(
        pg_insert(DevicePopNonce)
        .values(device_id=device.id, nonce=pop.nonce, expires_at=now + timedelta(seconds=2 * window_s))
        .on_conflict_do_nothing()
        .returning(DevicePopNonce.nonce)
    ).first()
    if fresh is None:
        raise PopRefused("pop_replay")
    return Proof(pop=pop, components=components)


def register_late(
    db: Session, device: Device, ident: DeviceIdentity | None, proof: Proof, now: datetime
) -> DeviceIdentity:
    """The first valid v2 proof of a device without a key: register it (trust on first use)."""
    if ident is None:
        ident = DeviceIdentity(device_id=device.id, tenant_id=device.tenant_id, state=STATE_OK)
        db.add(ident)
    ident.public_key = proof.pop.public_key
    ident.key_source = "late"
    ident.key_registered_at = now
    if ident.baseline_components is None and proof.components is not None:
        ident.baseline_components = proof.components
        ident.baseline_fingerprint = proof.pop.fingerprint
        ident.baseline_set_at = now
    return ident


def _set_state(ident: DeviceIdentity, state: str, now: datetime) -> bool:
    if ident.state == state:
        return False
    ident.state = state
    ident.state_changed_at = now
    return True


Verdict = Literal["ok", "cloned_copy", "recover", "rollback"]


def observe(
    db: Session,
    device: Device,
    ident: DeviceIdentity,
    proof: Proof,
    now: datetime,
    window_s: int,
    *,
    authorized: bool,
    ip: str | None,
) -> Verdict:
    """Record a verified proof and decide. ``authorized``: the bearer (or token) passed; otherwise it was a
    historical credential of this very device (rotated by a copy, or the copy's own stale one).

    * ``ok``: carry on (refresh, or the 401 of an unauthorized caller);
    * ``cloned_copy``: this caller is the copy of a cloned image (answer ``410 cloned``);
    * ``recover``: unauthorized caller with the baseline while a different fingerprint was seen within the
      window: the original whose session a copy took; it gets a fresh session (the copy then gets the 410);
    * ``rollback``: unauthorized caller with the baseline and no copy seen: this very host gone back in time (a
      VM snapshot or a backup restored with an older credential). The gateway decides (``rolled_back``)."""
    pop = proof.pop
    if authorized:
        ident.last_pop_at = now
        ident.last_boot_id = pop.boot_id[:64]
        ident.last_pop_failure = None
        ident.last_pop_failure_at = None
    if proof.components is None:
        return "ok"  # v1: proof of possession only, no clone verdict (single-hash fingerprints flap)
    if ident.baseline_components is None:
        if authorized:
            ident.baseline_components = proof.components
            ident.baseline_fingerprint = pop.fingerprint
            ident.baseline_set_at = now
            ident.baseline_seen_at = now
        return "ok"
    verdict = compare(ident.baseline_components, proof.components)
    if verdict == "unknown":
        return "ok"  # nothing comparable (components unreadable): neither a sighting of the baseline nor a change
    recent = timedelta(seconds=window_s)
    changed_recently = ident.changed_seen_at is not None and now - to_utc(ident.changed_seen_at) <= recent
    baseline_recently = ident.baseline_seen_at is not None and now - to_utc(ident.baseline_seen_at) <= recent
    if verdict == "same":
        if not authorized:
            # A stale credential with the baseline: only a copy that took the session explains it.
            if changed_recently:
                _cloned(db, device, ident, now, ip)
                return "recover"
            return "rollback"
        if (
            changed_recently
            and ident.changed_seen_at is not None
            and (ident.baseline_seen_at is None or to_utc(ident.baseline_seen_at) < to_utc(ident.changed_seen_at))
        ):
            # The baseline is back after a different fingerprint: both alive.
            _cloned(db, device, ident, now, ip)
        ident.baseline_seen_at = now
        return "ok"
    # A different fingerprint.
    previous_changed = ident.changed_seen_at
    ident.changed_fingerprint = pop.fingerprint
    ident.changed_components = proof.components
    ident.changed_seen_at = now
    both_alive = baseline_recently and (
        not authorized
        or (
            previous_changed is not None
            and ident.baseline_seen_at is not None
            and to_utc(ident.baseline_seen_at) > to_utc(previous_changed)
        )
    )
    if ident.state == STATE_CLONED or both_alive:
        _cloned(db, device, ident, now, ip)
        return "cloned_copy"
    _set_state(ident, STATE_CHANGED, now)
    alerts.identity_alert(
        db,
        device,
        alerts.IDENTITY_CHANGED,
        pop.fingerprint,
        {"fingerprint": pop.fingerprint, "baseline_fingerprint": ident.baseline_fingerprint or ""},
    )
    return "ok"


def rolled_back(
    db: Session,
    device: Device,
    stale_generation: int,
    latest_generation: int,
    quiet_since: datetime | None,
    ip: str | None,
) -> None:
    """The host came back from a snapshot or backup: its older credential, the device key and the baseline, while the
    newest credential went quiet. Audited and a platform alert (a restore can also undo a cleanup on the host)."""
    detail = {
        "stale_generation": str(stale_generation),
        "latest_generation": str(latest_generation),
        "newest_quiet_since": iso(quiet_since) or "",
    }
    audit.record(
        db,
        action=alerts.IDENTITY_ROLLBACK,
        actor_type="device",
        actor_id=str(device.id),
        tenant_id=device.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=ip,
        detail=detail,
    )
    alerts.identity_alert(db, device, alerts.IDENTITY_ROLLBACK, f"{stale_generation}-{latest_generation}", detail)


def _cloned(db: Session, device: Device, ident: DeviceIdentity, now: datetime, ip: str | None) -> None:
    if _set_state(ident, STATE_CLONED, now):
        audit.record(
            db,
            action=alerts.IDENTITY_CLONED,
            actor_type="device",
            actor_id=str(device.id),
            tenant_id=device.tenant_id,
            target_type="device",
            target_id=str(device.id),
            ip=ip,
            detail={
                "baseline_fingerprint": ident.baseline_fingerprint,
                "changed_fingerprint": ident.changed_fingerprint,
                "baseline_seen_at": iso(ident.baseline_seen_at),
                "changed_seen_at": iso(ident.changed_seen_at),
            },
        )
    alerts.identity_alert(
        db,
        device,
        alerts.IDENTITY_CLONED,
        ident.changed_fingerprint or "unknown",
        {
            "fingerprint": ident.changed_fingerprint or "",
            "baseline_fingerprint": ident.baseline_fingerprint or "",
            "baseline_seen_at": iso(ident.baseline_seen_at) or "",
        },
    )


def refused(
    db: Session,
    device: Device,
    ident: DeviceIdentity | None,
    code: str,
    pop: PopBody | None,
    now: datetime,
    ip: str | None,
) -> None:
    """Record a refused proof of an authorized caller (the console shows it; key mismatches raise an alert)."""
    if ident is not None:
        ident.last_pop_failure = code
        ident.last_pop_failure_at = now
    audit.record(
        db,
        action="device.session_pop_refused",
        actor_type="device",
        actor_id=str(device.id),
        tenant_id=device.tenant_id,
        target_type="device",
        target_id=str(device.id),
        outcome="denied",
        ip=ip,
        detail={"code": code},
    )
    if code in ("pop_key_mismatch", "pop_required", "pop_invalid") and ident is not None and ident.public_key:
        presented = (pop.public_key if pop is not None and pop.public_key else None) or code
        alerts.identity_alert(
            db,
            device,
            alerts.IDENTITY_KEY_MISMATCH,
            presented[:64],
            {"code": code, "registered_key": ident.public_key[:16], "presented_key": (presented or "")[:16]},
        )


def view(ident: DeviceIdentity | None) -> dict[str, Any]:
    """The console's ``identity`` block of a device (never the full key)."""
    if ident is None or ident.public_key is None:
        return {
            "proof_of_possession": False,
            "state": ident.state if ident is not None else STATE_OK,
            "key_source": None,
            "key_registered_at": None,
            "public_key_prefix": None,
            "last_pop_at": None,
            "baseline_set_at": iso(ident.baseline_set_at) if ident is not None else None,
            "baseline_seen_at": None,
            "changed_seen_at": iso(ident.changed_seen_at) if ident is not None else None,
            "state_changed_at": iso(ident.state_changed_at) if ident is not None else None,
            "last_pop_failure": ident.last_pop_failure if ident is not None else None,
            "last_pop_failure_at": iso(ident.last_pop_failure_at) if ident is not None else None,
            "components": _components_view(ident.baseline_components if ident is not None else None),
        }
    return {
        "proof_of_possession": True,
        "state": ident.state,
        "key_source": ident.key_source,
        "key_registered_at": iso(ident.key_registered_at),
        "public_key_prefix": ident.public_key[:16],
        "last_pop_at": iso(ident.last_pop_at),
        "baseline_set_at": iso(ident.baseline_set_at),
        "baseline_seen_at": iso(ident.baseline_seen_at),
        "changed_seen_at": iso(ident.changed_seen_at),
        "state_changed_at": iso(ident.state_changed_at),
        "last_pop_failure": ident.last_pop_failure,
        "last_pop_failure_at": iso(ident.last_pop_failure_at),
        "components": _components_view(ident.baseline_components),
    }


def _components_view(c: dict[str, Any] | None) -> dict[str, Any] | None:
    if not c:
        return None
    return {
        "machine_id": bool(c.get("machine_id")),
        "product_uuid": bool(c.get("product_uuid")),
        "macs": len(c.get("macs") or []),
    }
