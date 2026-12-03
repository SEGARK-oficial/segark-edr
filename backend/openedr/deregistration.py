"""Deregistration of a device (``POST /devices/{id}/deregister`` on the gateway; security review 11/2026).

The agent's uninstall calls the route with the session bearer and an empty body (crate 09 ``deregister``): the
bearer alone is a credential root malware holds too, and deregistering silences the device for good (every route
answers 410). So the platform completes the deregistration only on a proof it can verify:

1. the device's key proof of possession (``pop`` in the body, the same document as the session refresh) when the
   device has a registered key. Today's agents do not send it; a future one can, with no platform change; or
2. an uninstall authorization: a signed maintenance token of purpose ``uninstall`` for this device whose window is
   open (``routes_maintenance``, MFA-gated, audited). The agent's own uninstall needs that token on the host.

Without either the platform does NOT revoke: it records ``device.deregister_requested_at``, keeps the sessions and
the device ``active``, raises a high-severity alert and answers success (the agent goes on with its uninstall, which
must not fail on the platform's side). An administrator then confirms the removal or dismisses the request
(``routes_devices``: ``/devices/{id}/deregister/confirm`` and ``/dismiss``), both audited. A device that really left
also goes silent, and the sensor-silenced job (``silence.py``) raises its own alert.
"""

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr import alerts, audit
from openedr.gateway.identity import revoke_sessions
from openedr.models import Device, DeviceState, MaintenanceToken
from openedr.timeutil import iso


def uninstall_authorized(db: Session, device: Device, now: datetime) -> bool:
    """A signed ``uninstall`` maintenance token of the device whose window is open now."""
    return (
        db.execute(
            select(MaintenanceToken.id)
            .where(
                MaintenanceToken.device_id == device.id,
                MaintenanceToken.purpose == "uninstall",
                MaintenanceToken.state == "signed",
                MaintenanceToken.not_before <= now,
                MaintenanceToken.not_after > now,
            )
            .limit(1)
        ).first()
        is not None
    )


def complete(db: Session, device: Device, now: datetime, via: str, ip: str | None) -> None:
    """Deregister for good: state, sessions, audit. ``via``: ``pop`` | ``uninstall_token`` | ``admin``."""
    device.state = DeviceState.DEREGISTERED.value
    device.state_changed_at = now
    device.deregister_requested_at = None
    revoke_sessions(db, device.id, "deregistered")
    audit.record(
        db,
        action="device.deregister",
        actor_type="device",
        actor_id=str(device.id),
        tenant_id=device.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=ip,
        detail={"proof": via},
    )


def request(db: Session, device: Device, now: datetime, ip: str | None, *, has_key: bool) -> bool:
    """Record an unproven request: audit every time, flag and alert once while it is pending. True when new."""
    first = device.deregister_requested_at is None
    if first:
        device.deregister_requested_at = now
        alerts.identity_alert(
            db,
            device,
            alerts.DEREGISTER_REQUESTED,
            str(int(now.timestamp())),
            {"requested_at": iso(now), "source_ip": ip or "", "device_key": "registered" if has_key else "none"},
        )
    audit.record(
        db,
        action="device.deregister_requested",
        actor_type="device",
        actor_id=str(device.id),
        tenant_id=device.tenant_id,
        outcome="pending",
        target_type="device",
        target_id=str(device.id),
        ip=ip,
        detail={"proof": "none", "device_key": has_key, "first": first},
    )
    return first
