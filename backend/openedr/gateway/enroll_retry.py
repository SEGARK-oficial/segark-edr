"""Lost-response retry of ``POST /enroll`` (docs/features/license-seats.md, "retry after commit").

The first attempt committed an identity and its session, but the answer never reached the agent. The agent retries with
what it still holds: the single-use install grant (now spent) or the multi-use enrollment token, from the same host
(``machine_id``). Without this, the retry meets its own first record: still "present" (it was created moments ago), so
it is read as a clone and needs a seat of its own; at the cap it is refused although the host never had a working
identity.

The rule (all of it, under the locks ``_enroll`` already holds, the installation lock included, so the supersession is
atomic with the admission):

* the retry comes with the SAME credential as the earlier attempt: for a grant, the grant itself (``grant.device_id``
  names the identity it created); for a direct token, the token that enrolled the identity;
* the SAME ``machine_id`` (and tenant: the candidates are the host's active records in the token's tenant);
* the earlier identity was created at most ``enroll_retry_window_s`` ago;
* and it NEVER AUTHENTICATED. Proof, from existing columns only: every session of the identity is still generation 1
  with ``last_used_at`` NULL (``authenticate()`` sets it on the first request of any kind: status, command poll, feed,
  ack, push, reputation; a refresh would make generation 2), the device has no ``last_status_at``, no pending
  deregistration, and its ``device_presence`` row has no poll or stream. A package download with the bearer also
  counts (``pkg_access`` marks the session), in the default ``strict`` mode.

An identity that qualifies is superseded ONE FOR ONE by the new one (same seat, no new seat). One that was ever used
keeps the existing behavior (a clone, or a reinstall once quiet). The bearer of the first attempt is never handed
back: the retry gets a new identity and the old one is closed (``410 device_superseded``) like any replaced record.
"""

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.gateway.identity import GRANT_PREFIX
from openedr.models import Device, DevicePresence, DeviceSession, EnrollmentToken, InstallGrant
from openedr.timeutil import to_utc


def never_authenticated(db: Session, device: Device) -> bool:
    """True only when nothing in the database shows the identity was ever used (module docstring). Locks its sessions
    so a first use racing with this check is serialized with it."""
    if device.last_status_at is not None or device.deregister_requested_at is not None:
        return False
    sessions = list(
        db.execute(
            select(DeviceSession)
            .where(DeviceSession.device_id == device.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalars()
    )
    if not sessions:  # nothing proves the identity unused
        return False
    if any(s.last_used_at is not None or s.generation != 1 for s in sessions):
        return False
    presence = db.execute(
        select(DevicePresence.polled_at, DevicePresence.stream_id, DevicePresence.stream_opened_at).where(
            DevicePresence.device_id == device.id
        )
    ).first()
    return presence is None or not any(presence)


def predecessors(
    db: Session,
    *,
    raw_token: str,
    token: EnrollmentToken,
    spent_grant: InstallGrant | None,
    previous: list[Device],
    now: datetime,
    window_s: int,
) -> list[Device]:
    """The identities of ``previous`` (active records of this host, locked) that this request replaces as a lost-answer
    retry. Empty for a fresh grant (a new attempt, not a retry)."""
    cutoff = now - timedelta(seconds=window_s)
    found: list[Device] = []
    for device in previous:
        if to_utc(device.enrolled_at) < cutoff:
            continue
        if spent_grant is not None:
            if spent_grant.device_id != device.id:
                continue
        elif raw_token.startswith(GRANT_PREFIX) or device.enrollment_token_id != token.id:
            continue
        if never_authenticated(db, device):
            found.append(device)
    return found
