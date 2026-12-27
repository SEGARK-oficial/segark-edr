"""Usage report (docs/licensing-contract-v2.md §6): manual export or one queued document for connected licensing.

``segark-edr-usage.json``, generated on demand by the console (or ``python -m openedr.cli usage-report``) and shown IN
FULL before it is downloaded::

    {"payload": {"v":1,"kind":"segark-edr-usage","install_id","license_jti","seq","period_start","period_end",
                 "seats_start","seats_end","peak_concurrent","admissions","retirements","refusals","gaps":[...]},
     "sig": "<base64url Ed25519 over the canonical JSON of payload>"}

Content: counters only. No hostname, IP, user, endpoint id or event. Everything is derived from the platform's own
tables, with the single seat definition of ``openedr/seats.py``:

* ``seats_start`` / ``seats_end`` / ``peak_concurrent``: the device history. A device occupies a seat from
  ``enrolled_at`` until it reaches a terminal state (``state_changed_at``: deregistered, revoked or superseded);
  active and blocked devices never left;
* ``admissions``: identities enrolled in the period; ``retirements``: identities that left a seat in the period;
* ``refusals``: enrollments the cap actually refused (enforce mode) since the previous report;
* ``seq``: 1, 2, 3 ... never reused, kept on the installation row; the portal deduplicates by (``install_id``,
  ``seq``) and shows a missing sequence. Each report starts where the previous one ended.

``gaps`` says where the numbers cannot be trusted: ``clock`` (detected: the previous report ends after the current
clock, or a device was enrolled "in the future"); ``restore`` and ``missing`` are DECLARED by the operator (a restore
from a backup erases the evidence of itself; the portal sees it as a repeated or lower ``seq``). Preview and generation
are separate: the preview consumes nothing; generation takes the next ``seq`` under the installation lock and stores
the signed document so it can be downloaded again.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from openedr import audit, install_identity, licensing, seats
from openedr.models import Device, DeviceState, PlatformLicense, UsageReport
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

USAGE_KIND = install_identity.USAGE_KIND
DECLARABLE_REASONS = ("restore", "missing")
MAX_GAPS = 16
TERMINAL = (DeviceState.DEREGISTERED.value, DeviceState.REVOKED.value, DeviceState.SUPERSEDED.value)


class UsageError(ValueError):
    """The report cannot be produced; ``code`` is stable for the console."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse_gaps(raw: list[dict[str, Any]] | None) -> list[dict[str, str]]:
    """Operator-declared gaps (``restore`` / ``missing``), validated and normalised."""
    out: list[dict[str, str]] = []
    for item in raw or []:
        start, end = licensing.parse_rfc3339(item.get("from")), licensing.parse_rfc3339(item.get("to"))
        reason = item.get("reason")
        if start is None or end is None or reason not in DECLARABLE_REASONS or end <= start:
            raise UsageError("invalid_gap", "a gap needs from < to (RFC 3339) and reason restore or missing")
        out.append(
            {
                "from": install_identity.rfc3339(start),
                "to": install_identity.rfc3339(end),
                "reason": str(reason),
            }
        )
    if len(out) > MAX_GAPS:
        raise UsageError("invalid_gap", f"at most {MAX_GAPS} gaps")
    return out


def _intervals(db: Session, start: datetime, end: datetime) -> list[tuple[datetime, datetime | None]]:
    """(entered, left) of every device whose seat time overlaps [start, end]; ``left`` None = still in service."""
    left = func.coalesce(Device.state_changed_at, Device.enrolled_at)
    rows = db.execute(
        select(Device.enrolled_at, Device.state, left).where(
            Device.enrolled_at <= end,
            (Device.state.not_in(TERMINAL)) | (left > start),
        )
    ).all()
    return [(to_utc(e), None if state not in TERMINAL else to_utc(lft)) for e, state, lft in rows]


def _occupied_at(intervals: list[tuple[datetime, datetime | None]], t: datetime) -> int:
    return sum(1 for e, lft in intervals if e <= t and (lft is None or lft > t))


def _peak(intervals: list[tuple[datetime, datetime | None]], start: datetime, end: datetime) -> int:
    events: list[tuple[datetime, int]] = []
    for e, lft in intervals:
        if lft is not None and lft <= e:  # never held a seat for any time (no timestamp of its own, or retired at once)
            continue
        events.append((max(e, start), 1))
        if lft is not None and lft <= end:
            events.append((max(lft, start), -1))
    # at the same instant a departure frees the seat before an arrival takes one
    events.sort(key=lambda ev: (ev[0], ev[1]))
    current = _occupied_at(intervals, start)
    peak = current
    for when, delta in events:
        if when <= start:
            continue
        current += delta
        peak = max(peak, current)
    return peak


def _period_start(db: Session, row: PlatformLicense, now: datetime) -> datetime:
    if row.usage_last_end is not None:
        return to_utc(row.usage_last_end)
    first_device = db.scalar(select(func.min(Device.enrolled_at)))
    candidates = [to_utc(x) for x in (row.install_created_at, first_device) if x is not None]
    return min(candidates) if candidates else now


def build(
    db: Session, declared: list[dict[str, str]] | None = None, *, now: datetime | None = None
) -> tuple[dict[str, Any], PlatformLicense]:
    """The payload of the NEXT report (not signed, nothing stored). Needs the identity and a stored license."""
    now = (now or utc_now()).replace(microsecond=0)
    ident = install_identity.current(db)
    row = db.get(PlatformLicense, 1)
    if ident is None or row is None:
        raise UsageError("no_identity", "this installation has no identity yet: generate the request first")
    jti = licensing.current_jti(row)
    if jti is None:
        raise UsageError("no_license", "there is no license to report against")
    start = _period_start(db, row, now)
    end = max(now, start)
    gaps = list(declared or [])
    if row.usage_last_end is not None and to_utc(row.usage_last_end) > now:
        gaps.append(
            {
                "from": install_identity.rfc3339(now),
                "to": install_identity.rfc3339(to_utc(row.usage_last_end)),
                "reason": "clock",
            }
        )
    future = db.scalar(select(func.count()).select_from(Device).where(Device.enrolled_at > now))
    if future:
        gaps.append({"from": install_identity.rfc3339(now), "to": install_identity.rfc3339(now), "reason": "clock"})
    gaps.sort(key=lambda g: (g["from"], g["to"], g["reason"]))
    intervals = _intervals(db, start, end)
    admissions = sum(1 for e, _ in intervals if start < e <= end)
    retirements = sum(1 for _, lft in intervals if lft is not None and start < lft <= end)
    refused_now = int(row.seat_refused_total)
    payload: dict[str, Any] = {
        "v": install_identity.DOC_VERSION,
        "kind": USAGE_KIND,
        "install_id": str(ident.install_id),
        "license_jti": jti,
        "seq": int(row.usage_seq) + 1,
        "period_start": install_identity.rfc3339(start),
        "period_end": install_identity.rfc3339(end),
        "seats_start": _occupied_at(intervals, start),
        "seats_end": seats.used_seats(db),
        "peak_concurrent": _peak(intervals, start, end),
        "admissions": admissions,
        "retirements": retirements,
        "refusals": max(0, refused_now - int(row.usage_refusals_mark)),
        "gaps": gaps,
    }
    return payload, row


def preview(db: Session, declared: list[dict[str, str]] | None = None) -> dict[str, Any]:
    """What the next report would say, unsigned; consumes no ``seq``. The console shows this before generating."""
    payload, _ = build(db, declared)
    return payload


def generate(
    db: Session,
    declared: list[dict[str, str]] | None,
    *,
    user_id: uuid.UUID | None,
    tenant_id: uuid.UUID | None,
    ip: str | None,
    operator: str | None = None,
) -> dict[str, Any]:
    """Take the next ``seq`` under the installation lock, sign and store the report, audit ``license.usage_report``.
    Returns the signed document. The caller commits."""
    seats.lock_installation(db)
    if operator and tenant_id is None:
        tenant_id = licensing.system_audit_tenant(db, get_settings())
    payload, row = build(db, declared)
    key = install_identity.signing_key(db, get_settings())
    document = install_identity.sign_document(key, payload)
    row.usage_seq = payload["seq"]
    row.usage_last_end = licensing.parse_rfc3339(payload["period_end"])
    row.usage_refusals_mark = int(row.seat_refused_total)
    row.updated_at = utc_now()
    db.add(
        UsageReport(
            seq=payload["seq"],
            period_start=licensing.parse_rfc3339(payload["period_start"]),
            period_end=licensing.parse_rfc3339(payload["period_end"]),
            document=document,
            created_at=utc_now(),
            created_by=user_id,
        )
    )
    db.flush()
    audit.record(
        db,
        action="license.usage_report",
        actor_type="operator" if operator else "user",
        actor_id=operator or str(user_id),
        tenant_id=tenant_id,
        target_type="usage_report",
        target_id=str(payload["seq"]),
        ip=ip,
        detail={
            "seq": payload["seq"],
            "period_start": payload["period_start"],
            "period_end": payload["period_end"],
            "gaps": len(payload["gaps"]),
        },
    )
    return document


def listing(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(UsageReport).order_by(UsageReport.seq.desc()).limit(50)).all()
    return [
        {
            "seq": r.seq,
            "period_start": install_identity.rfc3339(r.period_start),
            "period_end": install_identity.rfc3339(r.period_end),
            "created_at": install_identity.rfc3339(r.created_at),
        }
        for r in rows
    ]


def fetch(db: Session, seq: int) -> dict[str, Any] | None:
    row = db.get(UsageReport, seq)
    return dict(row.document) if row is not None else None
