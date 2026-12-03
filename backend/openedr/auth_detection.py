"""Correlate Linux SSH authentication telemetry already sent by the agent."""

import hashlib
import re
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from openedr.models import Alert, Device, SshAuthFailure
from openedr.timeutil import to_utc, utc_now

POLICY_ID = "auth.ssh_repeated_failures"
AUTH_FEEDS = frozenset({"priv_authentication_events", "linux/priv_authentication_events", "syslog_events"})
WINDOW = 300
THRESHOLD = 8
SSHD_FAILURE = re.compile(r"^Failed [a-z][a-z0-9_-]* for .+ from (\S+) port \d+(?:\s|$)")


def observe_batch(db: Session, device: Device, rows: list[tuple[str, dict[str, str], str, datetime]]) -> None:
    if device.os != "linux" or not rows:
        return
    now = utc_now()
    attempts = []
    for _, columns, event_id, observed in rows:
        tag = columns.get("tag", "")
        if tag != "sshd" and not re.fullmatch(r"sshd\[\d+\]", tag):
            continue
        message = columns.get("message", "")
        match = SSHD_FAILURE.match(message)
        if match is None or not (now - timedelta(hours=1) <= to_utc(observed) <= now + timedelta(minutes=2)):
            continue
        try:
            source = str(ip_address(match[1]))
        except ValueError:
            continue
        second = int(observed.timestamp())
        fingerprint = hashlib.sha256(f"{second}\0{message}".encode()).hexdigest()
        bucket = datetime.fromtimestamp(second - second % WINDOW, UTC)
        attempts.append((source, bucket, observed, fingerprint, event_id))
    for source, bucket, observed, fingerprint, event_id in sorted(attempts):
        _observe(db, device, source, bucket, observed, fingerprint, event_id)


def _observe(
    db: Session, device: Device, source: str, bucket: datetime, observed: datetime, fingerprint: str, event_id: str
) -> None:
    # Serialize the small per-host/source/window counter across gateway workers. The statement
    # after acquiring the lock sees committed rows even when two batches arrive together.
    lock_key = f"ssh:{device.id}:{source}:{bucket.isoformat()}"
    db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(lock_key, 0))))
    window = (
        SshAuthFailure.device_id == device.id,
        SshAuthFailure.source_ip == source,
        SshAuthFailure.bucket == bucket,
    )
    count = db.scalar(select(func.count()).select_from(SshAuthFailure).where(*window)) or 0
    if count >= THRESHOLD:
        return
    inserted = db.scalar(
        insert(SshAuthFailure)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            source_ip=source,
            bucket=bucket,
            fingerprint=fingerprint,
        )
        .on_conflict_do_nothing()
        .returning(SshAuthFailure.fingerprint)
    )
    if inserted is None:
        return
    if count + 1 != THRESHOLD:
        return
    external = f"{POLICY_ID}:{source}:{int(bucket.timestamp())}"
    db.execute(
        insert(Alert)
        .values(
            tenant_id=device.tenant_id,
            device_id=device.id,
            source="platform",
            external_id=external,
            group_key=f"policy:{POLICY_ID}",
            severity="high",
            severity_rank=4,
            title="Tentativas repetidas de autenticação SSH",
            policy_id=POLICY_ID,
            mitre=["T1110.001"],
            event_id=event_id,
            observed_at=observed,
            first_seen=observed,
            last_seen=observed,
            raw={},
            summary={
                "source_ip": source,
                "failures": THRESHOLD,
                "window_seconds": WINDOW,
                "details": f"O endpoint recebeu pelo menos {THRESHOLD} falhas SSH da origem {source} nesta janela.",
            },
        )
        .on_conflict_do_nothing(constraint="uq_alert_external")
    )


def purge(db: Session) -> None:
    db.execute(delete(SshAuthFailure).where(SshAuthFailure.bucket < utc_now() - timedelta(hours=2)))
