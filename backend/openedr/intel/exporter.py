"""The intel exporter: ``python -m openedr.intel`` (compose service ``intel-exporter``; contract K7).

Every ``OPENEDR_INTEL_EXPORT_INTERVAL_S`` (900 s), one cycle under a PostgreSQL advisory lock (one exporter
per installation even with several replicas):

1. **Erasures** of revoked tenants (``DELETE /v1/intel/tenant``), retried until the intel confirms.
2. Per tenant sharing at level >= 1 (and with no erasure pending):
   * a consent declaration (an empty metadata batch) whenever the consent changed;
   * level 1: the metadata records of the files that changed since the cursor (``records``);
   * level 2: automatic samples (``samples.automatic_candidates``) and, with ``OPENEDR_INTEL_AUTO_COLLECT_ENABLED``,
     the automatic collection of new alerts' files (``collect.run``, SEGARK Labs phase 1, C2); level 3: the analysts'
     submissions. A sample carries the fleet's ``hints`` (C3) and its hash is watched for a late verdict;
   * every batch is built, signed and stored first (``intel_export``), then sent; a failure is retried with
     the SAME bytes (the intel deduplicates by ``batch_id``).
   Before each send the tenant's CURRENT level is read again: a revoked tenant or a lower level discards
   the batch instead of sending it.
3. **Global reputation**: hashes the agent lookup queued (``intel_reputation_cache`` pending) and watched sample
   hashes whose verdict expired are fetched; a hash that becomes ``known`` gets the retrospective correlation (C6).

Nothing here ever blocks the gateway; the intel being down only delays exports. Disabled
(``OPENEDR_INTEL_ENABLED=false``) or misconfigured: the loop idles and says why in its log.
"""

import contextlib
import logging
import os
import sys
import tempfile
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from openedr import audit, licensing
from openedr.db import get_engine, session_scope
from openedr.http import ApiError
from openedr.intel import batch, collect, global_reputation, minimize, records, samples
from openedr.intel.client import IntelClient, IntelHttpError
from openedr.intel.sharing import active_level
from openedr.logs import configure_logging, log_event
from openedr.models import FileTransfer, IntelExport, IntelReputationCache, IntelSharing, IntelSubmission
from openedr.settings import Settings, get_settings
from openedr.timeutil import to_utc, utc_now

log = logging.getLogger("openedr.intel.exporter")
ALIVE_FILE = Path(tempfile.gettempdir()) / "openedr-intel.alive"
LOCK_KEY = 0x4F45_494E_544C  # "OEINTL": one exporter per installation
MAX_ATTEMPTS = 12
RETRO_PER_CYCLE = 50  # hashes that became known, correlated per cycle (C6)
SETTLE_S = 5  # the window ends a little in the past: rows committed late still fall in the next one
REQUIRED_LEVEL = {("metadata", None): 1, ("sample", "auto"): 2, ("sample", "manual"): 3}


def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(6 * 3600, 60 * 2 ** min(attempts, 9)))


def _required(e: IntelExport) -> int:
    return REQUIRED_LEVEL.get((e.kind, e.origin if e.kind == "sample" else None), 3)


class Exporter:
    def __init__(self, settings: Settings | None = None, client: IntelClient | None = None) -> None:
        self._base = settings or get_settings()
        # OPENEDR_INTEL_LICENSE_TOKEN, else the license pasted in the console (re-read every cycle).
        self.s = licensing.intel_settings(self._base)
        self._client = client
        self._injected = client is not None

    def refresh_license(self) -> None:
        """Pick up a license pasted (or removed) in the console since the last cycle; the environment wins."""
        fresh = licensing.intel_settings(self._base)
        old = self.s.intel_license_token.get_secret_value() if self.s.intel_license_token else None
        new = fresh.intel_license_token.get_secret_value() if fresh.intel_license_token else None
        self.s = fresh
        if old != new and not self._injected:
            self._client = None

    # ------------------------------------------------------------------ helpers
    @property
    def client(self) -> IntelClient:
        if self._client is None:
            self._client = IntelClient.from_settings(self.s)
        return self._client

    def pseudonym(self, tenant_id: uuid.UUID) -> str:
        assert self.s.intel_tenant_hmac_key is not None
        return minimize.tenant_pseudonym(self.s.intel_tenant_hmac_key.get_secret_value(), tenant_id)

    def _seed(self) -> str:
        assert self.s.intel_signing_key is not None
        return self.s.intel_signing_key.get_secret_value()

    def _new_export(
        self,
        db: Session,
        sharing: IntelSharing,
        kind: str,
        *,
        recs: list[dict[str, Any]] | None = None,
        sample: dict[str, Any] | None = None,
        transfer_id: uuid.UUID | None = None,
    ) -> IntelExport:
        export_id = uuid.uuid4()
        level = active_level(sharing)
        payload = batch.build_payload(
            batch_id=export_id,
            tenant=self.pseudonym(sharing.tenant_id),
            consent=batch.consent_block(level, sharing.terms_version or "", sharing.accepted_at),
            kind=kind,
            records=recs,
            sample=sample,
        )
        e = IntelExport(
            id=export_id,
            tenant_id=sharing.tenant_id,
            kind=kind,
            origin=sample["origin"] if sample else None,
            level=level,
            records=len(recs or []) if kind == "metadata" else 1,
            sample_sha256=sample["sha256"] if sample else None,
            file_transfer_id=transfer_id,
            payload=payload,
            signature=batch.sign(self._seed(), payload),
            state="pending",
            attempts=0,
            created_at=utc_now(),
            next_attempt_at=utc_now(),
        )
        db.add(e)
        db.flush()
        return e

    # -------------------------------------------------------------------- cycle
    def run_once(self) -> dict[str, Any]:
        stats: dict[str, Any] = {
            "erased": 0,
            "built": 0,
            "sent": 0,
            "failed": 0,
            "discarded": 0,
            "fetched": 0,
            "collect_requested": 0,
            "retro_alerts": 0,
        }
        self.refresh_license()
        missing = self.s.intel_missing()
        if missing:
            stats["idle"] = missing
            return stats
        with get_engine().connect() as lock_conn:
            got = lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}).scalar()
            lock_conn.commit()
            if not got:
                stats["idle"] = ["another exporter holds the lock"]
                return stats
            try:
                self._erasures(stats)
                for tenant_id in self._sharing_tenants():
                    try:
                        self._collect(tenant_id, stats)
                    except ApiError as exc:  # data lake down: keep the cursor, retry next cycle
                        self._note_error(tenant_id, f"datalake: {exc.code}")
                    self._send_pending(tenant_id, stats)
                self._fetch_reputation(stats)
            finally:
                lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
                lock_conn.commit()
        return stats

    def _sharing_tenants(self) -> list[uuid.UUID]:
        with session_scope() as db:
            return list(
                db.execute(
                    select(IntelSharing.tenant_id).where(
                        IntelSharing.level >= 1,
                        IntelSharing.revoked_at.is_(None),
                        IntelSharing.accepted_at.is_not(None),
                        IntelSharing.erasure_state.in_(("none", "done")),
                    )
                ).scalars()
            )

    def _note_error(self, tenant_id: uuid.UUID, message: str | None) -> None:
        with session_scope() as db:
            s = db.get(IntelSharing, tenant_id)
            if s is not None:
                s.last_export_error = (message or None) and message[:500]
                if message is None:
                    s.last_export_at = utc_now()

    # ----------------------------------------------------------------- erasure
    def _erasures(self, stats: dict[str, Any]) -> None:
        with session_scope() as db:
            due = list(
                db.execute(
                    select(IntelSharing.tenant_id).where(IntelSharing.erasure_state.in_(("pending", "failed")))
                ).scalars()
            )
        for tenant_id in due:
            ok, error = self.erase(tenant_id)
            stats["erased"] += int(ok)
            if not ok:
                log_event(log, logging.WARNING, "intel.erasure_failed", tenant_id=str(tenant_id), error=error)

    def erase(self, tenant_id: uuid.UUID) -> tuple[bool, str | None]:
        """Ask the intel to erase the tenant; records the outcome (audited). Also used by the API at once.

        Contract C5 (SEGARK Labs phase 1): the intel deletes the tenant's metadata records and UNLINKS its samples
        (they stay in the research collection with no link to the tenant): the answer carries ``unlinked.samples``,
        and ``deleted.samples`` (always 0 from then on) only for older clients. Both are kept in the audit."""
        try:
            answer = self.client.delete_tenant(self.pseudonym(tenant_id))
            ok, error = True, None
            deleted, unlinked = answer.get("deleted"), answer.get("unlinked")
        except IntelHttpError as exc:
            ok, error, deleted, unlinked = False, exc.code, None, None
        with session_scope() as db:
            s = db.get(IntelSharing, tenant_id, with_for_update=True)
            if s is None or s.erasure_state not in ("pending", "failed"):
                return ok, error
            s.erasure_state = "done" if ok else "failed"
            s.erasure_error = None if ok else (error or "error")[:500]
            if ok:
                s.erasure_done_at = utc_now()
            audit.record(
                db,
                action="intel.erasure",
                actor_type="system",
                actor_id="intel-exporter",
                tenant_id=tenant_id,
                outcome="success" if ok else "failure",
                target_type="intel_sharing",
                target_id=str(tenant_id),
                detail={
                    "deleted": deleted if isinstance(deleted, dict) else None,
                    "unlinked": unlinked if isinstance(unlinked, dict) else None,
                    "error": error,
                },
            )
        return ok, error

    # ----------------------------------------------------------------- collect
    def _collect(self, tenant_id: uuid.UUID, stats: dict[str, Any]) -> None:
        with session_scope() as db:
            # The window ends on the DATABASE clock: alerts and hash lists are stamped by PostgreSQL, and a
            # host clock behind it would put the same rows in two windows (or ahead, in none).
            now = to_utc(db.execute(text("SELECT clock_timestamp()")).scalar_one())
            until = now - timedelta(seconds=SETTLE_S)
            s = db.get(IntelSharing, tenant_id, with_for_update=True)
            level = active_level(s)
            if s is None or level < 1:
                return
            if s.declared_at is None or to_utc(s.declared_at) != to_utc(s.accepted_at):
                self._new_export(db, s, "metadata", recs=[])
                s.declared_at = s.accepted_at
                stats["built"] += 1
            since = records.window_start(s.export_cursor, now)
        lake = records.lake_ml_rows(tenant_id, since, until) if since < until else []
        with session_scope() as db:
            s = db.get(IntelSharing, tenant_id, with_for_update=True)
            if s is None or active_level(s) < 1:
                return
            hashes = records.changed_hashes(db, tenant_id, since, until, lake) if since < until else set()
            recs, refused = records.build(db, tenant_id, hashes, lake)
            if refused:
                log_event(log, logging.INFO, "intel.records_refused", tenant_id=str(tenant_id), **refused)
            per = self.s.intel_records_per_batch
            for i in range(0, len(recs), per):
                self._new_export(db, s, "metadata", recs=recs[i : i + per])
                stats["built"] += 1
            s.export_cursor = max(until, to_utc(s.export_cursor)) if s.export_cursor else until
            level = active_level(s)
            if level >= 2:
                for t in samples.automatic_candidates(db, tenant_id, self.s.intel_max_sample_bytes):
                    stats["built"] += self._sample_export(db, s, t, "auto")
                # C2: ask the agents for the files of new alerts; they come back as collected files (next cycles).
                stats["collect_requested"] += collect.run(db, s, self.s)
            if level >= 3:
                for sub in db.execute(
                    select(IntelSubmission).where(
                        IntelSubmission.tenant_id == tenant_id,
                        IntelSubmission.state == "queued",
                        IntelSubmission.export_id.is_(None),
                    )
                ).scalars():
                    existing = db.execute(
                        select(IntelExport).where(
                            IntelExport.tenant_id == tenant_id,
                            IntelExport.kind == "sample",
                            IntelExport.sample_sha256 == sub.sha256,
                            IntelExport.state != "discarded",
                        )
                    ).scalar_one_or_none()
                    if existing is not None:
                        sub.export_id = existing.id
                        sub.state = "sent" if existing.state == "sent" else "queued"
                        continue
                    t = db.get(FileTransfer, sub.file_transfer_id) if sub.file_transfer_id else None
                    if t is None:
                        sub.state, sub.error = "failed", "arquivo não está mais na plataforma"
                        continue
                    if not self._sample_export(db, s, t, "manual", submission=sub):
                        sub.state, sub.error = "failed", "arquivo ausente, alterado ou de tipo não aceito"
                    else:
                        stats["built"] += 1

    def _sample_export(
        self, db: Session, s: IntelSharing, t: FileTransfer, origin: str, submission: IntelSubmission | None = None
    ) -> int:
        got = samples.read(t, self.s.intel_max_sample_bytes)
        if got is None:
            if origin == "auto":  # remember it, so it is not looked at every cycle
                db.add(
                    IntelExport(
                        tenant_id=s.tenant_id,
                        kind="sample",
                        origin=origin,
                        level=active_level(s),
                        records=0,
                        sample_sha256=t.sha256,
                        file_transfer_id=t.id,
                        payload=b"",
                        signature="",
                        state="discarded",
                        error=samples.SKIP_PREFIX + "não enviável",
                        attempts=0,
                        created_at=utc_now(),
                        next_attempt_at=utc_now(),
                    )
                )
            return 0
        data, kind = got
        header: dict[str, Any] = {"sha256": t.sha256, "size": len(data), "file_type": kind, "origin": origin}
        hints = records.sample_hints(db, s.tenant_id, str(t.sha256), utc_now())  # C3: no id, name or path
        if hints is not None:
            header["hints"] = hints
        e = self._new_export(db, s, "sample", sample=header, transfer_id=t.id)
        global_reputation.watch(db, str(t.sha256), self.s.intel_reputation_watch_days)
        if submission is not None:
            submission.export_id = e.id
        return 1

    # -------------------------------------------------------------------- send
    def _send_pending(self, tenant_id: uuid.UUID, stats: dict[str, Any]) -> None:
        pub = batch.public_key_hex(self._seed())
        with session_scope() as db:
            ids = list(
                db.execute(
                    select(IntelExport.id)
                    .where(
                        IntelExport.tenant_id == tenant_id,
                        IntelExport.state.in_(("pending", "failed")),
                        IntelExport.next_attempt_at <= utc_now(),
                    )
                    .order_by(IntelExport.created_at)
                    .limit(200)
                ).scalars()
            )
        last_error: str | None = None
        for export_id in ids:
            with session_scope() as db:
                e = db.get(IntelExport, export_id, with_for_update=True)
                s = db.get(IntelSharing, tenant_id)
                if e is None or e.state not in ("pending", "failed"):
                    continue
                if active_level(s) < _required(e) or e.attempts >= MAX_ATTEMPTS:
                    e.state, e.error = (
                        "discarded",
                        ("nível atual não cobre o lote" if active_level(s) < _required(e) else "tentativas esgotadas"),
                    )
                    stats["discarded"] += 1
                    continue
                env = batch.envelope(e.payload, e.signature, pub)
                data = None
                if e.kind == "sample":
                    t = db.get(FileTransfer, e.file_transfer_id) if e.file_transfer_id else None
                    got = samples.read(t, self.s.intel_max_sample_bytes) if t is not None else None
                    if got is None or t is None or t.sha256 != e.sample_sha256:
                        e.state, e.error = "discarded", "arquivo ausente ou alterado"
                        stats["discarded"] += 1
                        continue
                    data = got[0]
            retry = False
            try:
                answer = self.client.send_sample(env, data) if data is not None else self.client.send_metadata(env)
                ok, status, code = True, 200, str(answer.get("status") or "accepted")
            except IntelHttpError as exc:
                ok, status, code = False, exc.status, exc.code
                retry = exc.retryable or exc.status in (401, 403)
            with session_scope() as db:
                e = db.get(IntelExport, export_id, with_for_update=True)
                if e is None:
                    continue
                e.attempts += 1
                e.http_status = status
                if ok:
                    e.state, e.sent_at, e.error = "sent", utc_now(), None
                    stats["sent"] += 1
                    if e.kind == "sample":
                        for sub in db.execute(
                            select(IntelSubmission).where(IntelSubmission.export_id == e.id)
                        ).scalars():
                            sub.state, sub.error = "sent", None
                elif retry:
                    e.state, e.error = "failed", code[:500]
                    e.next_attempt_at = utc_now() + _backoff(e.attempts)
                    stats["failed"] += 1
                    last_error = f"{status or 'rede'} {code}"
                else:
                    # The intel refused the content itself (schema, conflict, type): resending will not help.
                    e.state, e.error = "discarded", f"recusado: {code}"[:500]
                    stats["discarded"] += 1
                    last_error = f"{status} {code}"
                    for sub in db.execute(select(IntelSubmission).where(IntelSubmission.export_id == e.id)).scalars():
                        sub.state, sub.error = "failed", f"recusado pela SEGARK: {code}"[:500]
            if not ok and status is None:
                break  # the intel is unreachable: the rest waits for the next cycle
        self._note_error(tenant_id, last_error)

    # -------------------------------------------------------------- reputation
    def _fetch_reputation(self, stats: dict[str, Any]) -> None:
        with session_scope() as db:
            due = global_reputation.due(db, self.s.intel_reputation_fetch_per_cycle)
            global_reputation.purge_expired(db)
        tenants = self._sharing_tenants()
        if not tenants:
            return
        if due:
            self._fetch(stats, self.pseudonym(tenants[0]), due)
        self._retro(stats, tenants)

    def _retro(self, stats: dict[str, Any], tenants: list[uuid.UUID]) -> None:
        """C6: the hashes that became ``known``, in every sharing tenant; the data lake down keeps them pending."""
        with session_scope() as db:
            pending = global_reputation.retro_due(db, RETRO_PER_CYCLE)
        for sha in pending:
            for tenant_id in tenants:
                try:
                    with session_scope() as db:
                        row = db.get(IntelReputationCache, sha)
                        if row is None or not global_reputation.condemned(row):
                            break
                        stats["retro_alerts"] += global_reputation.correlate(
                            db, tenant_id, row, self.s.intel_retro_max_devices
                        )
                except ApiError as exc:
                    log_event(log, logging.WARNING, "intel.retro_deferred", sha256=sha, error=exc.code)
                    return  # the data lake is down: everything waits for the next cycle (the alerts are idempotent)
            with session_scope() as db:
                row = db.get(IntelReputationCache, sha, with_for_update=True)
                if row is not None:
                    row.retro_pending_at = None

    def _fetch(self, stats: dict[str, Any], tenant: str, due: list[str]) -> None:
        for sha in due:
            try:
                answer: dict[str, Any] | None = self.client.reputation(tenant, sha)
                error = False
            except IntelHttpError as exc:
                answer, error = None, True
                if exc.status is None:
                    with session_scope() as db:
                        global_reputation.store(db, sha, None, self.s.intel_reputation_cache_ttl_s, error=True)
                    break
            with session_scope() as db:
                global_reputation.store(db, sha, answer, self.s.intel_reputation_cache_ttl_s, error=error)
            stats["fetched"] += int(not error)


def _alive() -> None:
    with contextlib.suppress(OSError):
        ALIVE_FILE.touch()


def main(argv: list[str] | None = None) -> int:
    s = get_settings()
    configure_logging(s.log_level)
    once = "--once" in (argv if argv is not None else sys.argv[1:])
    exporter = Exporter(s)
    log_event(
        log, logging.INFO, "intel.exporter_start", enabled=s.intel_enabled, missing=",".join(exporter.s.intel_missing())
    )
    while True:
        started = time.monotonic()
        try:
            stats = exporter.run_once()
            log_event(
                log,
                logging.INFO,
                "intel.cycle",
                **{k: (",".join(v) if isinstance(v, list) else v) for k, v in stats.items()},
            )
        except Exception:
            log.exception("intel exporter cycle failed")
        _alive()
        if once:
            return 0
        deadline = started + s.intel_export_interval_s
        while time.monotonic() < deadline:
            time.sleep(min(30.0, max(0.0, deadline - time.monotonic())))
            _alive()


if __name__ == "__main__":  # pragma: no cover
    os.umask(0o077)
    sys.exit(main())
