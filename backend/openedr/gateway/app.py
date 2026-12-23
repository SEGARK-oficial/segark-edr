"""agent-gateway: the only service published to agents (nginx :443).

Routes are exactly the ones the SEGARK Linux sensor calls (crate 09 ``https_transport.rs``):
nothing for operators, nothing legacy. Handlers that touch the database run in the threadpool.
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from email.utils import formatdate
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr import (
    agent_updates,
    ai_conversations,
    alerts,
    audit,
    auth_detection,
    av_content,
    behavior,
    clickhouse,
    container_isolation,
    deregistration,
    device_dim,
    device_identity,
    device_users,
    file_transfers,
    loss_history,
    presence,
    recovery_keys,
    release_rings,
    seats,
    terminal,
)
from openedr.actions import (
    ACK_CANCELLED_CODE,
    ACK_STATUS,
    CATALOG,
    ISOLATION_MISMATCH,
    apply_action_results,
    isolation_mismatch_count,
    sync_isolation_from_status,
    transition,
)
from openedr.agent_release import TARGETS, device_target, gpl_stored_name, msi_stored_name, release_dir
from openedr.db import _session_factory
from openedr.db import ping as db_ping
from openedr.device_health import (
    CLOCK,
    CRASH_NEW,
    INTEGRITY_MANIFEST,
    INTEGRITY_SEEN,
    clock_skew_s,
    crash_news,
    manifest_verdict,
)
from openedr.gateway import enroll_retry, failures, pkg_access, push
from openedr.gateway.browser_events import router as browser_events_router
from openedr.gateway.feeds import (
    CONVERSATION_FEED,
    DecodedBatch,
    decode_batch,
    event_id,
    guard_time,
    inflate,
    needs_reference_time,
)
from openedr.gateway.identity import (
    EnrollBody,
    SessionBody,
    authenticate,
    bearer_from_header,
    bind_grant_device,
    device_gone,
    gone_code,
    hash_credential,
    issue_session,
    latest_generation,
    lock_enrollment_token,
    lock_for_enroll,
    parse_device_id,
    require_usable_device,
    revoke_sessions,
)
from openedr.gateway.install import router as install_router
from openedr.gateway.recovery_keys import router as recovery_keys_router
from openedr.gateway.reputation import router as reputation_router
from openedr.gateway.status_xml import StatusXmlError, parse_status, parse_update
from openedr.http import ApiError, client_ip, install_common, metrics_response, read_body_limited, request_ip_var
from openedr.install_links import release_file
from openedr.log_sources_window import WINDOW as LOG_SOURCES_WINDOW
from openedr.log_sources_window import log_sources_window
from openedr.logs import configure_logging, log_event
from openedr.loss_window import WINDOW as LOSS_WINDOW
from openedr.loss_window import loss_window
from openedr.metrics import (
    ACTION_DELIVERY,
    AGENT_AUTH_FAIL,
    CONVERSATION_REJECTED,
    DEPENDENCY_UP,
    ENROLL,
    FEED_BATCH_ID_REUSE,
    FEED_BATCHES,
    FEED_CLOCK_SKEW,
    FEED_INSERT_SECONDS,
    FEED_ROWS,
    SESSION_REFRESH,
    STATUS_REPORTS,
)
from openedr.models import (
    Action,
    ActionState,
    AgentReleaseGplSource,
    Device,
    DeviceIdentity,
    DevicePolicy,
    DevicePresence,
    DeviceSession,
    DeviceState,
    DeviceUpdateStatus,
    FeedBatch,
    FeedBatchAttempt,
    FeedQuarantine,
    PolicyChunk,
    Tenant,
    TerminalSession,
    UpdateCatalog,
)
from openedr.policy.compiler import capture_policy_waits, compile_device, compile_inputs
from openedr.sensor_window import WINDOW, sensor_window
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now
from openedr.updates import SDD3_SCOPE, package_dir, valid_package_path

logger = logging.getLogger("openedr.gateway")
MAX_JSON_BODY = 16 * 1024
MAX_ACK_BODY = 1024  # 09 action_result.rs MAX_ACK_BODY_BYTES
MAX_COMMANDS = 1000
DELIVERY_APPS = {app_id for app_id, _ in CATALOG}  # bounded `app` label of openedr_action_delivery_seconds
# Bounded metric labels (N-20): the feed name comes from the agent.
METRIC_FEEDS = {
    "process_events",
    "file_events",
    "network_connections",
    "dns_events",
    "account_events",
    "security_policy_events",
    "container_events",
    "user_events",
    "syslog_events",
    "detections",
    "action_result",
    "av_events",
    "av_scans",
    "fim_events",
    "device_control",
    "_invalid",
}  # agent refuses more than 1000 items / 256 KiB per poll
APP_ID_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _anchor_audit() -> None:
    """Copy the PostgreSQL audit head (openedr.audit.head) into ClickHouse (R2-04)."""
    with _db() as db:
        top = audit.head(db)
    if top is not None:
        clickhouse.client().insert(
            "audit_anchor", [[utc_now(), top[0], top[1]]], column_names=["at", "max_id", "digest"]
        )


async def _anchor_loop() -> None:
    while True:
        try:
            await run_in_threadpool(_anchor_audit)
        except Exception as exc:  # noqa: BLE001 - the next tick retries; agents are never affected
            log_event(logger, logging.WARNING, "audit anchor not stored", error=type(exc).__name__)
        await asyncio.sleep(get_settings().audit_anchor_interval_s)


def _conversation_jobs() -> int:
    """Exclusão por titular e redução da retenção no armazenamento de conteúdo (openedr/ai_conversations.py §6): o
    gateway tem a credencial que grava no data lake; a API só lê."""
    with _db() as db:
        done = ai_conversations.run_jobs(db)
        db.commit()
    return done


async def _conversation_jobs_loop() -> None:
    while True:
        try:
            await run_in_threadpool(_conversation_jobs)
        except Exception as exc:  # noqa: BLE001 - o próximo ciclo tenta de novo
            log_event(logger, logging.WARNING, "ai conversation jobs failed", error=type(exc).__name__)
        await asyncio.sleep(get_settings().conversation_jobs_interval_s)


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[dict[str, Any]]:
    configure_logging(get_settings().log_level)
    task = asyncio.create_task(_anchor_loop())
    jobs = asyncio.create_task(_conversation_jobs_loop()) if get_settings().conversation_jobs_enabled else None
    # This worker's push streams, its LISTEN connection and its sweep (contract §9). Lifespan state: every
    # request of this server sees it as request.state.push.
    hub = push.PushHub()
    hub.start()
    try:
        yield {"push": hub}
    finally:
        await hub.stop()
        for t in (task, jobs):
            if t is None:
                continue
            t.cancel()
            with suppress(asyncio.CancelledError):
                await t


app = FastAPI(
    title="SEGARK EDR agent-gateway",
    version="1.7.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=_lifespan,
)
install_common(app, "gateway")
app.include_router(install_router)  # thin installer: /install/... (docs/features/installer.md)
app.include_router(reputation_router)  # cloud reputation lookup (contract §7.3, docs/features/reputation.md)
app.include_router(recovery_keys_router)  # guarda das senhas do BitLocker (contrato §26, openedr/recovery_keys.py)
# extensão de navegador gerenciada (fase 4A): decisões e batimentos, pelo token de ingestão da organização
app.include_router(browser_events_router)


def _db() -> Session:
    return _session_factory()()


def _json(body: bytes) -> Any:
    try:
        return json.loads(body or b"{}")
    except ValueError as exc:
        raise ApiError(400, "invalid_json", "body is not valid JSON") from exc


def _touch(device: Device) -> None:
    now = utc_now()
    if device.last_seen_at is None or (now - to_utc(device.last_seen_at)).total_seconds() > 60:
        device.last_seen_at = now
    # The address the request came from (pkg_access: the package routes recognize a known host by it).
    source = pkg_access.trusted_source(request_ip_var.get())
    if source is not None and device.last_ip != source:
        device.last_ip = source


# ----------------------------------------------------------------------------- enrollment


# ----------------------------------------------------------------------------- reinstall vs clone (contract §10)
# A new enrollment with the machine_id of an active record of the same tenant is a reinstall when the old
# record went quiet, and a clone (a VM cloned from one image) or a forged machine_id (the value comes from the
# client) when the old record is still talking. Only the first may close the old record: closing a live one
# would make its agent exit 54 for good. So the old record is superseded at enrollment only when it was not
# heard from within ``presence_timeout_s`` (the console's online window); otherwise both stay active, the new
# one gets ``possible_clone_of`` (audit + platform alert ``device.possible_clone``), and the replacement is
# deferred: when the new record talks (status or command poll) and the old one has been quiet for that window,
# the old one is superseded then (a reinstall whose old agent stopped right before).


def _machine_lock(db: Session, tenant_id: uuid.UUID, machine_id: str, *, wait: bool) -> bool:
    """Serializes what decides between the records of one host in one tenant: enrollments (``wait``) and the
    deferred replacement (``try``: a poll never waits on an enrollment, it retries on its next call)."""
    key = f"openedr-machine:{tenant_id}:{machine_id}"
    if wait:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": key})
        return True
    return bool(db.execute(text("SELECT pg_try_advisory_xact_lock(hashtext(:k))"), {"k": key}).scalar_one())


def _supersede(
    db: Session, old: Device, new: Device, ip: str | None, *, deferred: bool = False, last_contact: datetime | None
) -> None:
    """Contract §10: ``new`` replaces ``old`` (the same host enrolled again and the old record went quiet). The
    old record is closed for good: every agent route answers 410 ``device_superseded``, its sessions are
    revoked, actions that never reached it are cancelled and Live Response sessions still waiting for it fail
    now, with the reason, instead of expiring as ``agent_did_not_connect`` five minutes later."""
    now = utc_now()
    old.state = DeviceState.SUPERSEDED.value
    old.superseded_by = new.id
    old.state_changed_at = now
    revoke_sessions(db, old.id, "superseded")
    reason = {"reason": "device_superseded", "superseded_by": str(new.id)}
    undelivered = (
        db.execute(
            select(Action)
            .where(
                Action.device_id == old.id,
                Action.state.in_([ActionState.REQUESTED.value, ActionState.QUEUED.value]),
            )
            .with_for_update()
        )
        .scalars()
        .all()
    )
    for action in undelivered:
        transition(db, action, ActionState.CANCELLED, actor="system:lifecycle", detail=reason)
    waiting = (
        db.execute(
            select(TerminalSession)
            .where(TerminalSession.device_id == old.id, TerminalSession.state.in_(terminal.OPEN_STATES))
            .with_for_update()
        )
        .scalars()
        .all()
    )
    for session in waiting:
        terminal.finish(
            db,
            session,
            state="failed",
            reason="device_superseded",
            actor_type="system",
            actor_id=None,
            stop_agent=False,
            ip=ip,
        )
    audit.record(
        db,
        action="device.superseded",
        actor_type="device",
        actor_id=str(new.id),
        tenant_id=old.tenant_id,
        target_type="device",
        target_id=str(old.id),
        ip=ip,
        detail={
            "superseded_by": str(new.id),
            "hostname": old.hostname[:64],
            "cancelled_actions": len(undelivered),
            "failed_terminal_sessions": len(waiting),
            # At the new record's enrollment, or later when it talked and this one had gone quiet.
            "deferred": deferred,
            "last_contact": iso(last_contact),
        },
    )


def _possible_clone(db: Session, device: Device, other: Device, other_contact: datetime | None, ip: str | None) -> None:
    """``device`` enrolled with the machine_id of ``other``, which is still talking: audit and a platform alert
    (``device.possible_clone``), once per pair."""
    audit.record(
        db,
        action=alerts.POSSIBLE_CLONE,
        actor_type="device",
        actor_id=str(device.id),
        tenant_id=device.tenant_id,
        target_type="device",
        target_id=str(other.id),
        ip=ip,
        detail={
            "device": str(device.id),
            "hostname": device.hostname[:64],
            "other_hostname": other.hostname[:64],
            "other_last_contact": iso(other_contact),
        },
    )
    alerts.possible_clone(db, device, other, other_contact)


def _resolve_clone(db: Session, device: Device, ip: str | None) -> None:
    """The deferred replacement: ``device`` (flagged ``possible_clone_of``) is talking right now. Every other
    active record of its host that has been quiet for ``presence_timeout_s`` is superseded by it; once no other
    active record is left, the hint is cleared (it was a reinstall). Records in a request right now are
    skipped (row locked = alive), and so is the whole check while an enrollment of the host is deciding."""
    if device.possible_clone_of is None or not device.machine_id_hash:
        return
    if not _machine_lock(db, device.tenant_id, device.machine_id_hash, wait=False):
        return
    others = list(
        db.execute(
            select(Device)
            .where(
                Device.tenant_id == device.tenant_id,
                Device.machine_id_hash == device.machine_id_hash,
                Device.state == DeviceState.ACTIVE.value,
                Device.id != device.id,
            )
            .with_for_update(skip_locked=True)
        ).scalars()
    )
    seen = presence.rows(db, [o.id for o in others])
    now = utc_now()
    window = get_settings().presence_timeout_s
    for old in others:
        row = seen.get(old.id)
        if not presence.seen_within(old, row, now, window):
            _supersede(db, old, device, ip, deferred=True, last_contact=presence.contact(old, row))
    left = db.execute(
        select(func.count())
        .select_from(Device)
        .where(
            Device.tenant_id == device.tenant_id,
            Device.machine_id_hash == device.machine_id_hash,
            Device.state == DeviceState.ACTIVE.value,
            Device.id != device.id,
        )
    ).scalar_one()
    if left == 0:
        device.possible_clone_of = None


def _enroll(body: bytes, ip: str | None) -> dict[str, Any]:
    try:
        req = EnrollBody.model_validate(_json(body))
    except ValidationError as exc:
        ENROLL.labels("invalid").inc()
        raise ApiError(400, "invalid_request", "invalid enrollment request") from exc
    with _db() as db:
        try:
            locked = lock_for_enroll(db, req.registration_token)
            token = locked.token
        except ApiError:
            ENROLL.labels("refused").inc()
            audit.record(
                db,
                action="device.enroll",
                actor_type="device",
                actor_id=None,
                tenant_id=None,
                outcome="denied",
                ip=ip,
                detail={"hostname": req.hostname[:64]},
            )
            db.commit()
            raise
        tenant_id = token.tenant_id
        tags = {**(req.tags or {}), **(token.tags or {})}
        # The agent's own ``group`` counts only when the token says so (enrollment_token.allow_agent_group).
        group = token.group_name or (req.group if token.allow_agent_group else None) or "default"
        alive: list[Device] = []
        quiet: list[Device] = []
        retried: list[Device] = []
        seen: dict[uuid.UUID, DevicePresence] = {}
        if req.machine_id:
            # Two enrollments of one host at once must see each other (review item 7): the second waits here
            # until the first committed, then finds it alive.
            _machine_lock(db, token.tenant_id, req.machine_id, wait=True)
            previous = list(
                db.execute(
                    select(Device)
                    .where(
                        Device.tenant_id == token.tenant_id,
                        Device.machine_id_hash == req.machine_id,
                        Device.state == DeviceState.ACTIVE.value,
                    )
                    .with_for_update()
                ).scalars()
            )
            seen = presence.rows(db, [d.id for d in previous])
            now = utc_now()
            window = get_settings().presence_timeout_s
            # A lost-answer retry (gateway/enroll_retry.py): the same credential and host, and the earlier identity
            # never authenticated, so nothing is running on it. It is replaced one for one even though it is recent.
            retried = enroll_retry.predecessors(
                db,
                raw_token=req.registration_token,
                token=token,
                spent_grant=locked.spent_grant,
                previous=previous,
                now=now,
                window_s=get_settings().enroll_retry_window_s,
            )
            retried_ids = {d.id for d in retried}
            for old in previous:
                if old.id in retried_ids or not presence.seen_within(old, seen.get(old.id), now, window):
                    quiet.append(old)
                else:
                    alive.append(old)
        if locked.spent_grant is not None and not retried:
            # A spent grant is single use: no retry to recognise, so it is refused as it always was.
            ENROLL.labels("refused").inc()
            audit.record(
                db,
                action="device.enroll",
                actor_type="device",
                actor_id=None,
                tenant_id=None,
                outcome="denied",
                ip=ip,
                detail={"hostname": req.hostname[:64]},
            )
            db.commit()
            raise ApiError(403, "enrollment_refused", "registration token refused")
        if not retried:
            if token.max_uses is not None and token.uses >= token.max_uses:
                ENROLL.labels("exhausted").inc()
                raise ApiError(403, "enrollment_refused", "registration token refused")
            token.uses += 1  # a retry replaces an earlier attempt that already counted: no second use
        # Only a record that went quiet is a replacement (one for one). A record still talking, or enrolled moments
        # ago, may be a clone: nothing in the request proves otherwise, so it keeps its seat, its sessions and its
        # link, and the newcomer needs a seat of its own (docs/features/license-seats.md, "retry after commit").
        # Seat admission (openedr/seats.py): THE decision point. Locks so far: grant, link, token, machine, this
        # host's devices; now the installation lock (last), then everything else. A refusal rolls this whole
        # transaction back (grant usable, token.uses, sessions and inventory unchanged); only its audit is committed.
        decision = seats.admit(db, replaces=len(quiet))
        if decision.refuse:
            db.rollback()
            seats.record_refusal(db, decision, tenant_id=tenant_id, ip=ip)
            db.commit()
            ENROLL.labels("unavailable" if decision.verdict == seats.UNAVAILABLE else "seat_refused").inc()
            raise decision.error()
        if decision.would_refuse:  # observe: the verdict is recorded and nothing is refused
            seats.record_refusal(db, decision, tenant_id=tenant_id, ip=ip)
        else:
            seats.count("enroll", decision)
        # Still talking: a clone or a forged machine_id, never replaced here (the deferred replacement settles
        # a reinstall whose old agent just stopped). The hint names the one heard from last.
        clone_of = max(alive, key=lambda d: presence.contact(d, seen.get(d.id)) or d.enrolled_at, default=None)
        device = Device(
            tenant_id=token.tenant_id,
            hostname=req.hostname,
            machine_id_hash=req.machine_id,
            arch=req.arch,
            agent_version=req.agent_version,
            cloud_provider=req.cloud_provider,
            instance_id=req.instance_id,
            os=req.os,
            os_version=req.os_version,
            is_server=req.is_server,
            group_name=group,
            tags=tags,
            enrollment_token_id=token.id,
            possible_clone_of=clone_of.id if clone_of is not None else None,
            last_seen_at=utc_now(),
            last_ip=pkg_access.trusted_source(ip),
        )
        db.add(device)
        db.flush()
        # Agent package D: the device key and the fingerprint baseline (legacy agents send neither).
        device_identity.register_at_enrollment(db, device, req.device_public_key, req.fingerprint_components, utc_now())
        for old in quiet:  # a reinstall: the old row stays for history
            _supersede(db, old, device, ip, last_contact=presence.contact(old, seen.get(old.id)))
        if clone_of is not None:
            _possible_clone(db, device, clone_of, presence.contact(clone_of, seen.get(clone_of.id)), ip)
        bearer, ttl = issue_session(db, device, generation=1)
        install_link = bind_grant_device(db, req.registration_token, device.id)
        audit.record(
            db,
            action="device.enroll",
            actor_type="device",
            actor_id=str(device.id),
            tenant_id=device.tenant_id,
            target_type="device",
            target_id=str(device.id),
            ip=ip,
            detail={
                "hostname": device.hostname[:64],
                "token": token.display_prefix,
                "possible_clone_of": str(clone_of.id) if clone_of is not None else None,
                "superseded": [str(d.id) for d in quiet],
                "lost_response_retry": [str(d.id) for d in retried],
                "install_link": str(install_link) if install_link else None,
                "os": device.os,
                "device_key": req.device_public_key is not None,
                "seat": {
                    "verdict": decision.verdict,
                    "mode": decision.mode,
                    "used_before": decision.used,
                    "seats": decision.seats,
                    "replaced": len(quiet),
                },
            },
        )
        db.commit()
        ENROLL.labels("ok").inc()
        device_dim.record([device])  # the hunting views' device name and system (best effort)
        return {
            "device_id": str(device.id),
            "tenant_id": str(device.tenant_id),
            "session_bearer": bearer,
            "expires_in": ttl,
        }


@app.post("/enroll")
async def enroll(request: Request) -> JSONResponse:
    body = await read_body_limited(request, MAX_JSON_BODY)
    return JSONResponse(await run_in_threadpool(_enroll, body, client_ip(request)))


# ----------------------------------------------------------------------------- session


def _refresh(device_id_raw: str, authorization: str | None, body: bytes, ip: str | None) -> dict[str, Any]:
    device_id = parse_device_id(device_id_raw)
    try:
        req = SessionBody.model_validate(_json(body))
    except ValidationError as exc:
        raise ApiError(400, "invalid_request", "invalid session request") from exc
    if req.device_id is not None and req.device_id != device_id_raw:
        raise ApiError(400, "invalid_request", "device_id does not match the path")
    s = get_settings()
    with _db() as db:
        device = db.execute(select(Device).where(Device.id == device_id).with_for_update()).scalar_one_or_none()
        if device is None:
            # The uniform 401 (review item 5): nothing tells a stranger whether a device id exists.
            SESSION_REFRESH.labels("none", "denied").inc()
            raise ApiError(401, "unauthorized", "invalid credentials")
        bearer = bearer_from_header(authorization)
        code = gone_code(device)
        if code is not None:
            # 410 only to the holder of a credential this device had (current or historical: its sessions
            # were revoked with it); anyone else gets the same 401 as for a live device.
            owned = (
                bearer is not None
                and db.execute(
                    select(DeviceSession.id).where(
                        DeviceSession.token_hash == hash_credential(bearer), DeviceSession.device_id == device.id
                    )
                ).first()
            )
            SESSION_REFRESH.labels("none", "gone" if owned else "denied").inc()
            if owned:
                raise device_gone(code)
            raise ApiError(401, "unauthorized", "invalid credentials")
        mode = None
        current = None
        if bearer is not None:
            current = db.execute(
                select(DeviceSession).where(DeviceSession.token_hash == hash_credential(bearer))
            ).scalar_one_or_none()
            latest = latest_generation(db, device.id)
            within_grace = current is not None and (
                (utc_now() - to_utc(current.expires_at)).total_seconds() <= s.agent_session_refresh_grace_s
            )
            if current is not None and current.device_id == device.id and within_grace:
                if current.revoked_at is None and current.generation == latest:
                    mode = "bearer"
                elif current.revoke_reason == "rotated" and current.generation == latest - 1:
                    # The response of the previous refresh was lost: the agent retries with the old
                    # bearer. Accept it once, and only if the newer bearer has never been used.
                    newest = db.execute(
                        select(DeviceSession).where(
                            DeviceSession.device_id == device.id, DeviceSession.generation == latest
                        )
                    ).scalar_one_or_none()
                    if newest is not None and newest.last_used_at is None and newest.revoked_at is None:
                        mode = "bearer_retry"
        if mode is None and req.registration_token:
            try:
                token = lock_enrollment_token(db, req.registration_token)
            except ApiError:
                token = None
            # Only the token that enrolled this very device, and only when re-authentication was
            # explicitly enabled on it (the agent deletes its token after enrolling).
            if (
                token is not None
                and token.allow_session_reauth
                and token.tenant_id == device.tenant_id
                and device.enrollment_token_id == token.id
            ):
                mode = "registration_token"
        now = utc_now()
        ident = db.get(DeviceIdentity, device.id)
        if mode is None and req.pop is not None and current is not None and current.device_id == device.id:
            # A historical credential of this very device with a proof of possession: a copy of a cloned image
            # (or the original whose session a copy took). Only a valid proof by the registered key counts,
            # and the answer stays the uniform 401 unless the clone verdict says otherwise.
            mode = _identity_on_denied(db, device, ident, req, now, ip, current)
        if mode is None:
            SESSION_REFRESH.labels("none", "denied").inc()
            audit.record(
                db,
                action="device.session_refresh",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                outcome="denied",
                ip=ip,
            )
            db.commit()
            raise ApiError(401, "unauthorized", "invalid credentials")
        require_usable_device(db, device)
        if mode not in ("identity_recovery", "snapshot_rollback"):
            _check_proof(db, device, ident, req, mode, now, ip)
        generation = latest_generation(db, device.id) + 1
        revoke_sessions(db, device.id, "rotated" if mode in ("bearer", "bearer_retry") else "reauthenticated")
        new_bearer, ttl = issue_session(db, device, generation)
        _touch(device)
        if mode == "snapshot_rollback":
            audit.record(
                db,
                action="device.session_rollback_recovery",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                target_type="device",
                target_id=str(device.id),
                ip=ip,
            )
        if mode == "identity_recovery":
            audit.record(
                db,
                action="device.session_identity_recovery",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                target_type="device",
                target_id=str(device.id),
                ip=ip,
            )
        if mode == "registration_token":
            audit.record(
                db,
                action="device.session_reauth",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                target_type="device",
                target_id=str(device.id),
                ip=ip,
            )
        db.commit()
        SESSION_REFRESH.labels(mode, "ok").inc()
        return {"session_bearer": new_bearer, "expires_in": ttl}


def _check_proof(
    db: Session,
    device: Device,
    ident: DeviceIdentity | None,
    req: SessionBody,
    mode: str,
    now: datetime,
    ip: str | None,
) -> None:
    """Agent package D: the proof of possession of an authorized refresh. A device with a registered key must
    prove it (401 ``pop_*`` otherwise, committed with its audit); a legacy device without a key passes as before,
    and registers one late with its first valid v2 proof. A copy of a cloned image gets ``410 cloned``."""
    s = get_settings()
    try:
        proof = device_identity.verify(db, device, ident, req.pop, now, s.agent_pop_window_s)
    except device_identity.PopRefused as refused:
        device_identity.refused(db, device, ident, refused.code, req.pop, now, ip)
        db.commit()
        SESSION_REFRESH.labels(mode, refused.code).inc()
        AGENT_AUTH_FAIL.labels(refused.code).inc()
        # The agent signs with the server clock it reads from ``Date``: this very answer carries it (uvicorn and
        # nginx add one too; explicit so a front that strips it cannot leave a skewed agent without a fix).
        raise ApiError(
            401, refused.code, "proof of possession refused", headers={"Date": formatdate(usegmt=True)}
        ) from None
    if proof is None:
        if (ident is None or ident.public_key is None) and _tenant_requires_pop(db, device):
            # ``tenants.require_pop``: a keyless (legacy) device authenticates with the bearer alone, which a copy
            # of the credential replays. Same answer as any refused proof; the agent registers a key (late, with a
            # v2 proof) or enrolls again.
            code = "pop_required"
            device_identity.refused(db, device, ident, code, req.pop, now, ip)
            db.commit()
            SESSION_REFRESH.labels(mode, code).inc()
            AGENT_AUTH_FAIL.labels(code).inc()
            raise ApiError(401, code, "proof of possession refused", headers={"Date": formatdate(usegmt=True)})
        return
    if ident is None or ident.public_key is None:
        ident = device_identity.register_late(db, device, ident, proof, now)
        audit.record(
            db,
            action="device.identity_registered",
            actor_type="device",
            actor_id=str(device.id),
            tenant_id=device.tenant_id,
            target_type="device",
            target_id=str(device.id),
            ip=ip,
            detail={"key_source": "late", "public_key": ident.public_key[:16] if ident.public_key else None},
        )
    verdict = device_identity.observe(db, device, ident, proof, now, s.identity_clone_window_s, authorized=True, ip=ip)
    if verdict == "cloned_copy":
        db.commit()
        SESSION_REFRESH.labels(mode, "cloned").inc()
        raise device_gone(device_identity.CLONED)


def _tenant_requires_pop(db: Session, device: Device) -> bool:
    return bool(db.execute(select(Tenant.require_pop).where(Tenant.id == device.tenant_id)).scalar_one_or_none())


# A credential the operator or the platform took away never comes back by a restore (only rotation/re-auth/expiry).
ROLLBACK_REVOKE_REASONS = (None, "rotated", "reauthenticated")


def _identity_on_denied(
    db: Session,
    device: Device,
    ident: DeviceIdentity | None,
    req: SessionBody,
    now: datetime,
    ip: str | None,
    stale: DeviceSession,
) -> str | None:
    """A refused credential that is one of this device's own, with a proof: the clone verdict. ``410 cloned`` to
    the copy, ``identity_recovery`` for the original whose session a copy took, ``snapshot_rollback`` for the host
    restored from a snapshot (``_rollback_allowed``), None for the uniform 401."""
    if ident is None or ident.public_key is None:
        return None
    s = get_settings()
    try:
        proof = device_identity.verify(db, device, ident, req.pop, now, s.agent_pop_window_s)
    except device_identity.PopRefused:
        return None
    if proof is None:
        return None
    verdict = device_identity.observe(db, device, ident, proof, now, s.identity_clone_window_s, authorized=False, ip=ip)
    if verdict == "cloned_copy":
        db.commit()
        SESSION_REFRESH.labels("none", "cloned").inc()
        raise device_gone(device_identity.CLONED)
    if verdict == "rollback":
        return "snapshot_rollback" if _rollback_allowed(db, device, stale, now, ip) else None
    return "identity_recovery" if verdict == "recover" else None


def _rollback_allowed(db: Session, device: Device, stale: DeviceSession, now: datetime, ip: str | None) -> bool:
    """docs/features/device-identity.md "Snapshot restored": the stale bearer lost its place to rotation (never to the
    operator), and nobody has used the newest bearer, nor the device talked, for ``identity_rollback_quiet_s``. A
    newest holder still talking is another live host with the same hardware: the 401 stays."""
    quiet = get_settings().identity_rollback_quiet_s
    if quiet <= 0 or stale.revoke_reason not in ROLLBACK_REVOKE_REASONS:
        return False
    latest = latest_generation(db, device.id)
    newest = db.execute(
        select(DeviceSession).where(DeviceSession.device_id == device.id, DeviceSession.generation == latest)
    ).scalar_one_or_none()
    if newest is None or newest.id == stale.id:
        return False
    seen = [t for t in (device.last_seen_at, newest.last_used_at, newest.created_at) if t is not None]
    last = max(to_utc(t) for t in seen)
    if (now - last).total_seconds() < quiet:
        return False
    device_identity.rolled_back(db, device, stale.generation, latest, last, ip)
    return True


@app.post("/devices/{device_id}/session")
async def refresh_session(device_id: str, request: Request) -> JSONResponse:
    body = await read_body_limited(request, MAX_JSON_BODY)
    result = await run_in_threadpool(
        _refresh, device_id, request.headers.get("authorization"), body, client_ip(request)
    )
    return JSONResponse(result)


def _deregister(device_id_raw: str, authorization: str | None, body: bytes, ip: str | None) -> Response:
    """openedr/deregistration.py: completed on a verified proof (the device key's, or an open uninstall token);
    otherwise recorded, alerted and left for an administrator (the agent still gets its success)."""
    device_id = parse_device_id(device_id_raw)
    bearer = bearer_from_header(authorization)
    if bearer is None:
        raise ApiError(401, "unauthorized", "missing bearer")
    with _db() as db:
        session = db.execute(
            select(DeviceSession).where(DeviceSession.token_hash == hash_credential(bearer))
        ).scalar_one_or_none()
        if session is None or session.device_id != device_id:
            raise ApiError(401, "unauthorized", "invalid credentials")
        device = db.execute(select(Device).where(Device.id == device_id).with_for_update()).scalar_one_or_none()
        code = gone_code(device)
        if device is None or code is not None:
            # Already gone (contract §1.3): the agent deletes its credentials on 410.
            return JSONResponse({"code": code or "device_removed"}, status_code=410)
        if session.revoked_at is not None or to_utc(session.expires_at) <= utc_now():
            raise ApiError(401, "unauthorized", "credential expired")
        now = utc_now()
        ident = db.get(DeviceIdentity, device.id)
        has_key = ident is not None and ident.public_key is not None
        if _deregister_proof(db, device, ident, body, now) == "pop":
            deregistration.complete(db, device, now, "pop", ip)
        elif deregistration.uninstall_authorized(db, device, now):
            deregistration.complete(db, device, now, "uninstall_token", ip)
        else:
            deregistration.request(db, device, now, ip, has_key=has_key)
        db.commit()
        return JSONResponse({})


def _deregister_proof(
    db: Session, device: Device, ident: DeviceIdentity | None, body: bytes, now: datetime
) -> str | None:
    """``pop`` when the body carries a valid proof of possession of the device's registered key (the agents of today
    send ``{}``), else None. A bad or replayed proof is no proof (never a reason to fail the agent's uninstall)."""
    if ident is None or ident.public_key is None or not body.strip():
        return None
    try:
        pop = SessionBody.model_validate(_json(body)).pop
        proof = device_identity.verify(db, device, ident, pop, now, get_settings().agent_pop_window_s)
    except (ValidationError, ApiError, device_identity.PopRefused):
        return None
    return "pop" if proof is not None and proof.pop.public_key in (None, ident.public_key) else None


@app.post("/devices/{device_id}/deregister")
async def deregister(device_id: str, request: Request) -> Response:
    body = await read_body_limited(request, MAX_JSON_BODY)
    return await run_in_threadpool(
        _deregister, device_id, request.headers.get("authorization"), body, client_ip(request)
    )


# ----------------------------------------------------------------------------- status


def _status(device_id: str, authorization: str | None, body: bytes, ip: str | None = None) -> dict[str, Any]:
    with _db() as db:
        ctx = authenticate(db, authorization, device_id)  # credentials first, then the XML (N-16)
        try:
            report = parse_status(body)
        except StatusXmlError as exc:
            STATUS_REPORTS.labels("invalid").inc()
            raise ApiError(400, "invalid_status", str(exc)) from exc
        device = ctx.device
        if report.device_id and report.device_id != str(device.id):
            STATUS_REPORTS.labels("mismatch").inc()
            raise ApiError(400, "invalid_status", "deviceId does not match the credential")
        if report.tenant_id and report.tenant_id != str(device.tenant_id):
            STATUS_REPORTS.labels("mismatch").inc()
            raise ApiError(400, "invalid_status", "tenantId does not match the credential")
        now = utc_now()
        named_before = device_dim.identity(device)
        device.hostname = report.computer_name or device.hostname
        device.agent_version = report.software_version or device.agent_version
        device.os_name = report.operating_system or device.os_name
        device.kernel_version = report.kernel_version or device.kernel_version
        device.arch = report.architecture or device.arch
        # Before os/isServer change: both decide what is sendable (``fim`` only reaches Windows servers).
        previous_kinds = compile_inputs(device)
        # Contract C4: the platform follows what the agent reports (Windows: "Windows ..." / isServer / osVersion).
        if report.operating_system:
            device.os = "windows" if "windows" in report.operating_system.lower() else "linux"
        if report.is_server_reported:
            device.is_server = report.is_server
        if report.os_version:
            device.os_version = report.os_version
        snapshot = report.snapshot()
        # Contract §12.2: the sensor's drops since the previous status (device_health judges the window).
        before = device.status_snapshot or {}
        window = sensor_window(
            before.get("sensorHealth"),
            snapshot.get("sensorHealth"),
            device.last_status_at,
            previous_window=before.get(WINDOW),
            previous_timestamp=before.get("timestamp"),
            current_timestamp=report.timestamp,
            now=now,
        )
        if window is not None:
            snapshot[WINDOW] = window
        # Contract §12.3: the same per-status reading for the log lines the agent's sources dropped (device_health).
        log_window = log_sources_window(
            before.get("logSources"),
            snapshot.get("logSources"),
            device.last_status_at,
            previous_window=before.get(LOG_SOURCES_WINDOW),
            previous_timestamp=before.get("timestamp"),
            current_timestamp=report.timestamp,
            now=now,
        )
        if log_window is not None:
            snapshot[LOG_SOURCES_WINDOW] = log_window
        # Agent contract telemetria-perdas §4: the same per-status reading for <telemetryLoss> (device_health).
        lost = loss_window(
            before.get("telemetryLoss"),
            snapshot.get("telemetryLoss"),
            device.last_status_at,
            previous_window=before.get(LOSS_WINDOW),
            previous_timestamp=before.get("timestamp"),
            current_timestamp=report.timestamp,
            now=now,
        )
        if lost is not None:
            snapshot[LOSS_WINDOW] = lost
        # What this status adds to the agent's loss counters, kept with its interval: an investigation over a past
        # window can then be told what was lost in it (openedr/loss_history.py).
        loss_history.observe(
            db, device, before, snapshot, previous_at=device.last_status_at, now=now, timestamp=report.timestamp
        )
        # The intervals in which the sensor lost events (<telemetryLoss><gap>), once per id.
        loss_history.record_gaps(db, device, report.telemetry_loss, now)
        # Audit B4: remember that the device reported <integrity>, so its disappearance is a warning.
        if isinstance(snapshot.get("integrity"), dict):
            snapshot[INTEGRITY_SEEN] = str(int(now.timestamp()))
            # Round 2 contract: the retained manifest's hash against the releases this platform published.
            reported = snapshot["integrity"].get("manifestSha256")
            target = device_target(device.os, device.arch)
            verdict = manifest_verdict(db, target, reported) if reported else None
            if verdict is not None:
                snapshot[INTEGRITY_MANIFEST] = verdict
        elif isinstance(before.get(INTEGRITY_SEEN), str):
            snapshot[INTEGRITY_SEEN] = before[INTEGRITY_SEEN]
        # Crash reporting (agent docs/contratos/crash-reporting.md): a panic the previous status did not show.
        news = crash_news(before.get("crashes"), snapshot.get("crashes"), before.get(CRASH_NEW), now)
        if news is not None:
            snapshot[CRASH_NEW] = news
        # The host clock against this gateway's (device_health.clock_check): signed actions fail beyond 120 s.
        skew = clock_skew_s(report.timestamp, now)
        if skew is not None:
            snapshot[CLOCK] = {"skewSeconds": str(skew)}
        device.status_snapshot = snapshot
        # Políticas de controle (docs/features/politicas-de-controle.md §4): o firewall que entra num problema (erro,
        # status velho, conflitos) vira alerta da plataforma; não há feed de firewall na v1.
        alerts.firewall_status_alerts(db, device, before, snapshot)
        # O bloqueio de rede (contrato do agente bloqueio-rede.md §3) do mesmo jeito: erro ou status velho.
        alerts.network_block_status_alerts(db, device, before, snapshot)
        # The sensor out (or in a planned restart) while a ransomware or tamper incident is open: a critical platform
        # alert at once, in the incident's case (the agent's own SENSOR-DOWN waits out the planned-restart window).
        alerts.sensor_out_from_status(db, device, before, snapshot, now)
        # Guarda do BitLocker (contrato §26.3 item 4): o protetor que some do recoveryKeyIds vira "substituído".
        recovery_keys.supersede_from_status(db, device, snapshot)
        # The agent rejoined by itself (signed expiresAt): the console follows, audited.
        previous_isolation = device.isolation_state
        synced = sync_isolation_from_status(db, device, snapshot.get("isolation"))
        if synced is not None:
            audit.record(
                db,
                action="device.isolation_reported",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                target_type="device",
                target_id=str(device.id),
                ip=ip,
                detail={
                    "from": previous_isolation,
                    "to": synced,
                    "last_change": snapshot["isolation"].get("lastChange"),
                },
            )
        # Network isolation of single containers (Linux, <containerIsolation>): the agent's list is the truth; the
        # console follows it, audited (the automatic containment of the policies has no action of its own).
        for change in container_isolation.sync_from_status(db, device, report.container_isolation, now):
            audit.record(
                db,
                action="container.isolation_reported",
                actor_type="device",
                actor_id=str(device.id),
                tenant_id=device.tenant_id,
                target_type="device",
                target_id=str(device.id),
                ip=ip,
                detail=change,
            )
        # Console vs agent isolation disagreement, counted over consecutive reports (device_health: bad from 2).
        mismatch = isolation_mismatch_count(device, snapshot.get("isolation"), before.get(ISOLATION_MISMATCH))
        if mismatch:
            snapshot[ISOLATION_MISMATCH] = {"count": str(mismatch)}
        # A new chunk kind, an agent that now accepts the schema-2 ``updating`` (ring, downgrade; §16), or a Linux
        # agent that now announces the safe RansomGuard engine (block no longer withheld; ransomguard.md §1.1).
        # Ou um agente Windows que passou a anunciar memória/boot na varredura agendada (PR #137 do agente).
        # Ou um agente que passou a ler o chunk behavior v2 (modo por regra; comportamental.md §1.2) ou v3 (permissão
        # de resposta e trava; §1.3), ou que deixou de ler (rebaixamento de versão do agente).
        # Ou um agente que passou a anunciar o modo do ML pela política (<policy antimalwareMl>, agent PR #112).
        # Ou um agente que passou a ler (ou deixou de ler) a v2 das políticas de dispositivos ou de criptografia
        # (<capabilities deviceControlPolicyVersions>, <policy diskEncryptionPolicyVersions>).
        # Ou um agente que passou a ler a v2 do app_control (governança ativa de IA, <policy
        # appControlPolicyVersions>) ou a ter as tabelas com porta do pacote agendado (<policy
        # aiInstanceContainment|aiGovernance>): compiler.compile_inputs.
        current = compile_inputs(device)
        if current != previous_kinds:
            compile_device(db, device)
        _store_update_status(db, device, report.extensions.get("update"), now)
        device.last_status_at = now
        device.last_seen_at = now
        _touch(device)
        _resolve_clone(db, device, ip)
        db.commit()
        if device_dim.identity(device) != named_before:
            device_dim.record([device])  # the hunting views' device name and system (best effort)
    STATUS_REPORTS.labels("ok").inc()
    return {}


def _from_unix(value: int | None) -> datetime | None:
    """A reported Unix time as a datetime, or None (unknown) when the platform cannot represent it: a
    bad value in ``<update>`` must never cost the rest of the status (parse_update bounds it already)."""
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _store_update_status(db: Session, device: Device, attrs: dict[str, str] | None, now: datetime) -> None:
    """The device's ``<update>`` element (contract §8.6): the last one received replaces the previous.

    A change of the installed version is recorded (``previous_version``, ``version_changed_at``): it is what lets the
    platform vouch for the stops the agent's own update made (``alerts.confirm_update_stops``)."""
    upd = parse_update(attrs)
    if upd is None:
        return
    before = db.get(DeviceUpdateStatus, device.id)
    changed = (
        before is not None
        and bool(before.installed_version)
        and bool(upd.agent_version)
        and before.installed_version != upd.agent_version
    )
    values = {
        "tenant_id": device.tenant_id,
        "installed_version": upd.agent_version,
        "pending_version": upd.pending_version,
        "content_sequence": upd.content_sequence,
        "content": upd.content,
        "last_check_at": _from_unix(upd.last_check),
        "last_result": upd.last_result,
        "last_error": upd.last_error,
        "last_error_at": _from_unix(upd.last_error_at),
        "product_deferred": upd.product_deferred,
        "update_now": upd.update_now,
        "ring": upd.ring,
        "reported_at": now,
    }
    if changed:
        values.update(previous_version=before.installed_version if before else None, version_changed_at=now)
    db.execute(
        pg_insert(DeviceUpdateStatus)
        .values(device_id=device.id, **values)
        .on_conflict_do_update(index_elements=[DeviceUpdateStatus.device_id], set_=values)
    )
    if changed:
        # The stop alerts of this update may have arrived first: they are confirmed now.
        alerts.confirm_update_stops(db, device.tenant_id, device.id, now)


@app.post("/devices/{device_id}/status")
async def post_status(device_id: str, request: Request) -> JSONResponse:
    body = await read_body_limited(request, get_settings().status_max_body_bytes)
    return JSONResponse(
        await run_in_threadpool(_status, device_id, request.headers.get("authorization"), body, client_ip(request))
    )


# ----------------------------------------------------------------------------- feeds


def _feed(device_id: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
    """One telemetry batch (contract §6, §7). Three steps, so that the durable ClickHouse insert runs with NO
    PostgreSQL connection checked out (before, each in-flight batch kept a pooled connection idle in transaction for
    the whole insert, and a few agents catching up a backlog in parallel exhausted the pool):

    1. a short transaction authenticates, decodes, checks the ledger and reads the batch's earlier attempt;
    2. the durable insert, outside any transaction;
    3. a short transaction records the ledger row, the action results, the alerts and ``last_seen_at``.

    Idempotency (Fase 0, docs/ARCHITECTURE.md "Telemetry path"): a batch in the ledger answers 202 without writing
    anything; otherwise the insert carries the batch's deduplication token, so a batch ClickHouse already holds (its
    answer was lost, the client timed out while the server kept writing) is not stored twice, and every row of every
    attempt gets the same key (``received`` is the first attempt's receive time when a row depends on it).

    A failure is classified (``openedr.gateway.failures``): a storage outage is a 503 and is never counted; a batch
    whose own content fails is quarantined at once with a 2xx; anything else is a 503 counted per batch, quarantined
    after ``feed_poison_max_attempts``. So no batch can hold the agent's queue forever.
    """
    s = get_settings()
    deadline = time.monotonic() + s.feed_time_budget_s
    with _db() as db:
        ctx = authenticate(db, headers.get("authorization"), device_id)
        device = ctx.device
        hdr_device = headers.get("x-device-id")
        if hdr_device is not None and hdr_device != str(device.id):
            raise ApiError(400, "invalid_request", "X-Device-Id does not match the path")
        hdr_tenant = headers.get("x-tenant-id")
        if hdr_tenant is not None and hdr_tenant != str(device.tenant_id):
            raise ApiError(403, "tenant_mismatch", "X-Tenant-Id does not match the credential")
        data = inflate(
            body, headers.get("content-encoding"), headers.get("x-uncompressed-length"), s.feed_max_uncompressed_bytes
        )
        batch = decode_batch(data, headers.get("x-batch-id"), s.feed_max_items)
        ledger = (
            db.execute(
                select(FeedBatch.body_sha256).where(
                    FeedBatch.device_id == device.id, FeedBatch.batch_id == batch.batch_id
                )
            )
            .scalars()
            .all()
        )
        if batch.body_sha256 in ledger:
            _touch(device)
            db.commit()
            FEED_BATCHES.labels("duplicate").inc()
            return 202, {"accepted": 0, "duplicate": True}
        if ledger:
            FEED_BATCH_ID_REUSE.inc()  # same batchId, different body: the agent reset its WAL
        attempt = _FeedAttempt(device.id, device.tenant_id, batch.batch_id, batch.body_sha256)
        earlier = db.get(FeedBatchAttempt, attempt.key)
        if earlier is not None:
            attempt.received, attempt.failures, attempt.recorded = (
                to_utc(earlier.first_received_at),
                earlier.attempts,
                True,
            )
        elif needs_reference_time(batch.items, attempt.received):
            attempt.pin(db)  # a row takes its time from `received`: every attempt must use this one
        device_uuid, tenant_uuid = device.id, device.tenant_id
        # Conversas com IA: fora de `events`, no armazenamento próprio (ai_conversations, data lake 0025).
        conversation_items = [item for item in batch.items if item.feed == CONVERSATION_FEED]
        keep_days = ai_conversations.retention_days(db, tenant_uuid) if conversation_items else 0
        db.commit()
    if conversation_items:
        batch.items = [item for item in batch.items if item.feed != CONVERSATION_FEED]
    stage = "prepare"
    rows: list[list[Any]] = []
    try:
        conv_events = []
        for item in conversation_items:
            try:
                conv_events.append(ai_conversations.parse_agent_row(item.columns))
            except ai_conversations.ConvError as exc:
                batch.invalid_items += 1
                CONVERSATION_REJECTED.labels(exc.path.split("[")[0][:32]).inc()
        conv_rows = ai_conversations.rows(str(tenant_uuid), str(device_uuid), conv_events, attempt.received, keep_days)
        rows, alert_rows, auth_rows, session_rows = _feed_rows(str(tenant_uuid), str(device_uuid), batch, attempt)
        stage = "clickhouse"
        token = clickhouse.feed_dedup_token(str(device_uuid), batch.batch_id, batch.body_sha256)
        if conv_rows:
            ai_conversations.store(conv_rows, token, deadline)
        if rows:
            with FEED_INSERT_SECONDS.time():
                clickhouse.insert_events(rows, token, deadline)
        stage = "postgres"
        with _db() as db:
            device = db.get(Device, device_uuid)
            if device is None:
                # Removed while its batch was being stored: the rows are in ClickHouse, nothing to record.
                raise device_gone("device_removed")
            _ledger_row(db, attempt, len(rows) + len(conv_rows), batch.uncompressed_bytes)
            results = [item.columns for item in batch.items if item.feed == "action_result"]
            if results:
                apply_action_results(db, tenant_uuid, device_uuid, results)
            # The container isolation timeline (isolated, released, isolation_expired, isolation_container_gone): why
            # an isolation ended, and the container's name and image (never its state: the status is the source of
            # truth).
            container_rows = [item.columns for item in batch.items if item.feed == "container_events"]
            if container_rows:
                container_isolation.observe_events(db, device, container_rows)
            if alert_rows:
                alerts.ingest(db, tenant_uuid, device_uuid, alert_rows)
            auth_detection.observe_batch(db, device, auth_rows)
            # Who is logged in, from the session rows the agent already sends (openedr/device_users.py).
            device_users.observe_batch(db, device, session_rows)
            if attempt.recorded:
                attempt.forget(db)
            _touch(device)
            db.commit()
    except ApiError:
        raise
    except Exception as exc:  # noqa: BLE001 - classified in _feed_failed: 503, counted 503 or quarantine
        # um lote com conversas de IA nunca vai inteiro à quarentena: o conteúdo só vive no seu armazenamento
        kept = b"" if conversation_items else body
        return _feed_failed(exc, stage, attempt, batch, kept, headers, len(rows))
    for item in batch.items:
        FEED_ROWS.labels(item.feed if item.feed in METRIC_FEEDS else "other").inc()
    FEED_BATCHES.labels("ok").inc()
    return 202, {"accepted": len(rows) + len(conv_rows), "invalid": batch.invalid_items}


class _FeedAttempt:
    """One batch's row in ``feed_batch_attempt`` (models.FeedBatchAttempt): its first receive time and its counted
    failures."""

    def __init__(self, device_id: uuid.UUID, tenant_id: uuid.UUID, batch_id: int, body_sha256: str) -> None:
        self.device_id, self.tenant_id, self.batch_id, self.body_sha256 = device_id, tenant_id, batch_id, body_sha256
        self.received = utc_now()
        self.failures = 0
        self.recorded = False  # a row exists (or may exist) for this batch

    @property
    def key(self) -> tuple[uuid.UUID, int, str]:
        return (self.device_id, self.batch_id, self.body_sha256)

    def _where(self) -> Any:
        return (
            (FeedBatchAttempt.device_id == self.device_id)
            & (FeedBatchAttempt.batch_id == self.batch_id)
            & (FeedBatchAttempt.body_sha256 == self.body_sha256)
        )

    def _insert(self, attempts: int, error: str | None) -> Any:
        return pg_insert(FeedBatchAttempt).values(
            device_id=self.device_id,
            batch_id=self.batch_id,
            body_sha256=self.body_sha256,
            tenant_id=self.tenant_id,
            first_received_at=self.received,
            attempts=attempts,
            last_error=error,
            last_attempt_at=utc_now(),
        )

    def pin(self, db: Session) -> None:
        """Record the receive time before the insert (a concurrent attempt of the same batch may have won)."""
        db.execute(self._insert(0, None).on_conflict_do_nothing())
        self.received = to_utc(db.execute(select(FeedBatchAttempt.first_received_at).where(self._where())).scalar_one())
        self.recorded = True

    def record_failure(self, error: str, counted: bool) -> int:
        """Keep the first receive time and, for a counted failure, add one; returns the failures counted so far."""
        stmt = self._insert(int(counted), error)
        stmt = stmt.on_conflict_do_update(
            index_elements=["device_id", "batch_id", "body_sha256"],
            set_={
                "attempts": FeedBatchAttempt.attempts + int(counted),
                "last_error": stmt.excluded.last_error,
                "last_attempt_at": stmt.excluded.last_attempt_at,
            },
        ).returning(FeedBatchAttempt.attempts)
        with _db() as db:
            failures = int(db.execute(stmt).scalar_one())
            db.commit()
        self.recorded = True
        return failures

    def forget(self, db: Session) -> None:
        db.execute(delete(FeedBatchAttempt).where(self._where()))


def _feed_rows(
    tenant: str, dev: str, batch: DecodedBatch, attempt: _FeedAttempt
) -> tuple[list[list[Any]], list[alerts.FeedRow], list[Any], list[tuple[str, dict[str, str], datetime]]]:
    """The ClickHouse rows of a batch and the rows of its PostgreSQL side effects. Every value is a function of the
    batch and of ``attempt.received`` only, so every attempt of the batch produces the same rows."""
    received = attempt.received
    rows: list[list[Any]] = []
    alert_rows: list[alerts.FeedRow] = []
    auth_rows = []
    session_rows: list[tuple[str, dict[str, str], datetime]] = []
    clamped = 0
    for i, item in enumerate(batch.items):
        observed, raw_ts, flag = guard_time(item.observed_at, received)
        clamped += flag == "clamped"
        if behavior.is_observation(item.feed, item.columns):
            # Motor comportamental em sombra (agent contract comportamental.md §5): the chain is checked (an invalid
            # one is dropped, the row stays) and the row is identified by (device, detection_id). Never an alert.
            behavior.sanitize(item.columns, dev)
            item.natural_key = behavior.natural_key(item.columns) or item.natural_key
        eid = event_id(dev, batch, i, item)
        if item.feed in alerts.ALERT_FEEDS:
            alert_rows.append(alerts.FeedRow(item.feed, item.columns, eid, observed))
        if not flag and item.feed in auth_detection.AUTH_FEEDS:
            auth_rows.append((item.feed, item.columns, eid, observed))
        if not flag and item.feed in device_users.FEEDS:
            session_rows.append((item.feed, item.columns, observed))
        rows.append([tenant, dev, item.feed, eid, observed, raw_ts, flag, received, batch.batch_id, i, item.columns])
    if clamped:
        FEED_CLOCK_SKEW.inc(clamped)
    return rows, alert_rows, auth_rows, session_rows


def _ledger_row(db: Session, attempt: _FeedAttempt, items: int, uncompressed_bytes: int) -> None:
    db.execute(
        pg_insert(FeedBatch)
        .values(
            device_id=attempt.device_id,
            tenant_id=attempt.tenant_id,
            batch_id=attempt.batch_id,
            body_sha256=attempt.body_sha256,
            items=items,
            uncompressed_bytes=uncompressed_bytes,
        )
        .on_conflict_do_nothing(constraint="uq_feed_batch")
    )


def _feed_failed(
    exc: Exception,
    stage: str,
    attempt: _FeedAttempt,
    batch: DecodedBatch,
    body: bytes,
    headers: dict[str, str],
    stored_rows: int,
) -> tuple[int, dict[str, Any]]:
    """A batch that failed after it was authenticated and decoded: 503 (the agent sends it again) or, for a batch
    that would fail forever, quarantine and 202 (the agent's queue moves on). See ``openedr.gateway.failures``."""
    s = get_settings()
    kind = failures.classify(exc)
    error = f"{stage}: {type(exc).__name__}: {exc}"[:512]
    dev = str(attempt.device_id)
    unavailable = ApiError(
        503,
        "storage_unavailable" if stage == "clickhouse" else "unavailable",
        "telemetry store unavailable, retry later" if stage == "clickhouse" else "temporarily unavailable, retry later",
        headers={"Retry-After": str(s.feed_retry_after_s)},
    )
    log_event(
        logger,
        logging.WARNING,
        "feed batch failed",
        device=dev,
        batch=batch.batch_id,
        stage=stage,
        failure=kind.value,
        error=type(exc).__name__,
    )
    if kind is failures.Failure.UNAVAILABLE:
        FEED_BATCHES.labels("storage_unavailable" if stage == "clickhouse" else "database_unavailable").inc()
        # Not counted, but the first receive time is kept (a row near the clock window edge keeps its key).
        with suppress(Exception):
            attempt.record_failure(error, counted=False)
        raise unavailable from exc
    if kind is failures.Failure.RETRY:
        try:
            attempt.failures = attempt.record_failure(error, counted=True)
        except Exception as record_exc:  # cannot even count: the database is the problem, the agent retries
            FEED_BATCHES.labels("database_unavailable").inc()
            raise unavailable from record_exc
        if attempt.failures < s.feed_poison_max_attempts:
            FEED_BATCHES.labels("retry").inc()
            raise unavailable from exc
        reason = "attempts"
    else:
        attempt.failures += 1
        reason = "deterministic"
    try:
        with _db() as db:
            device = db.get(Device, attempt.device_id)
            if device is None:
                raise device_gone("device_removed")
            if db.execute(
                select(FeedBatch.id).where(
                    FeedBatch.device_id == attempt.device_id,
                    FeedBatch.batch_id == attempt.batch_id,
                    FeedBatch.body_sha256 == attempt.body_sha256,
                )
            ).first():
                # Another attempt of this batch (the agent's resend overlapping this request) completed it meanwhile:
                # a constraint this attempt hit was that race, not the batch.
                FEED_BATCHES.labels("duplicate").inc()
                return 202, {"accepted": 0, "duplicate": True}
            since = utc_now() - timedelta(seconds=s.feed_quarantine_brake_window_s)
            others = db.execute(
                select(func.count(func.distinct(FeedQuarantine.device_id))).where(
                    FeedQuarantine.quarantined_at >= since, FeedQuarantine.device_id != attempt.device_id
                )
            ).scalar_one()
            if others + 1 >= s.feed_quarantine_brake_devices:
                db.rollback()
                FEED_BATCHES.labels("quarantine_braked").inc()
                log_event(
                    logger,
                    logging.ERROR,
                    "feed quarantine braked: batches of many devices fail, a fleet-wide fault (503, not quarantined)",
                    device=dev,
                    batch=batch.batch_id,
                    stage=stage,
                    devices_quarantined=others,
                    error=error,
                )
                raise unavailable from exc
            _ledger_row(db, attempt, stored_rows if stage == "postgres" else 0, batch.uncompressed_bytes)
            db.execute(
                pg_insert(FeedQuarantine)
                .values(
                    device_id=attempt.device_id,
                    tenant_id=attempt.tenant_id,
                    batch_id=attempt.batch_id,
                    body_sha256=attempt.body_sha256,
                    reason=reason,
                    stage=stage,
                    error=error,
                    attempts=attempt.failures,
                    content_encoding=(headers.get("content-encoding") or "identity")[:16],
                    body=body,
                    quarantined_at=utc_now(),
                )
                .on_conflict_do_nothing(constraint="uq_feed_quarantine")
            )
            attempt.forget(db)
            _touch(device)
            db.commit()
    except ApiError:
        raise
    except Exception as quarantine_exc:
        logger.exception("feed batch quarantine failed")
        FEED_BATCHES.labels("database_unavailable").inc()
        raise unavailable from quarantine_exc
    FEED_BATCHES.labels("quarantined").inc()
    log_event(
        logger,
        logging.ERROR,
        "feed batch quarantined",
        device=dev,
        batch=batch.batch_id,
        stage=stage,
        reason=reason,
        attempts=attempt.failures,
        error=error,
    )
    accepted = stored_rows if stage == "postgres" else 0
    return 202, {"accepted": accepted, "invalid": batch.invalid_items, "quarantined": True}


@app.post("/devices/{device_id}/feeds/{feed}")
async def post_feed(device_id: str, feed: str, request: Request) -> JSONResponse:
    if not feed.replace("_", "").isalnum() or len(feed) > 64:
        raise ApiError(404, "not_found", "unknown feed endpoint")
    body = await read_body_limited(request, get_settings().feed_max_body_bytes)
    headers = {k.lower(): v for k, v in request.headers.items()}
    try:
        status, payload = await run_in_threadpool(_feed, device_id, headers, body)
    except ApiError as exc:
        if exc.status != 503:
            FEED_BATCHES.labels(f"rejected_{exc.status}").inc()
        raise
    except Exception as exc:
        FEED_BATCHES.labels("database_unavailable").inc()
        logger.exception("feed handling failed")
        raise ApiError(
            503,
            "unavailable",
            "temporarily unavailable, retry later",
            headers={"Retry-After": str(get_settings().feed_retry_after_s)},
        ) from exc
    return JSONResponse(payload, status_code=status)


# ----------------------------------------------------------------------------- commands


def _commands(
    device_id: str, authorization: str | None, apps_raw: str, if_none_match: str | None, ip: str | None = None
) -> Response:
    apps = [a for a in apps_raw.split(";") if a]
    if not apps or len(apps) > 16 or any(not set(a) <= APP_ID_CHARS or len(a) > 64 for a in apps):
        raise ApiError(400, "invalid_request", "invalid application list")
    with _db() as db:
        ctx = authenticate(db, authorization, device_id)
        now = utc_now()
        pending = (
            db.execute(
                select(Action)
                .where(
                    Action.device_id == ctx.device.id,
                    Action.tenant_id == ctx.device.tenant_id,
                    Action.app_id.in_(apps),
                    Action.state.in_([ActionState.QUEUED.value, ActionState.DELIVERED.value]),
                    Action.envelope.is_not(None),
                    Action.expires_at > now,
                )
                .order_by(Action.created_at)
                .limit(MAX_COMMANDS)
                .with_for_update(skip_locked=True)
            )
            .scalars()
            .all()
        )
        etag = '"' + hashlib.sha256(",".join(str(a.id) for a in pending).encode()).hexdigest()[:32] + '"'
        _touch(ctx.device)
        presence.mark_polled(db, ctx.device, now)  # contract §10.3, in device_presence
        _resolve_clone(db, ctx.device, ip)
        if if_none_match == etag:
            db.commit()
            return Response(status_code=304, headers={"ETag": etag})
        commands = []
        first_deliveries: list[tuple[str, float]] = []
        for action in pending:
            first = action.delivered_at is None
            transition(db, action, ActionState.DELIVERED, actor=f"device:{ctx.device.id}")
            commands.append({"id": str(action.id), "app": action.app_id, "payload": action.envelope})
            if first and action.delivered_at is not None:
                since = to_utc(action.approved_at or action.created_at)
                first_deliveries.append((action.app_id, (to_utc(action.delivered_at) - since).total_seconds()))
        db.commit()
        for app_id, seconds in first_deliveries:
            ACTION_DELIVERY.labels(app_id if app_id in DELIVERY_APPS else "other").observe(max(seconds, 0.0))
        return JSONResponse({"commands": commands}, headers={"ETag": etag})


@app.get("/devices/{device_id}/commands/applications/{apps}")
async def get_commands(device_id: str, apps: str, request: Request) -> Response:
    return await run_in_threadpool(
        _commands,
        device_id,
        request.headers.get("authorization"),
        apps,
        request.headers.get("if-none-match"),
        client_ip(request),
    )


def _ack(device_id: str, command_id: str, authorization: str | None, body: bytes) -> Response:
    doc = _json(body)
    if not isinstance(doc, dict):
        raise ApiError(400, "invalid_request", "ack body must be an object")
    with _db() as db:
        ctx = authenticate(db, authorization, device_id)
        try:
            action_id = uuid.UUID(command_id)
        except ValueError:
            return JSONResponse({}, status_code=410)
        action = db.execute(
            select(Action)
            .where(Action.id == action_id, Action.device_id == ctx.device.id, Action.tenant_id == ctx.device.tenant_id)
            .with_for_update()
        ).scalar_one_or_none()
        if action is None:
            return JSONResponse({}, status_code=410)
        actor = f"device:{ctx.device.id}"
        status = doc.get("status")
        _touch(ctx.device)
        if status is None:
            if action.state == ActionState.DELIVERED.value:
                transition(db, action, ActionState.ACCEPTED, actor=actor)
            db.commit()
            return JSONResponse({})
        target = ACK_STATUS.get(str(status))
        if target is None:
            raise ApiError(400, "invalid_request", "unknown ack status")
        if action.state not in (ActionState.DELIVERED.value, ActionState.ACCEPTED.value):
            db.commit()
            return JSONResponse({}, status_code=409)
        raw_code = doc.get("code")
        code = raw_code if isinstance(raw_code, int) and not isinstance(raw_code, bool) else None
        # agentd and the Windows cloud agent ack a cancelled action (a signed Cancel, or the agent shutting down
        # before it ran) as `skipped` with exit code 125 (14_agent_daemon/actions.rs ack_summary,
        # 13_cloud_agent/command_router.rs): it was cancelled, not rejected. Any other `skipped` stays REJECTED.
        if str(status) == "skipped" and code == ACK_CANCELLED_CODE:
            target = ActionState.CANCELLED
        detail = {
            "agent_status": str(status),
            "code": code,
            "summary": str(doc.get("summary", ""))[:512],
            "truncated": bool(doc.get("truncated", False)),
        }
        transition(db, action, target, actor=actor, detail=detail)
        db.commit()
        return JSONResponse({})


@app.post("/devices/{device_id}/commands/{command_id}/ack")
async def ack_command(device_id: str, command_id: str, request: Request) -> Response:
    body = await read_body_limited(request, MAX_ACK_BODY)
    return await run_in_threadpool(_ack, device_id, command_id, request.headers.get("authorization"), body)


# ----------------------------------------------------------------------------- push (contract §9)
# A Server-Sent Events stream that only says "fetch now" (docs/features/push.md, openedr/gateway/push.py).
# Authenticated like every device route (401/403/410 + code); the wait itself holds no thread and no
# database connection.


def _push_open(device_id: str, authorization: str | None) -> push.Stream:
    """Authenticate (401/403/410 + code like every route) and claim the device's stream in PostgreSQL
    (``push.claim``: the database clock orders the device's streams; 503 + Retry-After when the current one
    may not be replaced yet). The other workers close the device's previous stream on the NOTIFY sent at
    commit."""
    with _db() as db:
        ctx = authenticate(db, authorization, device_id)
        stream = push.claim(db, ctx.device, ctx.session.id)
        _touch(ctx.device)
        db.commit()
        return stream


def _commands_waiting(device_id: uuid.UUID) -> bool:
    """Signed commands already wait for the device (signed while it had no stream, their wake reached
    nobody). Checked after the stream is registered, so a command signed meanwhile wakes it instead."""
    with _db() as db:
        return (
            db.execute(
                select(Action.id)
                .where(
                    Action.device_id == device_id,
                    Action.state == ActionState.QUEUED.value,
                    Action.envelope.is_not(None),
                    Action.expires_at > utc_now(),
                )
                .limit(1)
            ).first()
            is not None
        )


@app.get("/devices/{device_id}/push")
async def push_stream(device_id: str, request: Request) -> Response:
    if not get_settings().push_enabled:
        # The agent turns its push client off for 6 h and keeps polling (contract §9).
        raise ApiError(404, "not_found", "push channel disabled")
    hub: push.PushHub | None = getattr(request.state, "push", None)
    if hub is None:
        raise ApiError(503, "push_unavailable", "push channel starting", headers={"Retry-After": "120"})
    hub.check_room(parse_device_id(device_id))  # 503 + Retry-After when this worker is full
    stream = await run_in_threadpool(_push_open, device_id, request.headers.get("authorization"))
    hub.open(stream)  # closes this device's previous stream on this worker
    try:
        waiting = await run_in_threadpool(_commands_waiting, stream.device_id)
    except BaseException:
        hub.close(stream)
        with suppress(Exception):
            await run_in_threadpool(push.release, stream)
        raise
    return push.PushResponse(hub, stream, waiting)


# ----------------------------------------------------------------------------- policy

SAME = {"res": "Same"}
SHA256_HEX = set("0123456789abcdef")


def _policy(device_id: str, authorization: str | None, rev: str | None, if_none_match: str | None) -> Response:
    with _db() as db:
        ctx = authenticate(db, authorization, device_id)
        _touch(ctx.device)
        manifest = db.get(DevicePolicy, ctx.device.id)
        waits = manifest is not None and capture_policy_waits(db, ctx.device, manifest)
        db.commit()
    if waits:
        # ``Same`` would tell an agent that has not applied a capture policy yet that there is none, and it would
        # capture everything by default while this one, which may turn the capture off, waits for the signer.
        raise ApiError(503, "policy_pending", "the policy is waiting for its signature", headers={"Retry-After": "15"})
    if manifest is None or manifest.status != "signed" or manifest.document is None:
        # Nothing signed for this device yet: the agent keeps what it has (contract: res=Same).
        return JSONResponse(SAME)
    etag = f'"{manifest.rev}"'
    if if_none_match == etag or (rev is not None and rev == manifest.rev):
        return Response(status_code=304, headers={"ETag": etag})
    return JSONResponse(manifest.document, headers={"ETag": etag})


@app.get("/devices/{device_id}/policy")
async def get_policy(device_id: str, request: Request) -> Response:
    return await run_in_threadpool(
        _policy,
        device_id,
        request.headers.get("authorization"),
        request.query_params.get("rev"),
        request.headers.get("if-none-match"),
    )


def _parse_range(header: str | None, size: int) -> tuple[int, int] | None:
    if not header:
        return None
    if not header.startswith("bytes=") or "," in header:
        raise ApiError(416, "range_not_satisfiable", "single byte range only")
    start_s, _, end_s = header[6:].partition("-")
    try:
        start = int(start_s)
        end = int(end_s) if end_s else size - 1
    except ValueError as exc:
        raise ApiError(416, "range_not_satisfiable", "invalid range") from exc
    if start < 0 or start >= size or end < start:
        raise ApiError(
            416, "range_not_satisfiable", "range outside the chunk", headers={"Content-Range": f"bytes */{size}"}
        )
    return start, min(end, size - 1)


def _chunk(sha256: str, authorization: str | None, range_header: str | None) -> Response:
    if len(sha256) != 64 or not set(sha256) <= SHA256_HEX:
        raise ApiError(404, "not_found", "unknown chunk")
    token = bearer_from_header(authorization)
    if token is None:
        raise ApiError(401, "unauthorized", "missing bearer")
    with _db() as db:
        session = db.execute(
            select(DeviceSession).where(DeviceSession.token_hash == hash_credential(token))
        ).scalar_one_or_none()
        if session is None:
            raise ApiError(401, "unauthorized", "invalid credentials")
        ctx = authenticate(db, authorization, str(session.device_id))
        manifest = db.get(DevicePolicy, ctx.device.id)
        allowed = (
            manifest is not None
            and manifest.status == "signed"
            and any(c.get("sha256") == sha256 for c in manifest.chunks)
        )
        # A device may only read the chunks of its own signed manifest.
        chunk = db.get(PolicyChunk, sha256) if allowed else None
        db.commit()
    if chunk is None:
        raise ApiError(404, "not_found", "unknown chunk")
    content = bytes(chunk.content)
    span = _parse_range(range_header, len(content))
    if span is None:
        return Response(content, media_type="application/octet-stream", headers={"Accept-Ranges": "bytes"})
    start, end = span
    return Response(
        content[start : end + 1],
        status_code=206,
        media_type="application/octet-stream",
        headers={"Content-Range": f"bytes {start}-{end}/{len(content)}", "Accept-Ranges": "bytes"},
    )


@app.get("/policy/chunks/{sha256}")
async def get_chunk(sha256: str, request: Request) -> Response:
    return await run_in_threadpool(_chunk, sha256, request.headers.get("authorization"), request.headers.get("range"))


# ----------------------------------------------------------------------------- updates (anonymous, like the updater)
# The bytes carry their own authenticity: the catalog is signed with the platform's update key
# (X-Content-Signature), every package by the vendor (docs/features/updates.md). Nothing here needs a
# credential, exactly as crate 15 calls it.

PAYLOAD_PATH = re.compile(r"^([0-9a-f]{64})\.tar\.gz$")
MSI_PATH = re.compile(r"^([0-9a-f]{64})\.msi$")
CONTENT_PATH = re.compile(r"^([0-9a-f]{64})\.savc$")
# GPL source of an agent release (kind gpl_source): the offer inside the payloads points at /pkg/gpl/<name>
GPL_PATH = re.compile(r"^gpl/(ebpf-gpl-sources-[A-Za-z0-9.+_-]{1,64}\.tar\.gz)$")


def _etag_matches(if_none_match: str, etag: str) -> bool:
    """``If-None-Match`` against our (strong) ETag, as RFC 9110 §13.1.2 says: weak comparison (``W/"x"``
    names the same tag as ``"x"``) and ``*`` matches any current representation."""
    for tag in if_none_match.split(","):
        tag = tag.strip()
        if tag == "*" or (tag[2:] if tag.startswith("W/") else tag) == etag:
            return True
    return False


def _signed_catalog_response(catalog: UpdateCatalog, if_none_match: str | None = None) -> Response:
    """200 with the body, ``X-Content-Signature`` and ``Date`` (contract §8.2/§8.3), or 304 when the
    updater already holds this exact signed response. The ETag covers the signature header, so a
    re-signature (new iat/exp, same body) is a new ETag and never answered with 304."""
    now = int(utc_now().timestamp())
    if catalog.exp is not None and now > catalog.exp:
        raise ApiError(503, "catalog_expired", "catalog awaiting re-signature", headers={"Retry-After": "60"})
    header = catalog.signature_header or ""
    etag = '"' + hashlib.sha256(header.encode()).hexdigest()[:32] + '"'
    headers = {"Date": formatdate(now, usegmt=True), "Cache-Control": "no-store", "ETag": etag}
    if if_none_match is not None and _etag_matches(if_none_match, etag):
        return Response(status_code=304, headers=headers)
    return Response(
        bytes(catalog.body), media_type="application/json", headers={**headers, "X-Content-Signature": header}
    )


def _catalog(if_none_match: str | None = None) -> Response:
    """The administrators' SDD3 catalog (scope ``sdd3``)."""
    with _db() as db:
        catalog = db.execute(
            select(UpdateCatalog)
            .where(
                UpdateCatalog.active.is_(True),
                UpdateCatalog.status == "signed",
                UpdateCatalog.scope == SDD3_SCOPE,
            )
            .order_by(UpdateCatalog.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()
    if catalog is None or catalog.signature_header is None:
        raise ApiError(404, "not_found", "no signed catalog")
    return _signed_catalog_response(catalog, if_none_match)


@app.get("/sus/catalog.json")
async def get_catalog(request: Request) -> Response:
    return await run_in_threadpool(_catalog, request.headers.get("if-none-match"))


def _agent_catalog(arch: str, if_none_match: str | None = None, ring: str | None = None) -> Response:
    """The platform's catalog for one architecture and release ring (agent payload + AV content,
    agent_updates.py); without a ring, the default ring's (contract §8.2, §16). A catalog being signed answers
    503 + Retry-After (the updater tries again); never unsigned bytes. An unknown ring is a 404 like an
    unknown architecture (the agent reports ``catalog_unavailable``)."""
    if arch not in TARGETS or (ring is not None and not release_rings.valid_ring(ring)):
        raise ApiError(404, "not_found", "unknown architecture or ring")
    with _db() as db:
        catalog = agent_updates.active_catalog(db, arch, ring)
    if catalog is None or catalog.status == "failed":
        raise ApiError(404, "not_found", "no signed catalog for this architecture")
    if catalog.status != "signed" or catalog.signature_header is None:
        raise ApiError(503, "catalog_pending", "catalog awaiting its signature", headers={"Retry-After": "30"})
    return _signed_catalog_response(catalog, if_none_match)


@app.get("/sus/agent/{arch}/catalog.json")
async def get_agent_catalog(arch: str, request: Request) -> Response:
    return await run_in_threadpool(_agent_catalog, arch, request.headers.get("if-none-match"))


@app.get("/sus/agent/{arch}/{ring}/catalog.json")
async def get_agent_ring_catalog(arch: str, ring: str, request: Request) -> Response:
    return await run_in_threadpool(_agent_catalog, arch, request.headers.get("if-none-match"), ring)


def _package_file(path: str) -> Path | None:
    """Where the bytes of ``/pkg/<path>`` are, or None. Payloads: not withdrawn and listed by the active
    catalog of their architecture (agent_updates.served_payload). Content packs: stored and not
    withdrawn. GPL sources (/pkg/gpl/<name>): imported with their release. Otherwise an uploaded SDD3 package."""
    payload, content, msi = PAYLOAD_PATH.match(path), CONTENT_PATH.match(path), MSI_PATH.match(path)
    with _db() as db:
        gpl = GPL_PATH.match(path)
        if gpl:
            # Public like the payloads: the GPL offer is for anyone who received the binaries.
            source = db.get(AgentReleaseGplSource, gpl.group(1))
            return release_dir(package_dir()) / gpl_stored_name(source.sha256) if source is not None else None
        if msi:
            sha = msi.group(1)
            return release_dir(package_dir()) / msi_stored_name(sha) if agent_updates.served_msi(db, sha) else None
        if payload:
            sha = payload.group(1)
            return release_file(sha) if agent_updates.served_payload(db, sha) is not None else None
        if content:
            sha = content.group(1)
            return av_content.content_file(sha) if agent_updates.served_content(db, sha) is not None else None
        package = agent_updates.sdd3_package(db, path)
        return package_dir() / package.path if package is not None else None


def _package_kind(path: str) -> str:
    return (
        "payload"
        if PAYLOAD_PATH.match(path)
        else "msi"
        if MSI_PATH.match(path)
        else "content"
        if CONTENT_PATH.match(path)
        else "sdd3"
    )


def _authorize_package(path: str, authorization: str | None, ip: str | None) -> None:
    """``OPENEDR_PKG_ACCESS=strict`` (openedr/gateway/pkg_access.py): a device bearer, an install grant or the
    address of a known device. A refusal is the 404 of an unknown package, audited and rate-limited per address."""
    if get_settings().pkg_access == "open" or GPL_PATH.match(path):
        return
    with _db() as db:
        if pkg_access.authorize(db, authorization, ip) is not None:
            return
        key = pkg_access.source_key(ip) or "unknown"
        verdict = pkg_access.DENIALS.hit(key, get_settings().pkg_denied_per_minute)
        AGENT_AUTH_FAIL.labels("pkg_denied").inc()
        if verdict.audit or verdict.rate_event:
            audit.record(
                db,
                action="pkg.rate_limited" if verdict.rate_event else "pkg.denied",
                actor_type="host",
                actor_id=None,
                tenant_id=None,
                outcome="denied",
                target_type="package",
                target_id=path[:80],
                ip=ip,
                detail={"kind": _package_kind(path), "credential": bearer_from_header(authorization) is not None},
            )
            db.commit()
    if verdict.limited:
        raise ApiError(429, "rate_limited", "too many requests", headers={"Retry-After": "60"})
    raise ApiError(404, "not_found", "unknown package")


def _package(path: str, range_header: str | None, authorization: str | None = None, ip: str | None = None) -> Response:
    if not valid_package_path(path):
        raise ApiError(404, "not_found", "unknown package")
    _authorize_package(path, authorization, ip)
    file_path = _package_file(path)
    if file_path is None:
        raise ApiError(404, "not_found", "unknown package")
    try:
        fh = file_path.open("rb")  # opened now: a prune that unlinks the file cannot truncate this response
    except OSError as exc:
        raise ApiError(404, "not_found", "package file missing") from exc
    try:
        size = os.fstat(fh.fileno()).st_size
        span = _parse_range(range_header, size)
    except BaseException:
        fh.close()
        raise
    start, end = span if span else (0, size - 1)

    def stream():  # type: ignore[no-untyped-def]
        with fh:
            fh.seek(start)
            remaining = end - start + 1
            while remaining > 0:
                data = fh.read(min(1024 * 1024, remaining))
                if not data:
                    break
                remaining -= len(data)
                yield data

    headers = {"Accept-Ranges": "bytes", "Content-Length": str(end - start + 1)}
    if span is None:
        return StreamingResponse(stream(), media_type="application/octet-stream", headers=headers)
    headers["Content-Range"] = f"bytes {start}-{end}/{size}"
    return StreamingResponse(stream(), status_code=206, media_type="application/octet-stream", headers=headers)


@app.get("/pkg/{path:path}")
async def get_package(path: str, request: Request) -> Response:
    pkg_access.warn_untrusted_forwarding(
        request.client.host if request.client else None, request.headers.get("x-forwarded-for")
    )
    return await run_in_threadpool(
        _package, path, request.headers.get("range"), request.headers.get("authorization"), client_ip(request)
    )


# ----------------------------------------------------------------------------- collected files


@app.get("/files/{token}")
def get_staged_file(token: str, request: Request) -> Response:
    from openedr.staged_files import claim_download

    # Single-use delivery has no resume/Range semantics. A collection PUT URL cannot authorize GET.
    if request.headers.get("range"):
        raise ApiError(416, "range_not_supported", "file delivery does not support ranges")
    with _db() as db:
        fh, size, _ = claim_download(db, token, request.query_params.get("Expires"))

    def stream():
        try:
            while chunk := fh.read(1024 * 1024):
                yield chunk
        finally:
            fh.close()

    return StreamingResponse(
        stream(),
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(size),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": 'attachment; filename="response.bin"',
        },
    )


def _claim_file(token: str, expires: str | None) -> tuple[uuid.UUID, int, Path, Path]:
    with _db() as db:
        transfer = file_transfers.claim(db, token, expires)
        tmp, final = file_transfers.write_part(transfer)
        return transfer.id, transfer.max_bytes, tmp, final


def _finish_file(transfer_id: uuid.UUID, size: int | None, sha256: str | None, failure: str | None) -> None:
    with _db() as db:
        file_transfers.finish(db, transfer_id, size=size, sha256=sha256, failure=failure)


@app.put("/files/{token}")
async def put_file(token: str, request: Request) -> Response:
    """The pre-signed upload of a response action (agent contract resposta-remota.md §3.1): the token in the
    path is the only credential, single use, valid until ``Expires``; the body is streamed to the
    collected-files volume under the action's size ceiling and hashed."""
    expires = request.query_params.get("Expires")
    transfer_id, max_bytes, tmp, final = await run_in_threadpool(_claim_file, token, expires)
    length = request.headers.get("content-length", "")
    if not length.isdigit() or len(length) > 15:
        await run_in_threadpool(_finish_file, transfer_id, None, None, "no Content-Length")
        raise ApiError(411, "length_required", "Content-Length is required")
    if int(length) > max_bytes:
        await run_in_threadpool(_finish_file, transfer_id, None, None, f"{length} bytes over the {max_bytes} limit")
        raise ApiError(413, "too_large", f"the upload limit of this action is {max_bytes} bytes")
    hasher = hashlib.sha256()
    size = 0
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    failure: str | None = None
    try:
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                size += len(chunk)
                if size > max_bytes:
                    failure = f"body over the {max_bytes} limit"
                    break
                hasher.update(chunk)
                await run_in_threadpool(fh.write, chunk)
        if failure is None and size != int(length):
            failure = "body shorter than Content-Length"
        if failure is None:
            await run_in_threadpool(file_transfers.commit_file, tmp, final)
    except Exception as exc:  # noqa: BLE001 - a client gone mid-body, a full volume: the transfer fails, the token stays used
        failure = f"upload interrupted: {type(exc).__name__}"
    finally:
        if failure is not None:
            with suppress(OSError):
                tmp.unlink()
    if failure is not None:
        await run_in_threadpool(_finish_file, transfer_id, None, None, failure)
        raise ApiError(400 if "shorter" in failure or "interrupted" in failure else 413, "upload_failed", failure)
    digest = hasher.hexdigest()
    await run_in_threadpool(_finish_file, transfer_id, size, digest, None)
    log_event(logger, logging.INFO, "file_transfer.stored", transfer=str(transfer_id), bytes=size)
    return JSONResponse({"stored": size, "sha256": digest})


# ----------------------------------------------------------------------------- operations


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "ok"}


def _probe(probes) -> JSONResponse:  # type: ignore[no-untyped-def]
    checks: dict[str, str] = {}
    for name, probe in probes:
        try:
            probe()
            checks[name] = "ok"
            DEPENDENCY_UP.labels(name).set(1)
        except Exception as exc:  # noqa: BLE001 - readiness reports, it never raises
            checks[name] = type(exc).__name__
            DEPENDENCY_UP.labels(name).set(0)
    healthy = all(v == "ok" for v in checks.values())
    return JSONResponse(
        {"status": "ok" if healthy else "degraded", "checks": checks}, status_code=200 if healthy else 503
    )


@app.get("/health/ready")
def ready() -> JSONResponse:
    """Control plane only (identity, status, commands, policy). A data lake outage must not take
    sessions and commands down with it (N-23); feeds answer 503 on their own."""
    return _probe((("postgres", db_ping),))


@app.get("/health/ready/datalake")
def ready_datalake() -> JSONResponse:
    return _probe((("clickhouse", clickhouse.ping),))


@app.get("/metrics")
def metrics() -> Response:
    return metrics_response()


# ----------------------------------------------------------------------------- unknown device routes
# Declared last: only what no route above matched gets here. An agent of a device that is gone (contract
# §10) gets 410 + code and Retry-After even on a route this platform does not have (an older or newer
# agent); a live device gets 404.


def _unknown_device_route(device_id: str, authorization: str | None) -> Response:
    with _db() as db:
        authenticate(db, authorization, device_id)  # 401, 403 or 410 + code
    raise ApiError(404, "not_found", "unknown device endpoint")


@app.api_route(
    "/devices/{device_id}/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False
)
async def unknown_device_route(device_id: str, rest: str, request: Request) -> Response:
    return await run_in_threadpool(_unknown_device_route, device_id, request.headers.get("authorization"))
