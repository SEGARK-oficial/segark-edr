"""Management API (console). Published by nginx only under ``/api`` on the console server.

Deny by default: routes are mounted on ``protected`` (every route needs an authenticated
principal) unless they are in the short public list below. ``tests/test_api_authz.py`` walks the
route table and fails if any non-public route answers without credentials.
"""

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import datetime

from fastapi import APIRouter, Depends, FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select

from openedr import (
    ai_response,
    audit,
    auth_detection,
    clickhouse,
    deletion,
    device_users,
    hunt,
    license_sync,
    licensing,
    loss_history,
    reputation,
    silence,
    staged_files,
    windows_install,
)
from openedr.actions import expire_due, purge_feed_ledger
from openedr.ai_identity import health as ai_health
from openedr.ai_identity import sync as ai_sync
from openedr.api import (
    routes_admin,
    routes_ai,
    routes_ai_browser,
    routes_ai_conversations,
    routes_ai_governance,
    routes_ai_identity,
    routes_ai_response,
    routes_ai_supply_chain,
    routes_alerts,
    routes_audit,
    routes_auth,
    routes_behavior,
    routes_behavior_policy,
    routes_cases,
    routes_containers,
    routes_content,
    routes_deletion,
    routes_detection_exceptions,
    routes_device_control,
    routes_devices,
    routes_disk_encryption,
    routes_exec_trust,
    routes_files,
    routes_fleet,
    routes_hunt,
    routes_install,
    routes_integrations,
    routes_intel,
    routes_license,
    routes_maintenance,
    routes_platform_keys,
    routes_policies,
    routes_queries,
    routes_recovery_keys,
    routes_reputation,
    routes_rings,
    routes_saved_searches,
    routes_search,
    routes_settings,
    routes_silence,
    routes_story,
    routes_terminal,
    routes_updates,
    routes_v1,
    routes_vendor_revocations,
)
from openedr.api.gauges import (
    AI_CONNECTOR_OLDEST_SUCCESS,
    AI_CONNECTORS,
    AUDIT_ANCHOR_AGE,
    INTEL_ERASURES_OPEN,
    INTEL_EXPORT_OLDEST,
    INTEL_EXPORTS_WAITING,
    INTEL_FEED,
    INTEL_REPUTATION_PENDING,
    SIGNER_OLDEST_PENDING,
    SIGNER_PENDING_ACTIONS,
    SIGNER_PENDING_MANIFESTS,
)
from openedr.api.security import current_principal
from openedr.db import ping as db_ping
from openedr.db import session_scope
from openedr.http import install_common, metrics_response
from openedr.intel import feed as intel_feed
from openedr.logs import configure_logging, log_event
from openedr.metrics import DEPENDENCY_UP
from openedr.models import (
    Action,
    ActionState,
    AiConnector,
    DevicePolicy,
    IntelExport,
    IntelReputationCache,
    IntelSharing,
)
from openedr.policy.compiler import compile_tenant
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

logger = logging.getLogger("openedr.api")

PUBLIC_PATHS = {
    "/api/auth/login",
    "/api/auth/refresh",
    "/api/auth/mfa/verify",
    "/api/auth/logout",
    "/api/health/live",
    "/api/health/ready",
    "/metrics",
    "/api/v1/openapi.json",  # the public contract of the API v1 (routes_v1), in every environment
}


def _expire_once() -> int:
    with session_scope() as db:
        expired = expire_due(db)
        purge_feed_ledger(db)
        loss_history.purge(db)
        device_users.purge(db)
        auth_detection.purge(db)
        staged_files.expire_due(db)
        hunt.purge(db)  # data lake hunt rows past 24 h, run records past 30 days
        # Hash list entries past their expiry leave the lists; a block entry also leaves av_blocklist.
        for tenant_id in sorted(reputation.expire_due(db)):
            compile_tenant(db, tenant_id)
    # Windows claims nobody finished (the gateway died between the request and the answer): their document holds
    # a grant secret and their link a use (openedr/windows_install.py). Own transactions, one per claim.
    windows_install.sweep_abandoned()
    return expired


def _anchor_audit() -> None:
    """Publish the audit chain head in the logs (shipped off the host): `openedr verify-audit
    --anchor <id>:<hash>` later proves nothing before it was truncated or rewritten (R2-04)."""
    with session_scope() as db:
        top = audit.head(db)
    if top is not None:
        log_event(logger, logging.INFO, "audit.anchor", audit_id=top[0], audit_hash=top[1], anchor=f"{top[0]}:{top[1]}")


def _signer_gauges() -> None:
    now = utc_now()
    with session_scope() as db:
        queued_since = func.coalesce(Action.approved_at, Action.created_at)
        actions, oldest_action = db.execute(
            select(func.count(), func.min(queued_since)).where(
                Action.state == ActionState.QUEUED.value, Action.envelope.is_(None), Action.expires_at > now
            )
        ).one()
        manifests, oldest_manifest = db.execute(
            select(func.count(), func.min(DevicePolicy.requested_at)).where(DevicePolicy.status == "pending")
        ).one()
    SIGNER_PENDING_ACTIONS.set(actions)
    SIGNER_PENDING_MANIFESTS.set(manifests)
    oldest = [to_utc(t) for t in (oldest_action, oldest_manifest) if t is not None]
    SIGNER_OLDEST_PENDING.set((now - min(oldest)).total_seconds() if oldest else 0)


def _intel_gauges() -> None:
    """Intel exporter health (contract K7): batches waiting or failing, the oldest one, erasures not done."""
    now = utc_now()
    with session_scope() as db:
        rows = db.execute(
            select(IntelExport.state, func.count(), func.min(IntelExport.created_at))
            .where(IntelExport.state.in_(("pending", "failed")))
            .group_by(IntelExport.state)
        ).all()
        erasures = db.scalar(
            select(func.count()).select_from(IntelSharing).where(IntelSharing.erasure_state.in_(("pending", "failed")))
        )
        rep_pending = db.scalar(
            select(func.count()).select_from(IntelReputationCache).where(IntelReputationCache.state != "ok")
        )
    by_state = {state: (count, oldest) for state, count, oldest in rows}
    INTEL_EXPORTS_WAITING.labels("pending").set(by_state.get("pending", (0, None))[0])
    INTEL_EXPORTS_WAITING.labels("failed").set(by_state.get("failed", (0, None))[0])
    oldest = [to_utc(o) for _, o in by_state.values() if o is not None]
    INTEL_EXPORT_OLDEST.set((now - min(oldest)).total_seconds() if oldest else 0)
    INTEL_ERASURES_OPEN.set(erasures or 0)
    INTEL_REPUTATION_PENDING.set(rep_pending or 0)
    with session_scope() as db:
        for what, value in intel_feed.gauges(db, now).items():
            INTEL_FEED.labels(what).set(value)


def _ai_connector_gauges() -> None:
    """Saúde dos conectores de identidade de IA (3B): a mesma derivação da console (``ai_identity.health``), contada
    por estado, e a idade da leitura completa mais antiga. Um tipo de conector que esta versão não conhece fica fora."""
    now = utc_now()
    counts = dict.fromkeys(ai_health.LABELS, 0)
    oldest: datetime | None = None
    with session_scope() as db:
        for conn in db.scalars(select(AiConnector).where(AiConnector.enabled.is_(True))):
            if conn.kind not in ai_sync.REGISTRY:
                continue
            status = ai_health.health(conn, ai_sync.spec(conn.kind), now)["status"]
            counts[status] = counts.get(status, 0) + 1
            since = to_utc(conn.last_success_at or conn.created_at)
            oldest = since if oldest is None or since < oldest else oldest
    for status, count in counts.items():
        AI_CONNECTORS.labels(status).set(count)
    AI_CONNECTOR_OLDEST_SUCCESS.set((now - oldest).total_seconds() if oldest else 0)


LICENSE_CHECK_INTERVAL_S = 300


def _license_check() -> None:
    """Record a crossing of the license's seat limit even when no administrator opens the console (one audit
    event per crossing; it only alerts, nothing is blocked)."""
    with session_scope() as db:
        licensing.check_limit(db)


async def _ai_connector_sync() -> None:
    try:
        await run_in_threadpool(ai_sync.run_due)
    except Exception:
        logger.exception("ai connector sync failed")


async def _expiry_loop() -> None:
    last_anchor = 0.0
    last_license = 0.0
    ai_sync_task: asyncio.Task[None] | None = None
    while True:
        try:
            await run_in_threadpool(_expire_once)
            # Sensor silenced (openedr/silence.py): the dead-man's switch of devices that stopped talking. Its own
            # failure never stops the rest of the maintenance.
            try:
                if get_settings().silence_job_enabled:
                    await run_in_threadpool(silence.run_once)
            except Exception:
                logger.exception("sensor-silenced job failed")
            # Logical delete (openedr/deletion.py): rows deleted longer ago than the retention go for good, in bounded
            # batches, audited. Its own failure never stops the rest of the maintenance.
            try:
                await run_in_threadpool(deletion.purge_once)
            except Exception:
                logger.exception("purge of deleted items failed")
            # Conectores de identidade e agentes de IA (openedr/ai_identity/sync.py): os que venceram o intervalo, numa
            # tarefa própria (uma leitura de provedor pode levar minutos e não segura o resto da manutenção).
            if get_settings().ai_connector_sync_enabled and (ai_sync_task is None or ai_sync_task.done()):
                ai_sync_task = asyncio.create_task(_ai_connector_sync())
            # Resposta coordenada (3C, openedr/ai_response.py): reler o provedor para as escritas de identidade aceitas
            # sem confirmação. Nada faz com a resposta de identidade desligada; a falha não para o resto.
            try:
                await run_in_threadpool(ai_response.reconcile_due)
            except Exception:
                logger.exception("ai response reconcile failed")
            await run_in_threadpool(_signer_gauges)
            await run_in_threadpool(_intel_gauges)
            try:
                await run_in_threadpool(_ai_connector_gauges)
            except Exception:
                logger.exception("ai connector gauges failed")
            if time.monotonic() - last_anchor >= get_settings().audit_anchor_interval_s:
                await run_in_threadpool(_anchor_audit)
                last_anchor = time.monotonic()
            if time.monotonic() - last_license >= LICENSE_CHECK_INTERVAL_S:
                last_license = time.monotonic()
                await run_in_threadpool(_license_check)
        except Exception:
            logger.exception("periodic maintenance failed")
        AUDIT_ANCHOR_AGE.set(time.monotonic() - last_anchor)  # keeps growing while anchoring fails
        await asyncio.sleep(30)


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    settings.require_console_secret()  # fail closed before serving anything
    tasks = [asyncio.create_task(_expiry_loop())]
    if settings.license_sync_enabled:
        tasks.append(asyncio.create_task(license_sync.worker()))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        for task in tasks:
            with suppress(asyncio.CancelledError):
                await task


app = FastAPI(
    title="SEGARK EDR management API",
    version="1.7.1",
    lifespan=_lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None if get_settings().environment == "production" else "/api/openapi.json",
)
install_common(app, "api")

public = APIRouter()
protected = APIRouter(dependencies=[Depends(current_principal)])


@public.get("/api/health/live")
def live() -> dict[str, str]:
    return {"status": "ok"}


@public.get("/api/health/ready")
def ready() -> JSONResponse:
    checks: dict[str, str] = {}
    for name, probe in (("postgres", db_ping), ("clickhouse", clickhouse.ping)):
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


@public.get("/metrics", include_in_schema=False)
def metrics() -> Response:
    return metrics_response()


public.include_router(routes_auth.public)
protected.include_router(routes_auth.protected)
protected.include_router(routes_admin.router)
protected.include_router(routes_devices.router)
protected.include_router(routes_containers.router)
protected.include_router(routes_audit.router)
protected.include_router(routes_policies.router)
protected.include_router(routes_updates.router)
protected.include_router(routes_vendor_revocations.router)
protected.include_router(routes_rings.router)
protected.include_router(routes_fleet.router)
protected.include_router(routes_alerts.router)
protected.include_router(routes_cases.router)
protected.include_router(routes_search.router)
protected.include_router(routes_saved_searches.router)
protected.include_router(routes_story.router)
protected.include_router(routes_queries.router)
protected.include_router(routes_hunt.router)
protected.include_router(routes_terminal.router)
protected.include_router(routes_files.router)
protected.include_router(routes_maintenance.router)
protected.include_router(routes_recovery_keys.router)
protected.include_router(routes_disk_encryption.router)
protected.include_router(routes_device_control.router)
protected.include_router(routes_detection_exceptions.router)
protected.include_router(routes_install.router)
protected.include_router(routes_reputation.router)
protected.include_router(routes_behavior.router)
protected.include_router(routes_ai.router)
protected.include_router(routes_ai_governance.router)
protected.include_router(routes_ai_identity.router)
protected.include_router(routes_ai_response.router)
protected.include_router(routes_exec_trust.router)
protected.include_router(routes_ai_supply_chain.router)
protected.include_router(routes_ai_browser.router)
protected.include_router(routes_ai_conversations.router)
protected.include_router(routes_behavior_policy.router)
protected.include_router(routes_content.router)
protected.include_router(routes_platform_keys.router)
protected.include_router(routes_intel.router)
protected.include_router(routes_license.router)
protected.include_router(routes_settings.router)
protected.include_router(routes_silence.router)
protected.include_router(routes_deletion.router)

protected.include_router(routes_integrations.management)
# API v1 for SOAR (docs/features/api-v1.md): console routes mounted again behind the service account's scopes.
protected.include_router(routes_v1.router)
app.include_router(routes_v1.public)
app.include_router(routes_integrations.collector)
app.include_router(public)
app.include_router(protected)
