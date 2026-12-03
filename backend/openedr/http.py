"""HTTP plumbing shared by the gateway and the management API."""

import contextvars
import logging
import time
import uuid
from ipaddress import ip_address, ip_network
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, generate_latest, multiprocess
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

from openedr.logs import log_event, request_id_var
from openedr.metrics import HTTP_LATENCY, HTTP_REQUESTS, MULTIPROC_DIR, REGISTRY
from openedr.settings import get_settings

logger = logging.getLogger("openedr.http")

#: The source address of the request being served (``client_ip``), for code that has no ``Request`` at hand
#: (the gateway's ``_touch`` records the device's last address from it). Set per request by ``request_context``.
request_ip_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_ip", default=None)


class ApiError(Exception):
    """Raise to answer ``{"error": {"code", "message"}}`` with the given status. ``body`` adds top-level
    fields a contract needs (the agent's 410 reads ``{"code": ...}``, contract §10); ``detail`` goes inside ``error``
    (the hunt validator's line and column)."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
        detail: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}
        self.body = body or {}
        self.detail = detail


def error_body(code: str, message: str, detail: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    error: dict[str, Any] = {"code": code, "message": message}
    if detail is not None:
        error["detail"] = detail
    return {"error": error}


def client_ip(request: Request) -> str | None:
    """The peer address, or the left-most X-Forwarded-For hop when the peer is a trusted proxy.

    nginx overwrites (never appends to) X-Forwarded-For with ``$remote_addr``, so a client
    cannot inject a spoofed address through the header.
    """
    peer = request.client.host if request.client else None
    if peer is None:
        return None
    try:
        peer_ip = ip_address(peer)
    except ValueError:
        return peer
    trusted = [ip_network(c, strict=False) for c in get_settings().trusted_proxies]
    if any(peer_ip in net for net in trusted):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
    return peer


def _route_label(request: Request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", "unmatched")


def install_common(app: FastAPI, app_name: str) -> None:
    @app.middleware("http")
    async def request_context(request: Request, call_next):  # type: ignore[no-untyped-def]
        rid = request.headers.get("x-request-id")
        if not rid or len(rid) > 64 or not rid.replace("-", "").isalnum():
            rid = uuid.uuid4().hex
        token = request_id_var.set(rid)
        ip_token = request_ip_var.set(client_ip(request))
        started = time.perf_counter()
        status = 500
        try:
            intended = request.headers.get("x-openedr-service")
            if intended is not None and intended != app_name:
                # nginx sent this request to the wrong service (a stale address right after a container
                # restart, R2-02). Never serve it: 503 makes the agent and the console retry.
                status = 503
                return JSONResponse(
                    error_body("wrong_service", "service restarting, retry"),
                    status_code=503,
                    headers={"Retry-After": "2", "x-request-id": rid},
                )
            response = await call_next(request)
            status = response.status_code
            response.headers["x-request-id"] = rid
            response.headers.setdefault("cache-control", "no-store")
            return response
        finally:
            elapsed = time.perf_counter() - started
            label = _route_label(request)
            HTTP_REQUESTS.labels(app_name, label, request.method, str(status)).inc()
            HTTP_LATENCY.labels(app_name, label).observe(elapsed)
            log_event(
                logger,
                logging.INFO,
                "request",
                app=app_name,
                method=request.method,
                route=label,
                status=status,
                ms=round(elapsed * 1000, 1),
                ip=client_ip(request),
            )
            request_id_var.reset(token)
            request_ip_var.reset(ip_token)

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            {**exc.body, **error_body(exc.code, exc.message, exc.detail)}, status_code=exc.status, headers=exc.headers
        )

    @app.exception_handler(OperationalError)
    @app.exception_handler(InterfaceError)
    async def _database_unavailable(_: Request, exc: DBAPIError) -> JSONResponse:
        # PostgreSQL down, restarting or failing over (deploy/ha): a retryable answer, not a 500.
        # Agents and the console retry; programming errors (IntegrityError…) still give a 500.
        log_event(logger, logging.WARNING, "database unavailable", app=app_name, error=type(exc.orig).__name__)
        return JSONResponse(
            error_body("database_unavailable", "database unavailable, retry later"),
            status_code=503,
            headers={"Retry-After": "5"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {401: "unauthorized", 403: "forbidden", 404: "not_found", 405: "method_not_allowed"}.get(
            exc.status_code, "http_error"
        )
        return JSONResponse(error_body(code, str(exc.detail)), status_code=exc.status_code, headers=exc.headers or None)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        fields = [".".join(str(p) for p in err.get("loc", [])) for err in exc.errors()]
        return JSONResponse(error_body("invalid_request", "invalid fields: " + ", ".join(fields[:10])), status_code=400)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error", exc_info=exc)
        return JSONResponse(error_body("internal_error", "internal error"), status_code=500)


def metrics_response() -> PlainTextResponse:
    """The scrape: the in-process (or, with ``PROMETHEUS_MULTIPROC_DIR``, every worker's) counters plus the
    PostgreSQL-backed seat-decision series computed at scrape time (``openedr.seats.DecisionCollector``; they are the
    installation's totals, the same on every replica, so they never go through the per-worker files)."""
    from openedr import seats

    pg = CollectorRegistry()
    pg.register(seats.DecisionCollector())
    if MULTIPROC_DIR:  # every worker of this container, not just the one answering
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry, path=MULTIPROC_DIR)
        return PlainTextResponse(generate_latest(registry) + generate_latest(pg), media_type=CONTENT_TYPE_LATEST)
    return PlainTextResponse(generate_latest(REGISTRY) + generate_latest(pg), media_type=CONTENT_TYPE_LATEST)


async def read_body_limited(request: Request, limit: int) -> bytes:
    """Read the request body, refusing (413) anything above ``limit`` without buffering it all."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise ApiError(413, "payload_too_large", f"body exceeds {limit} bytes")
        except ValueError as exc:
            raise ApiError(400, "invalid_request", "invalid Content-Length") from exc
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise ApiError(413, "payload_too_large", f"body exceeds {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)
