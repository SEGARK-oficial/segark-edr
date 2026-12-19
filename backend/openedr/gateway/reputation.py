"""Cloud reputation lookup on the agent port: ``POST /devices/{device_id}/reputation/lookup``, exactly the
agent contract §7.3 (docs/features/reputation.md).

* Authentication like every device route (bearer of that device; 401/403 per contract §2), then the
  optional ``X-Device-Id``/``X-Tenant-Id`` checks of the feed route.
* Request: ``{"v":1,"requestId","scanType","files":[{"sha256","size","fileType","detections"}]}``. ``v``
  must be 1 (else 400 ``unsupported_version``); 1-100 files, each a lowercase SHA-256 at most once.
  ``fileType``, ``scanType`` and detection sources are informative: unknown values never refuse the
  request, and unknown fields are ignored. Only hashes arrive: no path, file name, user or process.
* Response: ``{"v":1,"requestId":<echo>,"results":[...]}``, one result per requested hash, in order;
  sources and scores in ``openedr.reputation`` (the SEGARK global feed after the tenant's lists, C10).
* Body at most ``OPENEDR_REPUTATION_MAX_BODY_BYTES`` (64 KiB; 413). Off
  (``OPENEDR_REPUTATION_ENABLED=false``): 404, which makes the agent pause lookups for 15 minutes.
* Any database error (``SQLAlchemyError``: PostgreSQL down or failing over, the connection pool exhausted,
  a statement refused): 503 ``database_unavailable`` with ``Retry-After: 30`` (the agent pauses that long
  and decides locally meanwhile). Anything else is a bug and stays a 500.
* Read-only and hot: no audit event per lookup (``audit.record`` serialises a tenant's writers); the
  Prometheus counters ``openedr_gateway_reputation_*`` are the record.
"""

import json
import logging
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy.exc import InterfaceError, OperationalError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import Session

from openedr import alerts, reputation
from openedr.db import _session_factory
from openedr.gateway.identity import authenticate
from openedr.http import ApiError, read_body_limited
from openedr.intel import feed as intel_feed
from openedr.intel import global_reputation
from openedr.logs import log_event
from openedr.metrics import REPUTATION_INTEL_FEED, REPUTATION_LOOKUPS, REPUTATION_VERDICTS
from openedr.settings import get_settings

logger = logging.getLogger("openedr.gateway.reputation")
router = APIRouter()
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILES = 100
MAX_DETECTIONS = 16  # the agent sends at most 4 per file
RETRY_AFTER_S = 30
# PostgreSQL unreachable, restarting or failing over, or no pooled connection free: expected, retryable.
TRANSIENT_DB_ERRORS = (OperationalError, InterfaceError, PoolTimeoutError)


class LookupDetection(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str = Field(default="", max_length=512)
    source: str = Field(default="", max_length=64)


class LookupFile(BaseModel):
    model_config = ConfigDict(extra="ignore")
    sha256: str
    size: int | None = Field(default=None, ge=0)
    fileType: Any = None  # contract field name; informative only, never validated
    detections: list[LookupDetection] = Field(default_factory=list, max_length=MAX_DETECTIONS)

    @field_validator("sha256")
    @classmethod
    def _sha(cls, value: str) -> str:
        if not SHA256_RE.match(value):
            raise ValueError("sha256 must be 64 lowercase hexadecimal characters")
        return value


class LookupRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    v: int
    requestId: str = Field(min_length=1, max_length=128)  # contract field name
    scanType: str | None = Field(default=None, max_length=64)  # contract field name
    files: list[LookupFile] = Field(min_length=1, max_length=MAX_FILES)

    @field_validator("requestId")
    @classmethod
    def _request_id(cls, value: str) -> str:
        if not value.isprintable() or not value.isascii():
            raise ValueError("requestId must be printable ASCII")
        return value


def parse_request(body: bytes) -> LookupRequest:
    try:
        raw = json.loads(body or b"null")
    except ValueError as exc:
        raise ApiError(400, "invalid_json", "body is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ApiError(400, "invalid_request", "body must be a JSON object")
    if raw.get("v") != 1 or isinstance(raw.get("v"), bool):
        raise ApiError(400, "unsupported_version", "only v=1 lookups are supported")
    try:
        req = LookupRequest.model_validate(raw)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise ApiError(400, "invalid_request", "invalid fields: " + ", ".join(fields[:10])) from exc
    seen: set[str] = set()
    for f in req.files:
        if f.sha256 in seen:
            raise ApiError(400, "invalid_request", f"sha256 {f.sha256} appears more than once")
        seen.add(f.sha256)
    return req


def _db() -> Session:
    return _session_factory()()


def _lookup(device_id: str, headers: dict[str, str], body: bytes) -> dict[str, Any]:
    s = get_settings()
    with _db() as db:
        device = authenticate(db, headers.get("authorization"), device_id).device
        hdr_device = headers.get("x-device-id")
        if hdr_device is not None and hdr_device != str(device.id):
            raise ApiError(400, "invalid_request", "X-Device-Id does not match the path")
        hdr_tenant = headers.get("x-tenant-id")
        if hdr_tenant is not None and hdr_tenant != str(device.tenant_id):
            raise ApiError(403, "tenant_mismatch", "X-Tenant-Id does not match the credential")
        req = parse_request(body)
        found = reputation.verdicts(
            db,
            device.tenant_id,
            [f.sha256 for f in req.files],
            fleet=s.reputation_fleet_verdicts,
            fleet_min_devices=s.reputation_fleet_min_devices,
            ttl=s.reputation_ttl_s,
            unknown_ttl=s.reputation_unknown_ttl_s,
            intel=s.intel_enabled and global_reputation.tenant_shares(db, device.tenant_id),
            feed=s.intel_feed_enabled,
            feed_prevention=lambda: intel_feed.prevention_on(db, device),
            device=device,  # an allow entry of a group or a device answers only the devices it covers
        )
        for v in found.values():
            # A3: a global condemnation alerts on the platform; it never blocks. "suspicious" is informative only.
            # The SEGARK feed (C10) alerts the same way when the policy does not apply it in prevention.
            if v.source in ("intel", "intel_feed") and v.global_status == "known":
                alerts.intel_reputation_alert(db, device, v.sha256, v.global_category, v.name, origin=v.source)
            if v.source == "intel_feed":
                REPUTATION_INTEL_FEED.labels("prevention" if v.feed_prevention else "alert").inc()
        db.commit()  # the session's last_used_at (once a minute) and any global-verdict alert
    results = []
    for f in req.files:
        v = found[f.sha256]
        results.append(v.wire(v.suppression(d.source for d in f.detections)))
        REPUTATION_VERDICTS.labels(v.source, v.status).inc()
    return {"v": 1, "requestId": req.requestId, "results": results}


def _result_label(status: int) -> str:
    if status in (401, 403):
        return "unauthorized"
    if status == 413:
        return "too_large"
    return "invalid" if status < 500 else "unavailable"


@router.post("/devices/{device_id}/reputation/lookup")
async def lookup(device_id: str, request: Request) -> JSONResponse:
    s = get_settings()
    if not s.reputation_enabled:
        REPUTATION_LOOKUPS.labels("disabled").inc()
        raise ApiError(404, "not_found", "Not Found")
    headers = {k.lower(): v for k, v in request.headers.items()}
    try:
        body = await read_body_limited(request, s.reputation_max_body_bytes)
        payload = await run_in_threadpool(_lookup, device_id, headers, body)
    except ApiError as exc:
        REPUTATION_LOOKUPS.labels(_result_label(exc.status)).inc()
        raise
    except SQLAlchemyError as exc:
        # Every database error answers 503 + Retry-After so agents back off instead of retrying at once
        # (they fail open meanwhile); non-database bugs are not caught here and stay a 500.
        REPUTATION_LOOKUPS.labels("unavailable").inc()
        if isinstance(exc, TRANSIENT_DB_ERRORS):
            log_event(logger, logging.WARNING, "reputation.database_unavailable", error=type(exc).__name__)
        else:  # not an outage: keep the traceback, it may be a bug in a query
            logger.exception("reputation lookup: database error")
        raise ApiError(
            503,
            "database_unavailable",
            "reputation temporarily unavailable, retry later",
            headers={"Retry-After": str(RETRY_AFTER_S)},
        ) from exc
    REPUTATION_LOOKUPS.labels("ok").inc()
    return JSONResponse(payload)
