"""Live Response relay (docs/features/live-response.md). Run with ``python -m openedr.relay``.

Two WebSocket endpoints, each published by nginx on ONE of its servers only:

* ``/terminal/agent/{session}`` (agent port): the host's ``reverse_terminal`` (agent crate 05) dials in
  and sends ``{"type":"auth","token":<JWT>}``. The relay checks the ES256 signature with the
  platform's public key, ``aud``, ``iss``, ``exp`` (at most 300 s after ``iat``) and ``jti`` = this
  session, and that the session is still waiting for its agent; then answers
  ``{"type":"auth_ack","ok":true}`` (``ok:false`` + reason and close 1008 otherwise).
* ``/terminal/ws/{session}`` (console port): the operator's browser sends
  ``{"type":"auth","ticket":<ticket>}``. One operator connection per session, by the operator who
  opened it, with role responder+ and MFA still active; the ticket is single use.

Frames (crate 05 ``ws.rs``): binary ``0x00`` + stdin (to the agent), ``0x01`` + stdout (from the
agent), ``0x02`` + rows + cols (u16 big-endian, 5 bytes) resize. The browser speaks the same channels;
control messages to it are JSON text: ``status``, ``warning``, ``closed``, ``error``.

What crosses is appended to ``terminal_transcript`` (the agent keeps no audit of its own); the relay
keeps the byte counters, ends a session on operator idleness, maximum duration, a missing agent, an
``end`` from the operator or the API, or either side leaving, and then closes both sockets and has the
agent stop the shell (``Cancel`` action). Sessions live in this process: run ONE instance.
"""

import asyncio
import json
import logging
import struct
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, WebSocket
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, generate_latest
from starlette.websockets import WebSocketState

from openedr import terminal
from openedr.db import ping as db_ping
from openedr.http import client_ip
from openedr.logs import configure_logging, log_event
from openedr.relay import store
from openedr.settings import get_settings
from openedr.timeutil import utc_now

logger = logging.getLogger("openedr.relay")

AUTH_TIMEOUT_S = 10.0  # the agent itself gives up after 10 s without auth_ack
TICK_S = 1.0
WARN_BEFORE_S = 60
MAX_CHUNK = 64 * 1024  # transcript row size (consecutive frames of one direction are merged)
PENDING_OUTPUT_MAX = 256 * 1024  # agent output kept until the operator joins
OPERATOR_GRACE_S = 120  # an agent connected, but its operator never came (browser closed early)

CH_STDIN, CH_STDOUT, CH_RESIZE = 0x00, 0x01, 0x02

REGISTRY = CollectorRegistry(auto_describe=True)
SESSIONS = Gauge("openedr_relay_sessions", "Terminal sessions held by the relay", registry=REGISTRY)
BYTES = Counter("openedr_relay_bytes_total", "Terminal bytes relayed", ["direction"], registry=REGISTRY)
REFUSED = Counter("openedr_relay_refused_total", "Refused relay connections", ["side", "reason"], registry=REGISTRY)
ENDED = Counter("openedr_relay_sessions_ended_total", "Sessions ended", ["reason"], registry=REGISTRY)


@dataclass
class Bridge:
    session_id: str
    tenant_id: uuid.UUID
    expires_at: float
    operator: WebSocket | None = None
    agent: WebSocket | None = None
    operator_id: str | None = None
    op_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    agent_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    chunks: list[tuple[str, bytearray, datetime]] = field(default_factory=list)
    stored: int = 0
    truncated: bool = False
    from_agent: int = 0
    to_agent: int = 0
    agent_since: float | None = None
    last_activity: float = field(default_factory=time.monotonic)
    warned: set[str] = field(default_factory=set)
    size: tuple[int, int] | None = None
    pending_output: bytearray = field(default_factory=bytearray)
    ended: bool = False

    def record(self, direction: str, data: bytes) -> None:
        if not data:
            return
        if direction != "event":
            cap = get_settings().terminal_transcript_max_bytes
            if self.stored + len(data) > cap:
                if not self.truncated:
                    self.truncated = True
                    self.event("transcript_truncated", limit_bytes=cap)
                return
            self.stored += len(data)
        last = self.chunks[-1] if self.chunks else None
        if last and last[0] == direction != "event" and len(last[1]) + len(data) <= MAX_CHUNK:
            last[1].extend(data)
        else:
            self.chunks.append((direction, bytearray(data), utc_now()))

    def event(self, name: str, **fields: Any) -> None:
        self.record("event", json.dumps({"event": name, **fields}, separators=(",", ":")).encode())


async def _send(ws: WebSocket | None, lock: asyncio.Lock, *, data: bytes | None = None, msg: Any = None) -> bool:
    if ws is None or ws.application_state != WebSocketState.CONNECTED:
        return False
    try:
        async with lock:
            if data is not None:
                await ws.send_bytes(data)
            else:
                await ws.send_text(json.dumps(msg, separators=(",", ":")))
        return True
    except Exception:  # noqa: BLE001 - the peer went away; its own receive loop ends the session
        return False


async def _close(ws: WebSocket | None, code: int = 1000) -> None:
    if ws is not None and ws.application_state == WebSocketState.CONNECTED:
        with suppress(Exception):
            await ws.close(code=code)


class Hub:
    def __init__(self) -> None:
        self.sessions: dict[str, Bridge] = {}
        self.used_tickets: dict[str, float] = {}

    def bridge(self, session_id: str, joined: store.Joined) -> Bridge:
        b = self.sessions.get(session_id)
        if b is None:
            b = self.sessions[session_id] = Bridge(session_id, joined.tenant_id, joined.expires_at)
            SESSIONS.set(len(self.sessions))
        return b

    def consume_ticket(self, jti: str, exp: float) -> bool:
        now = time.time()
        for k in [k for k, v in self.used_tickets.items() if v < now - 60]:
            del self.used_tickets[k]
        if jti in self.used_tickets:
            return False
        self.used_tickets[jti] = exp
        return True

    async def flush(self, b: Bridge) -> None:
        rows = [(d, bytes(buf), at) for d, buf, at in b.chunks]
        from_agent, to_agent = b.from_agent, b.to_agent
        b.chunks, b.from_agent, b.to_agent = [], 0, 0
        try:
            await run_in_threadpool(store.flush, b.session_id, b.tenant_id, rows, from_agent, to_agent)
        except Exception:
            # Keep the evidence for the next tick rather than dropping it (PostgreSQL restarting).
            logger.exception("transcript flush failed")
            b.chunks[:0] = [(d, bytearray(x), at) for d, x, at in rows]
            b.from_agent += from_agent
            b.to_agent += to_agent

    async def end(
        self, b: Bridge, state: str, reason: str, *, stop_agent: bool = True, already_final: bool = False
    ) -> None:
        """End once: transcript and counters, the final state with its audit event (unless the API already
        wrote it), the reason to the operator, both sockets closed."""
        if b.ended:
            return
        b.ended = True
        self.sessions.pop(b.session_id, None)
        SESSIONS.set(len(self.sessions))
        ENDED.labels(reason.split(":", 1)[0]).inc()
        b.event("relay_end", state=state, reason=reason)
        await self.flush(b)
        if not already_final:
            try:
                await run_in_threadpool(store.finish, b.session_id, state, reason, stop_agent=stop_agent)
            except Exception:
                logger.exception("could not record the end of a terminal session")
        await _send(b.operator, b.op_lock, msg={"type": "closed", "reason": reason})
        await _close(b.operator)
        await _close(b.agent)
        log_event(logger, logging.INFO, "terminal session ended", session=b.session_id, state=state, reason=reason)

    async def tick(self, n: int) -> None:
        s = get_settings()
        now, wall = time.monotonic(), time.time()
        for b in list(self.sessions.values()):
            if b.ended:
                continue
            if b.agent is None:
                if wall >= b.expires_at:
                    await self.end(b, "expired", "agent_did_not_connect")
                    continue
            else:
                idle = now - b.last_activity
                age = now - (b.agent_since or now)
                if b.operator is None and age >= OPERATOR_GRACE_S:
                    await self.end(b, "closed", "operator_did_not_connect")
                    continue
                if idle >= s.terminal_idle_timeout_s:
                    await self.end(b, "closed", "idle_timeout")
                    continue
                if age >= s.terminal_max_session_s:
                    await self.end(b, "closed", "max_duration")
                    continue
                if idle >= s.terminal_idle_timeout_s - WARN_BEFORE_S and "idle" not in b.warned:
                    b.warned.add("idle")
                    left = int(s.terminal_idle_timeout_s - idle)
                    await _send(b.operator, b.op_lock, msg={"type": "warning", "code": "idle", "seconds_left": left})
                if age >= s.terminal_max_session_s - WARN_BEFORE_S and "max" not in b.warned:
                    b.warned.add("max")
                    left = int(s.terminal_max_session_s - age)
                    msg = {"type": "warning", "code": "max_duration", "seconds_left": left}
                    await _send(b.operator, b.op_lock, msg=msg)
            if b.chunks or b.from_agent or b.to_agent:
                await self.flush(b)
        if n % 2 == 0 and self.sessions:
            seen = await run_in_threadpool(store.poll, list(self.sessions))
            for sid, info in seen.items():
                b = self.sessions.get(sid)
                if b is None or b.ended:
                    continue
                if info.state in terminal.FINAL_STATES:  # ended through the API (or another path)
                    await self.end(b, info.state, info.close_reason or "ended", already_final=True)
                elif info.outcome is not None and b.agent is None:
                    state, reason, stop = info.outcome
                    await self.end(b, state, reason, stop_agent=stop)
        if n % 5 == 0:
            await run_in_threadpool(store.sweep, set(self.sessions))


hub = Hub()


def _side_ok(ws: WebSocket, side: str) -> bool:
    """nginx sets both headers per location: the agent location can never reach the operator endpoint
    (and a request that reached the wrong service after a restart is refused, as in openedr.http)."""
    service = ws.headers.get("x-openedr-service")
    return ws.headers.get("x-openedr-relay-side") == side and service in (None, "relay")


def _same_origin(ws: WebSocket) -> bool:
    """A browser sends Origin: it must be this console (defence in depth; the ticket is the credential)."""
    origin = ws.headers.get("origin")
    if origin is None:
        return True
    try:
        o = urlsplit(origin)
        host = urlsplit("//" + ws.headers.get("host", "")).hostname
    except ValueError:
        return False
    return o.scheme == "https" and o.hostname is not None and o.hostname == host


def _session_id(ws: WebSocket) -> str | None:
    raw = ws.path_params.get("session_id", "")
    try:
        return str(uuid.UUID(raw)) if len(raw) == 36 else None
    except ValueError:
        return None


async def _first_text(ws: WebSocket) -> dict[str, Any] | None:
    try:
        msg = await asyncio.wait_for(ws.receive(), AUTH_TIMEOUT_S)
    except TimeoutError:
        return None
    text = msg.get("text")
    if msg.get("type") != "websocket.receive" or not text or len(text) > 20_000:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) and doc.get("type") == "auth" else None


async def _operator_refuse(ws: WebSocket, code: str, close_code: int) -> None:
    REFUSED.labels("operator", code).inc()
    await _send(ws, asyncio.Lock(), msg={"type": "error", "code": code})
    await _close(ws, close_code)


OPERATOR_CLOSE = {
    "session_not_found": 4404,
    "session_closed": 4410,
    "operator_already_connected": 4409,
    "forbidden": 4403,
    "auth_failed": 4401,
}


async def operator_endpoint(ws: WebSocket) -> None:
    sid = _session_id(ws)
    if sid is None or not _side_ok(ws, "operator") or not _same_origin(ws):
        REFUSED.labels("operator", "handshake").inc()
        await ws.close(code=4403)  # before accept: the upgrade is answered 403
        return
    await ws.accept()
    key = terminal.verify_key()
    if key is None:
        await _operator_refuse(ws, "not_configured", 4503)
        return
    first = await _first_text(ws)
    if first is None or not isinstance(first.get("ticket"), str):
        await _operator_refuse(ws, "auth_failed", 4401)
        return
    try:
        claims = terminal.verify_operator_ticket(key, first["ticket"], sid)
    except terminal.TokenError as exc:
        await _operator_refuse(ws, "ticket_expired" if str(exc) == "ticket_expired" else "auth_failed", 4401)
        return
    if not hub.consume_ticket(str(claims["jti"]), float(claims["exp"])):
        await _operator_refuse(ws, "auth_failed", 4401)
        return
    ip = client_ip(ws)  # type: ignore[arg-type] - same headers/client interface as a Request
    try:
        joined = await run_in_threadpool(store.operator_join, sid, str(claims["sub"]), ip)
    except store.JoinRefused as exc:
        await _operator_refuse(ws, exc.code, OPERATOR_CLOSE.get(exc.code, 4401))
        return
    b = hub.bridge(sid, joined)
    if b.ended or b.operator is not None:
        await _operator_refuse(ws, "operator_already_connected", 4409)
        return
    b.operator, b.operator_id = ws, str(claims["sub"])
    log_event(logger, logging.INFO, "operator joined", session=sid, ip=ip)
    await _send(ws, b.op_lock, msg={"type": "status", "state": "connected" if b.agent else "waiting_agent"})
    if b.pending_output:
        await _send(ws, b.op_lock, data=bytes([CH_STDOUT]) + bytes(b.pending_output))
        b.pending_output.clear()
    reason = "operator_disconnected"
    try:
        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            data = msg.get("bytes")
            if data is not None:
                await _from_operator(b, data)
                continue
            text = msg.get("text") or ""
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            if isinstance(doc, dict) and doc.get("type") == "end":
                reason = "ended_by_operator"
                break
    except Exception:
        logger.debug("operator socket error", exc_info=True)
    finally:
        await hub.end(b, "closed", reason)


async def _from_operator(b: Bridge, data: bytes) -> None:
    if not data or b.ended:
        return
    if data[0] == CH_STDIN and len(data) > 1:
        if b.agent is None:
            return  # nothing to type into before the shell exists (the console waits for "connected")
        payload = data[1:]
        b.last_activity = time.monotonic()
        b.warned.discard("idle")
        b.record("in", payload)
        b.to_agent += len(payload)
        BYTES.labels("to_agent").inc(len(payload))
        await _send(b.agent, b.agent_lock, data=data)
    elif data[0] == CH_RESIZE and len(data) == 5:
        rows, cols = struct.unpack(">HH", data[1:5])
        if rows == 0 or cols == 0:
            return
        b.last_activity = time.monotonic()
        b.size = (rows, cols)  # sent to the agent as soon as it joins
        b.record("resize", f"{rows}x{cols}".encode())
        await _send(b.agent, b.agent_lock, data=data)
    # anything else from a browser is ignored (never forwarded: the agent closes on unknown channels)


async def _agent_refuse(ws: WebSocket, reason: str) -> None:
    REFUSED.labels("agent", reason).inc()
    await _send(ws, asyncio.Lock(), msg={"type": "auth_ack", "ok": False, "reason": reason})
    await _close(ws, 1008)


async def agent_endpoint(ws: WebSocket) -> None:
    sid = _session_id(ws)
    if sid is None or not _side_ok(ws, "agent"):
        REFUSED.labels("agent", "handshake").inc()
        await ws.close(code=1008)
        return
    await ws.accept()  # no subprotocol, no extension: the agent refuses either in the 101 answer
    ip = client_ip(ws)  # type: ignore[arg-type] - same headers/client interface as a Request
    first = await _first_text(ws)
    if first is None or not isinstance(first.get("token"), str):
        await _agent_refuse(ws, "auth_required")
        return
    key = terminal.verify_key()
    if key is None:
        await _agent_refuse(ws, "not_configured")
        return
    try:
        terminal.verify_agent_token(key, first["token"], sid)
    except terminal.TokenError as exc:
        log_event(logger, logging.WARNING, "agent token refused", session=sid, ip=ip, why=str(exc)[:80])
        await _agent_refuse(ws, "invalid_token")
        return
    try:
        joined = await run_in_threadpool(store.agent_join, sid, ip)
    except store.JoinRefused as exc:
        await _agent_refuse(ws, exc.code)
        return
    b = hub.bridge(sid, joined)
    if b.ended or b.agent is not None:
        await _agent_refuse(ws, "session_not_waiting")
        return
    b.agent = ws
    b.agent_since = b.last_activity = time.monotonic()
    log_event(logger, logging.INFO, "agent joined", session=sid, ip=ip)
    await _send(ws, b.agent_lock, msg={"type": "auth_ack", "ok": True, "reason": ""})
    if b.size is not None:
        await _send(ws, b.agent_lock, data=bytes([CH_RESIZE]) + struct.pack(">HH", *b.size))
    await _send(b.operator, b.op_lock, msg={"type": "status", "state": "connected"})
    reason, stop = "agent_disconnected", False
    try:
        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                break
            data = msg.get("bytes")
            if not data or data[0] != CH_STDOUT:
                # the agent sends only stdout after auth (ws.rs); anything else is a protocol breach
                reason, stop = "agent_protocol_error", True
                break
            out = data[1:]
            b.record("out", out)
            b.from_agent += len(out)
            BYTES.labels("from_agent").inc(len(out))
            if b.operator is not None:
                await _send(b.operator, b.op_lock, data=data)
            elif len(b.pending_output) + len(out) <= PENDING_OUTPUT_MAX:
                b.pending_output.extend(out)
    except Exception:
        logger.debug("agent socket error", exc_info=True)
    finally:
        await hub.end(b, "closed", reason, stop_agent=stop)


async def _ticker() -> None:
    n = 0
    while True:
        await asyncio.sleep(TICK_S)
        n += 1
        try:
            await hub.tick(n)
        except Exception:
            logger.exception("relay tick failed")


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    enabled = terminal.verify_key() is not None
    log_event(logger, logging.INFO, "relay starting", live_response="enabled" if enabled else "disabled")
    # One instance: nothing open in the database can still have its sockets (a restart lost them).
    try:
        lost = await run_in_threadpool(store.fail_open_sessions)
        if lost:
            log_event(logger, logging.WARNING, "open terminal sessions closed at start", count=lost)
    except Exception:
        logger.exception("could not close the sessions of a previous run")
    task = asyncio.create_task(_ticker())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        for b in list(hub.sessions.values()):
            await hub.end(b, "failed", "relay_stopped")


app = FastAPI(
    title="SEGARK EDR Live Response relay", docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan
)
app.add_api_websocket_route("/terminal/agent/{session_id}", agent_endpoint)
app.add_api_websocket_route("/terminal/ws/{session_id}", operator_endpoint)


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready")
def ready() -> JSONResponse:
    try:
        db_ping()
    except Exception as exc:  # noqa: BLE001 - readiness reports, it never raises
        return JSONResponse({"status": "degraded", "postgres": type(exc).__name__}, status_code=503)
    enabled = terminal.verify_key() is not None
    return JSONResponse(
        {"status": "ok", "live_response": "enabled" if enabled else "disabled", "sessions": len(hub.sessions)}
    )


@app.get("/metrics", include_in_schema=False)
def metrics() -> Response:
    return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)
