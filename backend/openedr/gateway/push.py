"""Push channel (agent contract §9, W4.4, docs/features/push.md).

``GET /devices/{id}/push`` is a Server-Sent Events stream that only tells the agent to fetch *now*:
``event: wake`` with ``{"what":"commands"}`` (the signed ``GET …/commands/…`` of always) or
``{"what":"policy"}`` (the policy sync), and ``event: ping`` every 30 s. It never carries a command: what
the agent runs still comes through the command poll, signed by the signer.

Per gateway worker (uvicorn process), :class:`PushHub` holds:

* the streams of this worker, one per device, at most ``push_max_streams_per_worker`` (and at most
  ``push_max_streams_per_tenant`` open streams per tenant over every worker and replica, counted in
  ``device_presence`` when a stream is claimed);
* **one** PostgreSQL connection that LISTENs on ``openedr_device_wake`` (payload ``<device_id>:<what>``,
  sent by the signer once it stored a signed action envelope or a manifest with new content) and on
  ``openedr_push_stream`` (``<device_id>:<opened µs>.<stream id>``, sent by the worker that just opened a
  stream, so another worker closes the device's older one: one stream per device in the whole platform);
* a sweep, every ``push_sweep_interval_s``, that closes the streams whose device left ``active`` or has no
  usable credential any more and keeps the others present (contract §10.3): ``device_presence.stream_seen_at``,
  one statement per sweep for the rows that are due (``openedr/presence.py``), never the wide ``device`` row.

Which stream is the device's current one is decided in PostgreSQL, under the lock of the device's
``device_presence`` row (:func:`claim`): its ``stream_id`` names it, and the opening time comes from the
database's ``clock_timestamp()``, never from the clock of the gateway host that happened to accept the
connection (replicas on several hosts would order streams by their own clocks). A new stream replaces the
current one only when that one has been open for ``push_replace_min_age_s`` and the device's stream was
replaced fewer than ``REPLACE_MAX`` times in the last ``REPLACE_WINDOW_S``: two machines that share one
credential (a clone made with the agent's credentials) would otherwise take the stream from each other in a
loop. Past either limit the new connection gets ``503`` + ``Retry-After`` and the current stream stays; the
agent keeps polling meanwhile.

A waiting stream holds no thread and no database connection: an ``asyncio.Event`` and a timer. The
database work (authentication and the claim at open, the sweep, the release at close) runs briefly in the
threadpool.
"""

import asyncio
import json
import logging
import math
import random
import uuid
from collections.abc import AsyncIterator
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, aliased
from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from openedr.db import _session_factory, get_engine
from openedr.http import ApiError
from openedr.logs import log_event
from openedr.metrics import DEVICE_WAKE, PUSH_STREAMS
from openedr.models import Device, DevicePresence, DeviceSession, DeviceState, Tenant
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

logger = logging.getLogger("openedr.gateway.push")

WAKE_CHANNEL = "openedr_device_wake"  # the signer: '<device_id>:commands' | '<device_id>:policy'
STREAM_CHANNEL = "openedr_push_stream"  # gateway workers among themselves: '<device_id>:<stream token>'
WAKE_KINDS = ("commands", "policy")
MAX_EVENT_BYTES = 4096  # contract §9: the agent drops a longer event
MAX_NOTIFY_PAYLOAD = 128  # ours are 45 to 69 bytes; anything longer is not ours
RETRY_AFTER_FULL_S = 120
# Replacement budget of one device's stream (anti ping-pong between two machines sharing a credential).
REPLACE_WINDOW_S = 600
REPLACE_MAX = 3
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
LISTEN_CHECK_S = 60.0  # an idle LISTEN connection runs SELECT 1 this often (a dead one raises)
LISTEN_BACKOFF_MAX_S = 30.0
# When the LISTEN connection (re)connects, every stream of the worker gets wake commands + policy (what was
# notified while it was down is lost), spread over this many seconds so the fleet does not poll in one burst.
RESYNC_SPREAD_S = 5.0
# The sweep refreshes a stream's stream_seen_at once it is older than this share of the presence window: with
# the sweep at most every third of the window, an open stream is never older than 5/6 of it.
STREAM_REFRESH_SHARE = 0.5
# libpq TCP keepalives for the LISTEN connection, unless the database URL sets its own: a silently dropped
# connection would otherwise wait forever for notifications that never come.
LISTEN_CONNECT_DEFAULTS: dict[str, Any] = {
    "connect_timeout": 5,
    "keepalives": 1,
    "keepalives_idle": 30,
    "keepalives_interval": 10,
    "keepalives_count": 3,
    "application_name": "openedr-gateway-push",
}


def sse_event(name: str, data: str = "") -> bytes:
    """One event as contract §9 writes it: ``event: <name>``, ``data:`` (empty for ``ping``), blank line."""
    raw = (f"event: {name}\ndata: {data}\n\n" if data else f"event: {name}\ndata:\n\n").encode()
    if len(raw) > MAX_EVENT_BYTES:
        raise ValueError(f"SSE event {name!r} exceeds {MAX_EVENT_BYTES} bytes")
    return raw


PING = sse_event("ping")
WAKE_EVENTS = {what: sse_event("wake", json.dumps({"what": what}, separators=(",", ":"))) for what in WAKE_KINDS}


def _canonical_uuid(raw: str) -> uuid.UUID | None:
    """Only the form the platform writes (lowercase, hyphenated)."""
    try:
        value = uuid.UUID(raw)
    except ValueError:
        return None
    return value if str(value) == raw else None


def parse_notify(payload: str) -> tuple[uuid.UUID, str] | None:
    """``<device_id>:<rest>`` of both channels, or None for anything else (bounded, canonical id only)."""
    if len(payload) > MAX_NOTIFY_PAYLOAD:
        return None
    device, sep, rest = payload.partition(":")
    device_id = _canonical_uuid(device) if sep else None
    if device_id is None or not rest or not rest.isascii() or not rest.isprintable():
        return None
    return device_id, rest


def _micros(at: datetime) -> int:
    """Microseconds since the epoch of a database timestamp (exact: no float)."""
    delta = to_utc(at) - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


@dataclass(eq=False)
class Stream:
    """One open ``GET /devices/{id}/push``. ``opened_us``: PostgreSQL's ``clock_timestamp()`` when the stream
    was claimed (:func:`claim`). ``pending`` coalesces wakes not yet written."""

    device_id: uuid.UUID
    session_id: uuid.UUID
    opened_us: int
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    pending: set[str] = field(default_factory=set)
    closed: str | None = None
    signal: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def token(self) -> str:
        """``<opened µs>.<id>``: ``device_presence.stream_id`` and what ``openedr_push_stream`` carries. Ordered
        by the database clock, so a late notification of an older stream never closes a newer one."""
        return f"{self.opened_us}.{self.id}"

    def newer_than(self, token: str) -> bool | None:
        """Whether this stream opened after the one ``token`` names (None: not a token, or this stream)."""
        opened, sep, other = token.partition(".")
        if not sep or not opened.isdigit() or len(opened) > 20 or other == self.id:
            return None
        return (self.opened_us, self.id) > (int(opened), other)

    def wake(self, what: str) -> None:
        self.pending.add(what)
        self.signal.set()

    def close(self, reason: str) -> None:
        if self.closed is None:
            self.closed = reason
        self.signal.set()


def _busy(retry_after: float, why: str) -> ApiError:
    return ApiError(
        503,
        "push_unavailable",
        f"{why}; keep polling",
        headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
    )


def claim(db: Session, device: Device, session_id: uuid.UUID) -> Stream:
    """Record a new stream as ``device``'s current one (contract §9: one stream per device), in the caller's
    transaction and under the lock of the device's ``device_presence`` row, so two opens of one device are
    ordered by PostgreSQL. The opening time is the database's ``clock_timestamp()``.

    When the device already has an open stream (``stream_id`` set and seen within the presence window), the
    new one replaces it only if it is at least ``push_replace_min_age_s`` old and the device's stream was
    replaced fewer than ``REPLACE_MAX`` times in the last ``REPLACE_WINDOW_S``; otherwise 503 + Retry-After
    and the current stream stays. A stream that is not a replacement counts against the tenant's quota
    (``push_max_streams_per_tenant``, the tenant's other open streams in ``device_presence``; approximate by
    the opens that race with it). The ``NOTIFY`` that closes the replaced stream on another worker leaves at
    commit."""
    s = get_settings()
    now = to_utc(db.execute(select(func.clock_timestamp())).scalar_one())
    db.execute(
        pg_insert(DevicePresence)
        .values(device_id=device.id, tenant_id=device.tenant_id)
        .on_conflict_do_nothing(index_elements=[DevicePresence.device_id])
    )
    row = db.execute(
        select(DevicePresence)
        .where(DevicePresence.device_id == device.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one()
    open_after = now - timedelta(seconds=s.command_presence_window_s)
    if row.stream_id and row.stream_seen_at is not None and to_utc(row.stream_seen_at) > open_after:
        age = (now - to_utc(row.stream_opened_at)).total_seconds() if row.stream_opened_at else math.inf
        if age < s.push_replace_min_age_s:
            raise _busy(s.push_replace_min_age_s - age, "this device's push stream opened moments ago")
        since = to_utc(row.stream_replacements_since) if row.stream_replacements_since else None
        if since is not None and (now - since).total_seconds() < REPLACE_WINDOW_S:
            if row.stream_replacements >= REPLACE_MAX:
                log_event(logger, logging.WARNING, "push stream replacement refused", device=str(device.id))
                raise _busy(REPLACE_WINDOW_S - (now - since).total_seconds(), "this device's push stream keeps moving")
            row.stream_replacements += 1
        else:
            row.stream_replacements, row.stream_replacements_since = 1, now
    else:
        held = db.execute(
            select(func.count())
            .select_from(DevicePresence)
            .where(
                DevicePresence.tenant_id == device.tenant_id,
                DevicePresence.stream_id.is_not(None),
                DevicePresence.stream_seen_at > open_after,
                DevicePresence.device_id != device.id,
            )
        ).scalar_one()
        if held >= s.push_max_streams_per_tenant:
            log_event(logger, logging.WARNING, "push stream refused: tenant quota", tenant=str(device.tenant_id))
            raise ApiError(
                503,
                "push_unavailable",
                "push channel full for this tenant, keep polling",
                headers={"Retry-After": str(RETRY_AFTER_FULL_S)},
            )
    stream = Stream(device_id=device.id, session_id=session_id, opened_us=_micros(now))
    row.stream_id = stream.token
    row.stream_opened_at = now
    row.stream_seen_at = now  # presence (contract §10.3)
    db.execute(
        text("SELECT pg_notify(:channel, :payload)"),
        {"channel": STREAM_CHANNEL, "payload": f"{device.id}:{stream.token}"},
    )
    return stream


def release(stream: Stream) -> None:
    """The stream ended: it is no longer the device's current one (if it still was). ``stream_closed_at`` keeps
    when (the agent was alive until then): the sensor-silenced job starts the silence there (openedr/silence.py)."""
    with _session_factory()() as db:
        db.execute(
            update(DevicePresence)
            .where(DevicePresence.device_id == stream.device_id, DevicePresence.stream_id == stream.token)
            .values(stream_id=None, stream_closed_at=func.now())
        )
        db.commit()


def sweep_streams(streams: list[tuple[uuid.UUID, uuid.UUID, str]]) -> tuple[set[str], set[str]]:
    """Of ``(device_id, session_id, token)`` triples, the tokens of the streams that may stay open and of those
    another stream replaced. A stream stays while its device is ``active`` in an enabled tenant, its own
    session was not revoked other than by the agent's own rotation (the agent refreshes its bearer every
    hour without reconnecting the stream), the device still has a usable session (an operator who revokes
    the device's credentials closes its stream), and it is still the device's current stream in
    ``device_presence`` (a replacement whose notification this worker missed closes it here).

    Presence: **one** ``UPDATE device_presence`` for the whole worker, and only for the rows of its current
    streams whose ``stream_seen_at`` is older than ``STREAM_REFRESH_SHARE`` of the presence window (the
    others are fresh enough): no write to ``device``, no lock shared with the status reports."""
    if not streams:
        return set(), set()
    now = utc_now()
    live = aliased(DeviceSession)
    usable = (
        select(live.id)
        .where(live.device_id == Device.id, live.revoked_at.is_(None), live.expires_at > now)
        .correlate(Device)
        .exists()
    )
    with _session_factory()() as db:
        rows = db.execute(
            select(DeviceSession.id, DevicePresence.stream_id)
            .join(Device, Device.id == DeviceSession.device_id)
            .join(Tenant, Tenant.id == Device.tenant_id)
            .outerjoin(DevicePresence, DevicePresence.device_id == Device.id)
            .where(
                DeviceSession.id.in_([session for _, session, _ in streams]),
                Device.state == DeviceState.ACTIVE.value,
                Tenant.disabled_at.is_(None),
                or_(DeviceSession.revoked_at.is_(None), DeviceSession.revoke_reason == "rotated"),
                usable,
            )
        ).all()
        current = {row.id: row.stream_id for row in rows}
        keep = {token for _, session, token in streams if session in current and current[session] == token}
        replaced = {token for _, session, token in streams if session in current and current[session] != token}
        if keep:
            due = get_settings().command_presence_window_s * STREAM_REFRESH_SHARE
            db.execute(
                update(DevicePresence)
                .where(
                    DevicePresence.stream_id.in_(sorted(keep)),
                    or_(
                        DevicePresence.stream_seen_at.is_(None),
                        DevicePresence.stream_seen_at < func.now() - timedelta(seconds=due),
                    ),
                )
                .values(stream_seen_at=func.now())
            )
        db.commit()
    return keep, replaced


def listen_connect_params() -> dict[str, Any]:
    """psycopg connection parameters of the gateway's own database URL, as SQLAlchemy reads it (several
    hosts and ``target_session_attrs`` in deploy/ha), plus keepalives unless the URL sets them."""
    _, params = get_engine().dialect.create_connect_args(make_url(get_settings().database_url))
    params.pop("context", None)  # SQLAlchemy's sync adapters map
    return {**LISTEN_CONNECT_DEFAULTS, **params}


class PushResponse(StreamingResponse):
    """The SSE response; the stream leaves its hub however the response ends (EOF, disconnect, shutdown)."""

    def __init__(self, hub: "PushHub", stream: Stream, commands_waiting: bool) -> None:
        super().__init__(
            hub.events(stream, commands_waiting),
            headers={"Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
        self._hub = hub
        self._stream = stream

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._hub.close(self._stream)
            # No longer the device's current stream (a replaced one is not, a shutdown leaves it to expire).
            if self._stream.closed not in ("replaced", "shutdown"):
                with suppress(Exception):
                    await run_in_threadpool(release, self._stream)


class PushHub:
    """The push streams of one gateway worker, its LISTEN connection and its sweep."""

    def __init__(self) -> None:
        self.streams: dict[uuid.UUID, Stream] = {}
        self.listening = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []

    # -- lifecycle ------------------------------------------------------------------------------------

    def start(self) -> None:
        self._tasks = [asyncio.create_task(self._listen()), asyncio.create_task(self._sweep())]

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            with suppress(asyncio.CancelledError):
                await task
        self._tasks = []
        for stream in list(self.streams.values()):
            stream.close("shutdown")

    # -- streams --------------------------------------------------------------------------------------

    def check_room(self, device_id: uuid.UUID) -> None:
        """503 + Retry-After when this worker already holds its maximum (a replacement always fits)."""
        if device_id not in self.streams and len(self.streams) >= get_settings().push_max_streams_per_worker:
            log_event(logger, logging.WARNING, "push stream refused: worker full", streams=len(self.streams))
            raise ApiError(
                503,
                "push_unavailable",
                "push channel full on this gateway, keep polling",
                headers={"Retry-After": str(RETRY_AFTER_FULL_S)},
            )

    def open(self, stream: Stream) -> None:
        """Register a claimed ``stream``; the device's previous stream on this worker ends."""
        previous = self.streams.get(stream.device_id)
        if previous is not None and previous is not stream:
            previous.close("replaced")
        self.streams[stream.device_id] = stream
        PUSH_STREAMS.set(len(self.streams))

    def close(self, stream: Stream) -> None:
        stream.close(stream.closed or "closed")
        if self.streams.get(stream.device_id) is stream:
            del self.streams[stream.device_id]
            PUSH_STREAMS.set(len(self.streams))

    async def events(self, stream: Stream, commands_waiting: bool) -> AsyncIterator[bytes]:
        """``ping`` at once (it flushes the headers through nginx) and then every ``push_ping_interval_s``;
        ``wake`` as notifications arrive, coalesced per kind. With signed commands already waiting when the
        stream opened (signed while the agent had no stream), a ``wake commands`` follows the first ping."""
        loop = asyncio.get_running_loop()
        interval = get_settings().push_ping_interval_s
        try:
            yield PING
            if commands_waiting:
                DEVICE_WAKE.labels("commands", "on_open").inc()
                yield WAKE_EVENTS["commands"]
            next_ping = loop.time() + interval
            while stream.closed is None:
                remaining = next_ping - loop.time()
                if remaining > 0 and not stream.signal.is_set():
                    with suppress(TimeoutError):
                        async with asyncio.timeout(remaining):
                            await stream.signal.wait()
                if stream.closed is not None:
                    break
                # Take the pending kinds and re-arm before yielding: a wake that arrives while this event
                # is being written sets the signal again and is sent on the next turn.
                kinds, stream.pending = sorted(stream.pending), set()
                stream.signal.clear()
                for what in kinds:
                    yield WAKE_EVENTS[what]
                if loop.time() >= next_ping:
                    yield PING
                    next_ping = loop.time() + interval
        finally:
            self.close(stream)

    # -- the bus --------------------------------------------------------------------------------------

    def dispatch(self, channel: str, payload: str) -> None:
        parsed = parse_notify(payload)
        if channel == STREAM_CHANNEL:
            if parsed is not None:
                device_id, token = parsed
                current = self.streams.get(device_id)
                if current is not None and current.newer_than(token) is False:
                    current.close("replaced")  # the device opened a newer stream on another worker
            return
        if parsed is None or parsed[1] not in WAKE_KINDS:
            DEVICE_WAKE.labels("unknown", "invalid").inc()
            return
        device_id, what = parsed
        stream = self.streams.get(device_id)
        if stream is None or stream.closed is not None:
            DEVICE_WAKE.labels(what, "no_stream").inc()
            return
        stream.wake(what)
        DEVICE_WAKE.labels(what, "delivered").inc()

    def resync(self) -> None:
        """The LISTEN connection is (back) up: a wake notified while it was down reached nobody, so every
        stream of this worker gets ``wake commands`` and ``wake policy`` (each agent then runs its signed
        poll and its policy sync, which answer 304/``Same`` when nothing changed), spread over
        ``RESYNC_SPREAD_S``."""
        loop = asyncio.get_running_loop()
        for stream in list(self.streams.values()):
            delay = random.uniform(0, RESYNC_SPREAD_S)  # noqa: S311 - load spreading, not a secret
            loop.call_later(delay, self._resync_stream, stream)

    def _resync_stream(self, stream: Stream) -> None:
        if stream.closed is not None or self.streams.get(stream.device_id) is not stream:
            return
        for what in WAKE_KINDS:
            stream.wake(what)
            DEVICE_WAKE.labels(what, "resync").inc()

    async def _listen(self) -> None:
        """One LISTEN connection per worker, reconnected with backoff. A wake sent while it is down is lost;
        when it is back, :meth:`resync` wakes every stream of the worker (and the agent's 120 s poll fetches
        everything anyway: the channel only makes it sooner)."""
        backoff = 1.0
        while True:
            try:
                params = listen_connect_params()
                async with await psycopg.AsyncConnection.connect(autocommit=True, **params) as conn:
                    await conn.execute(f"LISTEN {WAKE_CHANNEL}")
                    await conn.execute(f"LISTEN {STREAM_CHANNEL}")
                    self.listening.set()
                    self.resync()
                    backoff = 1.0
                    log_event(logger, logging.INFO, "push bus listening", channels=[WAKE_CHANNEL, STREAM_CHANNEL])
                    while True:
                        async for note in conn.notifies(timeout=LISTEN_CHECK_S):
                            self.dispatch(note.channel, note.payload)
                        await conn.execute("SELECT 1")
            except asyncio.CancelledError:
                self.listening.clear()
                raise
            except Exception as exc:  # noqa: BLE001 - the bus is best effort; polls carry on without it
                self.listening.clear()
                log_event(
                    logger, logging.WARNING, "push bus unavailable, retrying", error=type(exc).__name__, retry_s=backoff
                )
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, LISTEN_BACKOFF_MAX_S)

    # -- the sweep ------------------------------------------------------------------------------------

    def _sweep_interval(self) -> float:
        s = get_settings()
        return min(s.push_sweep_interval_s, s.command_presence_window_s / 3)

    async def sweep_once(self) -> None:
        for stream in [s for s in self.streams.values() if s.closed is not None]:
            self.close(stream)
        snapshot = list(self.streams.values())
        if not snapshot:
            return
        keep, replaced = await run_in_threadpool(
            sweep_streams, [(s.device_id, s.session_id, s.token) for s in snapshot]
        )
        for stream in snapshot:
            if stream.token in replaced:
                stream.close("replaced")  # another worker holds the device's current stream
            elif stream.token not in keep:
                stream.close("credential")  # the agent reconnects and gets 401/403/410 like every route

    async def _sweep(self) -> None:
        while True:
            await asyncio.sleep(self._sweep_interval())
            try:
                await self.sweep_once()
            except Exception as exc:  # noqa: BLE001 - the next sweep retries; streams stay meanwhile
                log_event(logger, logging.WARNING, "push sweep failed", error=type(exc).__name__)
