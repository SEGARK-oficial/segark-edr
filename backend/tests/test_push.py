"""Push channel (agent contract §9, W4.4): ``GET /devices/{id}/push`` against a real uvicorn server, the way
an agent behind nginx sees it: authentication and 410, ``ping``, ``wake`` from a ``pg_notify`` emitted as the
signer emits it (role ``openedr_signer``), one stream per device, the per-worker ceiling, presence and the
sweep that closes the stream of a device that is gone."""

import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn
from sqlalchemy import create_engine, text, update

from openedr.db import get_engine, session_scope
from openedr.gateway import push
from openedr.gateway.app import app as gateway_app
from openedr.metrics import REGISTRY
from openedr.models import Device, DevicePresence, DeviceSession
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now
from tests.conftest import _OWNER_URL, auth, login, make_enrollment_token, make_tenant, make_user, set_presence

READ_TIMEOUT_S = 5.0


@contextmanager
def _serve(**config: Any) -> Iterator[SimpleNamespace]:
    """The gateway under uvicorn in a thread (lifespan on: the hub, its LISTEN connection and its sweep)."""
    srv = uvicorn.Server(
        uvicorn.Config(gateway_app, host="127.0.0.1", port=0, log_level="warning", lifespan="on", **config)
    )
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not srv.started:
        assert time.monotonic() < deadline and thread.is_alive(), "gateway did not start"
        time.sleep(0.02)
    port = srv.servers[0].sockets[0].getsockname()[1]
    owner = create_engine(_OWNER_URL, isolation_level="AUTOCOMMIT")
    _wait_listening(owner)
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=READ_TIMEOUT_S) as client:
            yield SimpleNamespace(client=client, owner=owner, server=srv, thread=thread)
    finally:
        srv.should_exit = True
        thread.join(15)
        owner.dispose()
    assert not thread.is_alive(), "gateway did not stop"


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    s = get_settings()
    monkeypatch.setattr(s, "push_ping_interval_s", 0.3)
    monkeypatch.setattr(s, "push_sweep_interval_s", 0.3)
    # Tests replace a device's stream at once; test_a_stream_is_replaced_only_when_old_enough_* use the guard.
    monkeypatch.setattr(s, "push_replace_min_age_s", 0)
    with _serve() as srv:
        yield srv


def _wait_listening(owner: Any) -> None:
    """The worker's LISTEN connection is up (its last statement is the second LISTEN)."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with owner.connect() as conn:
            n = conn.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
                    " AND application_name = 'openedr-gateway-push' AND query = :q"
                ),
                {"q": f"LISTEN {push.STREAM_CHANNEL}"},
            ).scalar_one()
        if n:
            return
        time.sleep(0.05)
    raise AssertionError("the push LISTEN connection never came up")


def _signer_notify(owner: Any, payload: str, channel: str = push.WAKE_CHANNEL) -> None:
    """``SELECT pg_notify(...)`` exactly as signer/src/db.rs runs it, as the signer's role."""
    with owner.connect() as conn, conn.begin():
        conn.execute(text("SET LOCAL ROLE openedr_signer"))
        conn.execute(text("SELECT pg_notify(:c, :p)"), {"c": channel, "p": payload})


def _enroll(client: httpx.Client, token: str, **extra: Any) -> dict[str, Any]:
    # the 5 s of the client measure the stream; an enrollment on a busy CI host may take longer
    r = client.post("/enroll", json={"registration_token": token, "hostname": "push-host", **extra}, timeout=30.0)
    assert r.status_code == 200, r.text
    return r.json()


def _bearer(device: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {device['session_bearer']}"}


class Sse:
    """A minimal SSE reader (event + data, blank line ends an event), like the agent's."""

    def __init__(self, response: httpx.Response) -> None:
        self.response = response
        self.lines = response.iter_lines()

    def next(self) -> tuple[str, str]:
        name: str | None = None
        data = ""
        for line in self.lines:
            if line == "":
                if name is not None:
                    return name, data
                continue
            key, _, value = line.partition(":")
            value = value[1:] if value.startswith(" ") else value
            if key == "event":
                name = value
            elif key == "data":
                data = value
        raise EOFError

    def until(self, name: str, limit: int = 50) -> tuple[str, str]:
        for _ in range(limit):
            event = self.next()
            if event[0] == name:
                return event
        raise AssertionError(f"no {name!r} event")

    def ends(self, within_s: float = 3.0) -> bool:
        """True when the server closes the stream (pings keep coming until then)."""
        deadline = time.monotonic() + within_s
        try:
            while time.monotonic() < deadline:
                self.next()
        except (EOFError, httpx.RemoteProtocolError):
            return True
        return False


def _get_push(client: httpx.Client, device_id: str, headers: dict[str, str] | None = None) -> httpx.Response:
    """One ``GET …/push`` for its status: an error body is read, a 200 (an endless stream) closed at once.
    A plain ``client.get`` would wait for the end of a stream that never ends."""
    with client.stream("GET", f"/devices/{device_id}/push", headers=headers or {}) as r:
        if r.status_code != 200:
            r.read()
        return r


def _wait_no_stream(within_s: float = 5.0) -> None:
    """The server noticed every client that went away (at the latest when its next ping fails)."""
    deadline = time.monotonic() + within_s
    while _metric("openedr_push_streams") != 0:
        assert time.monotonic() < deadline, "a closed client still holds a push stream"
        time.sleep(0.05)


@contextmanager
def _stream(client: httpx.Client, device: dict[str, Any]) -> Iterator[Sse]:
    with client.stream("GET", f"/devices/{device['device_id']}/push", headers=_bearer(device)) as r:
        assert r.status_code == 200, r.read()
        yield Sse(r)


def _device(srv: SimpleNamespace, tenant: uuid.UUID | None = None, **extra: Any) -> dict[str, Any]:
    return _enroll(srv.client, make_enrollment_token(tenant or make_tenant()), **extra)


def _metric(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


# ----------------------------------------------------------------------------- pure functions


def test_events_are_the_contract_bytes_and_stay_under_4_kib():
    assert push.PING == b"event: ping\ndata:\n\n"
    assert push.WAKE_EVENTS["commands"] == b'event: wake\ndata: {"what":"commands"}\n\n'
    assert push.WAKE_EVENTS["policy"] == b'event: wake\ndata: {"what":"policy"}\n\n'
    with pytest.raises(ValueError):
        push.sse_event("wake", "x" * push.MAX_EVENT_BYTES)


def test_notify_payloads_are_parsed_strictly():
    device = uuid.uuid4()
    assert push.parse_notify(f"{device}:commands") == (device, "commands")
    hostile = [
        "",
        "commands",
        f"{device}",
        f"{device}:",
        f"{str(device).upper()}:commands",  # another spelling of the id
        f"{device.hex}:commands",
        f"{device}:{'a' * 200}",  # longer than any payload of ours
        f"{device}:comm\nands",
        f"{device}:comm\x00ands",
        f"{device}:cömmands",
        "not-a-uuid:commands",
        f":{device}",
    ]
    for payload in hostile:
        assert push.parse_notify(payload) is None, payload
    stream = push.Stream(device_id=device, session_id=uuid.uuid4(), opened_us=1_793_030_400_000_000)
    assert stream.newer_than(f"{stream.opened_us - 1}.{uuid.uuid4().hex}") is True
    assert stream.newer_than(f"{stream.opened_us + 1}.{uuid.uuid4().hex}") is False
    for not_a_token in (stream.token, "x", "1", ".a", "a.b", f"{'9' * 21}.a", "-1.a"):
        assert stream.newer_than(not_a_token) is None, not_a_token


# ----------------------------------------------------------------------------- the stream


def test_stream_is_authenticated_like_every_device_route(server):
    tenant = make_tenant()
    device = _device(server, tenant)
    other = _device(server, tenant)
    did = device["device_id"]
    assert _get_push(server.client, did).status_code == 401
    assert _get_push(server.client, did, _bearer(other)).status_code == 401
    assert _get_push(server.client, did.upper(), _bearer(device)).status_code == 401
    lost = {"Authorization": "Bearer oas_credential-of-a-device-this-platform-never-had"}
    r = _get_push(server.client, str(uuid.uuid4()), lost)
    assert r.status_code == 401 and "code" not in r.json()  # a stranger learns nothing about a device id
    with server.client.stream("GET", f"/devices/{did}/push", headers=_bearer(device)) as r:
        assert r.status_code == 200
        assert r.headers["content-type"] == "text/event-stream"
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["x-accel-buffering"] == "no"
        sse = Sse(r)
        assert sse.next() == ("ping", "")  # at once: nginx forwards the headers, the agent's timer starts
        started = time.monotonic()
        assert sse.next() == ("ping", "")  # then every push_ping_interval_s
        assert time.monotonic() - started < 2


def test_signer_notify_wakes_the_device_stream(server):
    tenant = make_tenant()
    device = _device(server, tenant)
    other = _device(server, tenant)
    did = device["device_id"]
    invalid = _metric("openedr_device_wake_total", what="unknown", result="invalid")
    no_stream = _metric("openedr_device_wake_total", what="commands", result="no_stream")
    delivered = _metric("openedr_device_wake_total", what="commands", result="delivered")
    with _stream(server.client, device) as sse:
        assert sse.next() == ("ping", "")
        for junk in ("", f"{did}:", f"{did}:reboot", f"{did.upper()}:commands", f"{did}:" + "x" * 300):
            _signer_notify(server.owner, junk)
        _signer_notify(server.owner, f"{other['device_id']}:commands")  # another device: not this stream
        _signer_notify(server.owner, f"{did}:commands")
        assert sse.until("wake") == ("wake", '{"what":"commands"}')
        _signer_notify(server.owner, f"{did}:policy")
        assert sse.until("wake") == ("wake", '{"what":"policy"}')
    assert _metric("openedr_device_wake_total", what="unknown", result="invalid") == invalid + 5
    assert _metric("openedr_device_wake_total", what="commands", result="no_stream") == no_stream + 1
    assert _metric("openedr_device_wake_total", what="commands", result="delivered") == delivered + 1


def test_commands_signed_before_the_stream_opened_wake_it_at_once(api, server):
    tenant = make_tenant()
    _, responder = make_user(tenant, "responder")
    device = _device(server, tenant)
    did = device["device_id"]
    r = api.post(
        f"/api/devices/{did}/actions",
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "IR-9"},
        headers=auth(login(api, responder)),
    )
    assert r.status_code == 201, r.text
    action_id = r.json()["id"]
    with server.owner.connect() as conn:  # what the signer writes (the envelope itself is not checked here)
        conn.execute(
            text("UPDATE action SET envelope = '{\"v\": 1}'::jsonb, envelope_signed_at = now() WHERE id = :id"),
            {"id": action_id},
        )
    count = _metric("openedr_action_delivery_seconds_count", app="ISOLATION")
    with _stream(server.client, device) as sse:
        assert sse.next() == ("ping", "")
        assert sse.next() == ("wake", '{"what":"commands"}')
        # The wake only says "poll now": the command itself comes from the signed poll.
        polled = server.client.get(f"/devices/{did}/commands/applications/ISOLATION", headers=_bearer(device))
        assert polled.status_code == 200 and [c["id"] for c in polled.json()["commands"]] == [action_id]
    assert _metric("openedr_action_delivery_seconds_count", app="ISOLATION") == count + 1
    # A re-delivery (the agent polls again before it acks) is not a new delivery latency.
    again = server.client.get(f"/devices/{did}/commands/applications/ISOLATION", headers=_bearer(device))
    assert [c["id"] for c in again.json()["commands"]] == [action_id]
    assert _metric("openedr_action_delivery_seconds_count", app="ISOLATION") == count + 1


def test_a_reconnected_listen_wakes_every_stream_of_the_worker(server, monkeypatch):
    """Review item 11: a wake notified while the worker's LISTEN connection was down reached nobody. When the
    connection is back, every stream of the worker gets wake commands and wake policy (the agent's signed poll
    and policy sync answer 304/Same when nothing changed)."""
    monkeypatch.setattr(push, "RESYNC_SPREAD_S", 0)
    tenant = make_tenant()
    devices = [_device(server, tenant) for _ in range(2)]
    resynced = _metric("openedr_device_wake_total", what="commands", result="resync")
    clients = [httpx.Client(base_url=server.client.base_url, timeout=READ_TIMEOUT_S) for _ in devices]
    try:
        with _stream(clients[0], devices[0]) as s0, _stream(clients[1], devices[1]) as s1:
            for sse in (s0, s1):
                assert sse.next() == ("ping", "")
            with server.owner.connect() as conn:  # the LISTEN connection drops (failover, network, restart)
                killed = conn.execute(
                    text(
                        "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity"
                        " WHERE datname = current_database() AND application_name = 'openedr-gateway-push'"
                    )
                ).scalar_one()
            assert killed == 1
            for sse in (s0, s1):
                kinds = {sse.until("wake")[1], sse.until("wake")[1]}
                assert kinds == {'{"what":"commands"}', '{"what":"policy"}'}
        assert _metric("openedr_device_wake_total", what="commands", result="resync") == resynced + 2
    finally:
        for c in clients:
            c.close()


def test_one_stream_per_device_the_new_one_closes_the_old(server):
    device = _device(server)
    with _stream(server.client, device) as first:
        assert first.next() == ("ping", "")
        with _stream(server.client, device) as second:
            assert second.next() == ("ping", "")
            assert first.ends()
            _signer_notify(server.owner, f"{device['device_id']}:commands")
            assert second.until("wake") == ("wake", '{"what":"commands"}')
            did = device["device_id"]
            # A late notification of an OLDER stream (opened elsewhere before this one) changes nothing,
            # nor does junk on the internal channel.
            for stale in (f"{did}:1.{uuid.uuid4().hex}", f"{did}:x.y", f"{did}:{'9' * 30}.z"):
                _signer_notify(server.owner, stale, channel=push.STREAM_CHANNEL)
            _signer_notify(server.owner, f"{did}:policy")
            assert second.until("wake") == ("wake", '{"what":"policy"}')
            # The device opened a newer stream on another gateway worker: this one closes.
            newer = f"{did}:{int((time.time() + 1000) * 1_000_000)}.{uuid.uuid4().hex}"
            _signer_notify(server.owner, newer, channel=push.STREAM_CHANNEL)
            assert second.ends()


def _presence(device: dict[str, Any]) -> Any:
    with session_scope() as db:
        row = db.get(DevicePresence, uuid.UUID(device["device_id"]))
        db.expunge(row)
        return row


def test_the_database_clock_and_row_decide_the_current_stream(server):
    """Review item 9: the stream's opening time is PostgreSQL's clock_timestamp() and device_presence.stream_id
    names the device's current stream, so no gateway host clock orders streams; a replacement whose NOTIFY
    a worker missed still closes that worker's stream at its next sweep; a stream that ends leaves the row."""
    device = _device(server)
    did = device["device_id"]
    with _stream(server.client, device) as sse:
        assert sse.next() == ("ping", "")
        row = _presence(device)
        with server.owner.connect() as conn:
            db_now = conn.execute(text("SELECT clock_timestamp()")).scalar_one()
        opened_us, _, stream_id = row.stream_id.partition(".")
        assert len(stream_id) == 32 and abs((db_now - row.stream_opened_at).total_seconds()) < 5
        assert int(opened_us) == push._micros(row.stream_opened_at)
        assert row.stream_seen_at is not None and row.stream_replacements == 0
        # Another worker claimed a newer stream, but its notification never reached this worker (LISTEN was
        # down): the row says so, and the sweep closes this stream as replaced.
        newer = f"{int(opened_us) + 1}.{uuid.uuid4().hex}"
        with server.owner.connect() as conn:
            conn.execute(text("UPDATE device_presence SET stream_id = :s WHERE device_id = :d"), {"s": newer, "d": did})
        assert sse.ends()
    assert _presence(device).stream_id == newer  # a replaced stream never clears its successor
    with _stream(server.client, device) as sse:
        assert sse.next() == ("ping", "")
        current = _presence(device).stream_id
        assert current != newer
    _wait_no_stream()
    deadline = time.monotonic() + 5
    while _presence(device).stream_id is not None:  # released when the client went away
        assert time.monotonic() < deadline, "the closed stream is still the device's current one"
        time.sleep(0.05)


def test_a_stream_is_replaced_only_when_old_enough_and_within_the_budget(server, monkeypatch):
    """Review item 9: two machines sharing one credential (a clone with the agent's credentials) must not take
    the stream from each other in a loop. A new stream replaces the open one only when it is at least
    push_replace_min_age_s old, and at most push.REPLACE_MAX times per push.REPLACE_WINDOW_S; otherwise 503 +
    Retry-After (the agent keeps polling) and the open stream stays."""
    device = _device(server)
    did = device["device_id"]
    monkeypatch.setattr(get_settings(), "push_replace_min_age_s", 60)
    with _stream(server.client, device) as first:
        assert first.next() == ("ping", "")
        r = _get_push(server.client, did, _bearer(device))
        assert r.status_code == 503 and r.json()["error"]["code"] == "push_unavailable"
        assert 50 <= int(r.headers["retry-after"]) <= 60
        assert first.next() == ("ping", "")  # the open stream is untouched
        assert _presence(device).stream_replacements == 0
        # Old enough (the agent's reconnect comes 120-240 s after a drop): replaced, and counted.
        with server.owner.connect() as conn:
            conn.execute(
                text("UPDATE device_presence SET stream_opened_at = now() - interval '2 minutes' WHERE device_id = :d"),
                {"d": did},
            )
        monkeypatch.setattr(get_settings(), "push_replace_min_age_s", 0)
        with ExitStack() as opened:
            previous = first
            for n in range(1, push.REPLACE_MAX + 1):  # each one replaces the stream still open before it
                nth = opened.enter_context(_stream(server.client, device))
                assert nth.next() == ("ping", "")
                assert previous.ends()
                assert _presence(device).stream_replacements == n
                previous = nth
            # The budget is spent: the next replacement is refused and the open stream stays.
            r = _get_push(server.client, did, _bearer(device))
            assert r.status_code == 503 and int(r.headers["retry-after"]) > 500
            assert previous.next() == ("ping", "")
    _wait_no_stream()
    # Until the window passes, only an opening without an open stream works (not a replacement).
    with _stream(server.client, device) as holder:
        assert holder.next() == ("ping", "")
        assert _get_push(server.client, did, _bearer(device)).status_code == 503
        # The window passes: replacements are allowed again.
        with server.owner.connect() as conn:
            conn.execute(
                text(
                    "UPDATE device_presence SET stream_replacements_since = now() - interval '11 minutes'"
                    " WHERE device_id = :d"
                ),
                {"d": did},
            )
        with _stream(server.client, device) as fresh:
            assert fresh.next() == ("ping", "")
            assert _presence(device).stream_replacements == 1
            assert holder.ends()


def test_worker_ceiling_answers_503_with_retry_after(server, monkeypatch):
    monkeypatch.setattr(get_settings(), "push_max_streams_per_worker", 1)
    tenant = make_tenant()
    first, second = _device(server, tenant), _device(server, tenant)
    with _stream(server.client, first) as sse:
        assert sse.next() == ("ping", "")
        r = _get_push(server.client, second["device_id"], _bearer(second))
        assert r.status_code == 503 and r.headers["retry-after"] == "120"
        assert r.json()["error"]["code"] == "push_unavailable"
        with _stream(server.client, first) as again:  # the same device replaces its stream: always fits
            assert again.next() == ("ping", "")
    # The client went away: its slot is free again (detected at the latest by the next ping).
    _wait_no_stream()
    assert _get_push(server.client, second["device_id"], _bearer(second)).status_code == 200


def test_tenant_quota_counts_every_worker_and_answers_503_with_retry_after(server, monkeypatch):
    """Review item 2: at most push_max_streams_per_tenant open streams per tenant, counted in device_presence
    (so over every gateway worker and replica); the next device gets 503 + Retry-After: 120, a device that
    replaces its own stream always fits, another tenant is not affected, and a closed stream frees its slot."""
    monkeypatch.setattr(get_settings(), "push_max_streams_per_tenant", 2)
    tenant, other_tenant = make_tenant(), make_tenant()
    a, b, c = (_device(server, tenant) for _ in range(3))
    foreign = _device(server, other_tenant)
    # A stream held by another worker or replica of this tenant: only its device_presence row says so.
    set_presence(
        c["device_id"], stream_id=f"{int(time.time() * 1_000_000)}.{uuid.uuid4().hex}", stream_seen_at=utc_now()
    )
    with _stream(server.client, a) as sa:
        assert sa.next() == ("ping", "")
        r = _get_push(server.client, b["device_id"], _bearer(b))
        assert r.status_code == 503 and r.headers["retry-after"] == "120"
        assert r.json()["error"]["code"] == "push_unavailable"
        with _stream(server.client, a) as again:  # a replacement does not add a stream: always fits
            assert again.next() == ("ping", "")
            assert sa.ends()
        with _stream(server.client, foreign) as sf:  # another tenant has its own quota
            assert sf.next() == ("ping", "")
        # The remote stream went stale (its worker died): it no longer counts once out of the presence window.
        set_presence(c["device_id"], stream_seen_at=utc_now() - timedelta(minutes=10))
        with _stream(server.client, b) as sb:
            assert sb.next() == ("ping", "")


def test_the_default_ceilings_fit_the_nginx_budget():
    """Review item 2: with the defaults, every push stream of the stack (two nginx connections each) takes at
    most 40 % of ONE nginx worker's worker_connections, and nginx's descriptors cover its connections."""
    import re
    from pathlib import Path

    conf = (Path(__file__).resolve().parents[2] / "deploy/nginx/nginx.conf").read_text()
    compose = (Path(__file__).resolve().parents[2] / "deploy/docker-compose.yml").read_text()
    connections = int(re.search(r"worker_connections (\d+);", conf).group(1))
    nofile = int(re.search(r"worker_rlimit_nofile (\d+);", conf).group(1))
    per_address = int(re.search(r"limit_conn push_conn (\d+);", conf).group(1))
    workers = int(re.search(r"--workers\", \"\$\{OPENEDR_GATEWAY_WORKERS:-(\d+)\}", compose).group(1))
    s = push.get_settings()
    fields = type(s).model_fields
    per_worker = fields["push_max_streams_per_worker"].default
    per_tenant = fields["push_max_streams_per_tenant"].default
    total = min(per_worker * workers, per_tenant)
    assert 2 * total <= 0.4 * connections, (total, connections)
    assert per_tenant <= per_worker * workers  # a single-tenant stack is bounded even with replicas
    assert nofile >= 2 * connections
    assert per_address <= total
    assert "error_page 503 = @push_full;" in conf and "add_header Retry-After 120 always;" in conf


def test_superseded_device_gets_410_and_its_open_stream_closes(server, monkeypatch):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    old = _enroll(server.client, token, machine_id="21" * 32)
    with _stream(server.client, old) as sse:
        assert sse.next() == ("ping", "")
        # The old record goes quiet past the presence window (2 s here), its stream still registered: the
        # host enrolled again (reinstall), so the old record is superseded.
        monkeypatch.setattr(get_settings(), "agent_status_interval_s", 1)
        time.sleep(2.5)
        _enroll(server.client, token, machine_id="21" * 32)
        assert sse.ends()  # the sweep closes it: the agent reconnects and gets the 410
    r = _get_push(server.client, old["device_id"], _bearer(old))
    assert r.status_code == 410 and r.json()["code"] == "device_superseded"
    assert r.headers["retry-after"] == "86400"


def test_open_stream_keeps_the_device_present(api, server):
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    tok = login(api, viewer)
    device = _device(server, tenant)
    did = uuid.UUID(device["device_id"])
    assert api.get(f"/api/devices/{did}", headers=auth(tok)).json()["presence_reason"] == "never_polled"
    stale = utc_now() - timedelta(minutes=10)
    with _stream(server.client, device) as sse:
        assert sse.next() == ("ping", "")
        view = api.get(f"/api/devices/{did}", headers=auth(tok)).json()
        assert view["present"] is True and view["last_command_poll_at"]  # opening the stream counts
        with session_scope() as db:
            row = db.get(DevicePresence, did)
            assert row is not None and row.stream_seen_at is not None and row.polled_at is None
            db.execute(update(DevicePresence).where(DevicePresence.device_id == did).values(stream_seen_at=stale))
        # Not asserted "absent" in between: the 0.3 s sweep may already have refreshed it (the API side of a
        # stale row is in test_device_lifecycle.py).
        deadline = time.monotonic() + 5
        while api.get(f"/api/devices/{did}", headers=auth(tok)).json()["present"] is False:
            assert time.monotonic() < deadline, "the sweep did not refresh the presence of an open stream"
            sse.next()
    _wait_no_stream()
    with session_scope() as db:
        db.execute(update(DevicePresence).where(DevicePresence.device_id == did).values(stream_seen_at=stale))
        before = db.get(Device, did).updated_at
    time.sleep(1.0)  # several sweeps: no stream, no refresh
    with session_scope() as db:
        assert to_utc(db.get(DevicePresence, did).stream_seen_at) < utc_now() - timedelta(minutes=9)
        assert db.get(Device, did).updated_at == before  # the sweep never writes the device row


def test_bearer_rotation_keeps_the_stream_revocation_closes_it(server):
    device = _device(server)
    did = uuid.UUID(device["device_id"])
    with _stream(server.client, device) as sse:
        assert sse.next() == ("ping", "")
        r = server.client.post(f"/devices/{did}/session", json={}, headers=_bearer(device))
        assert r.status_code == 200  # the agent refreshed its bearer (hourly): the stream's session is rotated
        assert not sse.ends(within_s=1.5)  # several sweeps later it still gets its pings
        with session_scope() as db:  # every credential of the device revoked
            db.execute(
                update(DeviceSession)
                .where(DeviceSession.device_id == did, DeviceSession.revoked_at.is_(None))
                .values(revoked_at=utc_now(), revoke_reason="revoked_by_operator")
            )
        assert sse.ends()


def test_waiting_streams_hold_no_database_connection_and_no_thread(server, monkeypatch):
    monkeypatch.setattr(get_settings(), "push_sweep_interval_s", 300)
    tenant = make_tenant()
    devices = [_device(server, tenant) for _ in range(5)]
    for device in devices:  # warm the threadpool
        assert server.client.get(f"/devices/{device['device_id']}/policy", headers=_bearer(device)).status_code == 200
    threads = threading.active_count()
    clients = [httpx.Client(base_url=server.client.base_url, timeout=READ_TIMEOUT_S) for _ in devices]
    try:
        with (
            _stream(clients[0], devices[0]) as s0,
            _stream(clients[1], devices[1]) as s1,
            _stream(clients[2], devices[2]) as s2,
            _stream(clients[3], devices[3]) as s3,
            _stream(clients[4], devices[4]) as s4,
        ):
            for sse in (s0, s1, s2, s3, s4):
                assert sse.next() == ("ping", "")
                assert sse.next() == ("ping", "")  # waited a full interval
            assert get_engine().pool.checkedout() == 0
            assert threading.active_count() <= threads + 2  # threadpool workers, not one per stream
            assert _metric("openedr_push_streams") == 5
    finally:
        for c in clients:
            c.close()


def test_shutdown_closes_open_streams_after_the_grace_period(monkeypatch):
    """deploy/docker-compose.yml runs the gateway with --timeout-graceful-shutdown: an open stream must not
    hold a stop or a restart until Docker's SIGKILL."""
    monkeypatch.setattr(get_settings(), "push_ping_interval_s", 0.3)
    with _serve(timeout_graceful_shutdown=1) as srv:
        device = _device(srv)
        with _stream(srv.client, device) as sse:
            assert sse.next() == ("ping", "")
            stopping = time.monotonic()
            srv.server.should_exit = True
            assert sse.ends(within_s=5)
            srv.thread.join(10)
            assert not srv.thread.is_alive() and time.monotonic() - stopping < 5
    assert _metric("openedr_push_streams") == 0


def test_push_can_be_turned_off(server, monkeypatch):
    monkeypatch.setattr(get_settings(), "push_enabled", False)
    device = _device(server)
    r = _get_push(server.client, device["device_id"], _bearer(device))
    assert r.status_code == 404  # the agent stops trying for 6 h and keeps polling
