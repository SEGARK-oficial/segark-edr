"""Live Response: terminal sessions (API + relay), the response-actions helpers and the site files.

The relay is exercised through its real WebSocket endpoints with the agent's framing (crate 05
ws.rs: text auth/auth_ack, binary 0x00 stdin, 0x01 stdout, 0x02 resize). e2e/scenario.py runs the
same flow against the REAL agent's reverse_terminal.
"""

import base64
import io
import json
import struct
import tarfile
import time
import uuid
from datetime import timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from starlette.websockets import WebSocketDisconnect

from openedr import quarantine, sitebundle, terminal
from openedr.db import session_scope
from openedr.models import Action, AuditEvent, Device, TerminalSession, TerminalTranscript, User
from openedr.relay import app as relay_module
from openedr.relay import store
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import (
    auth,
    enroll,
    feed_request,
    login,
    make_enrollment_token,
    make_tenant,
    make_user,
    set_presence,
)

GATEWAY = "https://edr.example.com:9080"
PINS = ["a" * 64, "b" * 64]
AGENT_H = {"x-openedr-relay-side": "agent", "x-openedr-service": "relay"}
OP_H = {"x-openedr-relay-side": "operator", "x-openedr-service": "relay"}


@pytest.fixture
def lr(monkeypatch):
    """Live Response configured: a fresh ES256 pair and the gateway address."""
    private, public = terminal.generate_keypair()
    monkeypatch.setenv("OPENEDR_TERMINAL_JWT_KEY", private)
    monkeypatch.setenv("OPENEDR_TERMINAL_JWT_PUBLIC_KEY", public)
    monkeypatch.setenv("OPENEDR_PUBLIC_GATEWAY_URL", GATEWAY)
    get_settings.cache_clear()
    yield {"private": terminal.load_private_key(private), "public": terminal.load_public_key(public)}
    get_settings.cache_clear()


def _mfa(user_id: uuid.UUID) -> None:
    with session_scope() as db:
        db.get(User, user_id).mfa_enabled_at = utc_now()


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    users = {}
    for name, role in (
        ("responder", "responder"),
        ("responder2", "responder"),
        ("nomfa", "responder"),
        ("admin", "admin"),
        ("analyst", "analyst"),
        ("viewer", "viewer"),
    ):
        uid, username = make_user(tenant, role)
        users[name] = {"id": uid, "username": username, "token": login(api, username)}
        if name != "nomfa":
            _mfa(uid)  # after the login: these accounts "have" a second factor from now on
    device = enroll(gw, make_enrollment_token(tenant), hostname="lr-host-01")
    # Contract §10.3: Live Response needs an agent that is fetching its commands.
    polled = gw.get(
        f"/devices/{device['device_id']}/commands/applications/LiveTerminal",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert polled.status_code == 200
    other = make_tenant()
    oid, oname = make_user(other, "responder")
    outsider = {"id": oid, "token": login(api, oname)}
    _mfa(oid)
    other_device = enroll(gw, make_enrollment_token(other), hostname="other-host")
    return {
        "tenant": tenant,
        "u": users,
        "device": device,
        "device_id": device["device_id"],
        "outsider": outsider,
        "other_device_id": other_device["device_id"],
    }


def _tok(org, name):
    return auth(org["u"][name]["token"])


def _create(api, org, who="responder", purpose="triage of alert 42 on the web tier", device=None):
    return api.post(
        f"/api/devices/{device or org['device_id']}/terminal-sessions",
        json={"purpose": purpose},
        headers=_tok(org, who),
    )


def _agent_token(session_id: str) -> str:
    with session_scope() as db:
        s = db.get(TerminalSession, uuid.UUID(session_id))
        return db.get(Action, s.action_id).payload["token"]


def _audit(target_id: str) -> list[str]:
    with session_scope() as db:
        return list(
            db.execute(select(AuditEvent.action).where(AuditEvent.target_id == target_id).order_by(AuditEvent.id))
            .scalars()
            .all()
        )


def _session(sid: str) -> TerminalSession:
    with session_scope() as db:
        return db.get(TerminalSession, uuid.UUID(sid))


def _transcript(sid: str) -> list[tuple[str, bytes]]:
    with session_scope() as db:
        rows = db.execute(
            select(TerminalTranscript.direction, TerminalTranscript.data)
            .where(TerminalTranscript.session_id == uuid.UUID(sid))
            .order_by(TerminalTranscript.id)
        ).all()
        return [(d, bytes(b)) for d, b in rows]


# --------------------------------------------------------------------------------- keys and tokens


def test_tokens_bind_the_session_audience_and_lifetime(lr):
    sid = uuid.uuid4()
    now = utc_now()
    token = terminal.issue_agent_token(lr["private"], sid, "ana@acme", now, 300)
    header = jwt.get_unverified_header(token)
    assert header == {"alg": "ES256", "typ": "JWT"}
    assert len(base64.urlsafe_b64decode(token.split(".")[2] + "==")) == 64  # JWS r||s, what ring expects
    claims = terminal.verify_agent_token(lr["public"], token, str(sid))
    assert claims["jti"] == str(sid) and claims["sub"] == "ana@acme" and claims["exp"] - claims["iat"] == 300
    with pytest.raises(terminal.TokenError):
        terminal.verify_agent_token(lr["public"], token, str(uuid.uuid4()))  # another session
    with pytest.raises(ValueError):
        terminal.issue_agent_token(lr["private"], sid, "x", now, 301)  # the agent refuses > 300 s
    old = terminal.issue_agent_token(lr["private"], sid, "x", now - timedelta(seconds=400), 300)
    with pytest.raises(terminal.TokenError):
        terminal.verify_agent_token(lr["public"], old, str(sid))
    other_private, _ = terminal.generate_keypair()
    forged = terminal.issue_agent_token(terminal.load_private_key(other_private), sid, "x", now, 300)
    with pytest.raises(terminal.TokenError):
        terminal.verify_agent_token(lr["public"], forged, str(sid))
    # the two kinds are not interchangeable (aud)
    ticket = terminal.issue_operator_ticket(lr["private"], sid, uuid.uuid4(), now, 60)
    with pytest.raises(terminal.TokenError):
        terminal.verify_agent_token(lr["public"], ticket, str(sid))
    with pytest.raises(terminal.TokenError):
        terminal.verify_operator_ticket(lr["public"], token, str(sid))
    expired = terminal.issue_operator_ticket(lr["private"], sid, uuid.uuid4(), now - timedelta(seconds=120), 60)
    with pytest.raises(terminal.TokenError, match="ticket_expired"):
        terminal.verify_operator_ticket(lr["public"], expired, str(sid))
    assert terminal.agent_relay_url(GATEWAY, sid) == f"wss://edr.example.com:9080/terminal/agent/{sid}"
    pem = terminal.public_key_pem(lr["public"])
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----") and b"PRIVATE" not in pem


def test_settings_refuse_a_malformed_key_without_echoing_it(monkeypatch):
    from pydantic import ValidationError

    from openedr.settings import Settings

    monkeypatch.setenv("OPENEDR_TERMINAL_JWT_KEY", "not-a-key-secret-material")
    with pytest.raises(ValidationError) as err:
        Settings()
    assert "not-a-key-secret-material" not in str(err.value)
    rsa_like = base64.urlsafe_b64encode(b"\x30\x03\x02\x01\x00").decode()
    monkeypatch.setenv("OPENEDR_TERMINAL_JWT_KEY", rsa_like)
    with pytest.raises(ValidationError):
        Settings()


# ------------------------------------------------------------------------------------- the API


def test_status_says_why_live_response_is_unavailable(api, org, lr, monkeypatch):
    st = api.get("/api/live-response/status", headers=_tok(org, "responder")).json()
    assert st["can_start"] is True and st["unavailable_reason"] is None and st["max_session_s"] == 3600
    assert api.get("/api/live-response/status", headers=_tok(org, "nomfa")).json()["unavailable_reason"] == (
        "mfa_required"
    )
    assert api.get("/api/live-response/status", headers=_tok(org, "analyst")).json()["unavailable_reason"] == "role"
    monkeypatch.delenv("OPENEDR_TERMINAL_JWT_KEY")
    get_settings.cache_clear()
    st = api.get("/api/live-response/status", headers=_tok(org, "responder")).json()
    assert st["configured"] is False and st["unavailable_reason"] == "not_configured"
    assert _create(api, org).status_code == 503


def test_create_session_rbac_mfa_purpose_and_device_checks(api, org, lr):
    assert _create(api, org, "viewer").status_code == 403
    assert _create(api, org, "analyst").status_code == 403
    r = _create(api, org, "nomfa")
    assert r.status_code == 403 and r.json()["error"]["code"] == "mfa_required"
    assert _create(api, org, purpose="short").status_code == 400
    assert _create(api, org, purpose="        x       ").status_code == 400
    assert _create(api, org, purpose="bad \x07 bell character").status_code == 400
    # another tenant's device does not exist for this tenant, and vice versa
    assert _create(api, org, device=org["other_device_id"]).status_code == 404
    r = api.post(
        f"/api/devices/{org['device_id']}/terminal-sessions",
        json={"purpose": "cross-tenant attempt"},
        headers=auth(org["outsider"]["token"]),
    )
    assert r.status_code == 404
    # offline and inactive devices. Contract §10.3: "present" is the command poll (or the push stream)
    # within 300 s, not the 2250 s presence of the status reports.
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(org["device_id"])).values(last_seen_at=utc_now()))
    set_presence(org["device_id"], polled_at=utc_now() - timedelta(seconds=301), stream_seen_at=None)
    r = _create(api, org)
    assert r.status_code == 409 and r.json()["error"]["code"] == "device_offline"
    assert "offline" in r.json()["error"]["message"]
    device_view = api.get(f"/api/devices/{org['device_id']}", headers=_tok(org, "responder")).json()
    assert device_view["present"] is False and device_view["presence_reason"] == "offline"
    set_presence(org["device_id"], polled_at=utc_now())
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(org["device_id"]))
            .values(last_seen_at=utc_now(), state="blocked")
        )
    assert _create(api, org).json()["error"]["code"] == "invalid_state"


def test_create_session_queues_the_agents_exact_live_terminal_action(api, org, lr):
    r = _create(api, org)
    assert r.status_code == 201, r.text
    body = r.json()
    s = body["session"]
    sid = s["id"]
    assert s["state"] == "pending" and s["device_hostname"] == "lr-host-01" and s["can_end"] is True
    assert s["operator_username"] == org["u"]["responder"]["username"] and s["can_download_transcript"] is True
    assert body["ws_url"] == f"/terminal/ws/{sid}"
    claims = terminal.verify_operator_ticket(lr["public"], body["ticket"], sid)
    assert claims["sub"] == str(org["u"]["responder"]["id"])
    with session_scope() as db:
        row = db.get(TerminalSession, uuid.UUID(sid))
        action = db.get(Action, row.action_id)
        assert (action.app_id, action.kind, action.state) == ("LiveTerminal", "LiveTerminal", "queued")
        assert set(action.payload) == {"relayUrl", "token", "operator", "maxSessionSecs"}
        assert action.payload["relayUrl"] == f"wss://edr.example.com:9080/terminal/agent/{sid}"
        assert action.payload["operator"] == org["u"]["responder"]["username"]
        assert action.payload["maxSessionSecs"] == 3600
        assert action.reason.startswith("Live Response: triage of alert 42")
        assert (action.expires_at - action.created_at).total_seconds() <= 300
        assert row.jwt_jti == sid
        token = action.payload["token"]
    agent_claims = terminal.verify_agent_token(lr["public"], token, sid)
    assert agent_claims["exp"] - agent_claims["iat"] <= 300
    # the session credential never comes back through the API
    seen = api.get(f"/api/actions/{s['action_id']}", headers=_tok(org, "admin")).json()
    assert seen["payload"]["token"] == "[redacted]" and token not in json.dumps(seen)
    listed = api.get("/api/actions", params={"device_id": org["device_id"]}, headers=_tok(org, "admin")).json()
    assert token not in json.dumps(listed)
    # audited with the purpose, both as a session and as an action
    assert _audit(sid) == ["terminal.session.create"]
    assert _audit(s["action_id"]) == ["action.create"]
    with session_scope() as db:
        ev = db.execute(select(AuditEvent).where(AuditEvent.target_id == sid)).scalar_one()
        assert ev.detail["purpose"] == "triage of alert 42 on the web tier" and ev.actor_id == str(
            org["u"]["responder"]["id"]
        )
    # the agent runs at most two sessions (agentd terminal.max_concurrent)
    assert _create(api, org).status_code == 201
    r = _create(api, org)
    assert r.status_code == 409 and r.json()["error"]["code"] == "too_many_sessions"


def test_live_terminal_cannot_be_queued_through_the_generic_action_endpoint(api, org, lr):
    r = api.post(
        f"/api/devices/{org['device_id']}/actions",
        json={
            "app_id": "LiveTerminal",
            "kind": "LiveTerminal",
            "payload": {"relayUrl": "wss://evil.example/x", "token": "a.b.c"},
            "reason": "bypass the session API",
        },
        headers=_tok(org, "admin"),
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "use_terminal_sessions"


def test_sessions_are_tenant_scoped_and_end_is_owner_or_admin(api, org, lr):
    sid = _create(api, org).json()["session"]["id"]
    out = auth(org["outsider"]["token"])
    assert api.get(f"/api/terminal-sessions/{sid}", headers=out).status_code == 404
    assert api.get("/api/terminal-sessions", headers=out).json()["items"] == []
    assert api.get(f"/api/devices/{org['device_id']}/terminal-sessions", headers=out).status_code == 404
    assert api.post(f"/api/terminal-sessions/{sid}/end", headers=out).status_code == 404
    assert api.get(f"/api/terminal-sessions/{sid}/transcript", headers=out).status_code == 404
    assert api.get(f"/api/terminal-sessions/{sid}", headers=_tok(org, "analyst")).status_code == 403
    # another responder sees it but can neither end it, read its transcript nor get a ticket
    peer = _tok(org, "responder2")
    view = api.get(f"/api/terminal-sessions/{sid}", headers=peer).json()
    assert view["can_end"] is False and view["can_download_transcript"] is False
    assert [i["id"] for i in api.get("/api/terminal-sessions", headers=peer).json()["items"]] == [sid]
    dev_list = api.get(f"/api/devices/{org['device_id']}/terminal-sessions", headers=peer).json()
    assert dev_list["total"] == 1 and dev_list["items"][0]["purpose"] == "triage of alert 42 on the web tier"
    assert api.post(f"/api/terminal-sessions/{sid}/end", headers=peer).status_code == 403
    assert api.get(f"/api/terminal-sessions/{sid}/transcript", headers=peer).status_code == 403
    assert api.post(f"/api/terminal-sessions/{sid}/ticket", headers=peer).status_code == 403
    # the operator gets a new ticket while not connected
    r = api.post(f"/api/terminal-sessions/{sid}/ticket", headers=_tok(org, "responder"))
    assert r.status_code == 200 and terminal.verify_operator_ticket(lr["public"], r.json()["ticket"], sid)
    assert api.get("/api/terminal-sessions", params={"state": "bogus"}, headers=peer).status_code == 400
    # an administrator ends it: the undelivered LiveTerminal action is cancelled (never reaches the agent)
    ended = api.post(f"/api/terminal-sessions/{sid}/end", headers=_tok(org, "admin"))
    assert ended.status_code == 200
    assert ended.json()["state"] == "closed" and ended.json()["close_reason"] == "ended_by_admin"
    assert ended.json()["action_state"] == "cancelled"
    assert _audit(sid)[-1] == "terminal.session.end"
    again = api.post(f"/api/terminal-sessions/{sid}/end", headers=_tok(org, "responder"))
    assert again.status_code == 200 and again.json()["close_reason"] == "ended_by_admin"  # idempotent
    r = api.post(f"/api/terminal-sessions/{sid}/ticket", headers=_tok(org, "responder"))
    assert r.status_code == 409 and r.json()["error"]["code"] == "session_closed"


def test_ending_a_started_session_sends_the_agent_a_cancel(api, org, lr):
    s = _create(api, org).json()["session"]
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(s["action_id"])).values(state="succeeded"))
    ended = api.post(f"/api/terminal-sessions/{s['id']}/end", headers=_tok(org, "responder")).json()
    assert ended["close_reason"] == "ended_by_operator"
    with session_scope() as db:
        cancels = (
            db.execute(select(Action).where(Action.kind == "Cancel", Action.device_id == uuid.UUID(org["device_id"])))
            .scalars()
            .all()
        )
        assert len(cancels) == 1
        c = cancels[0]
        assert (c.app_id, c.state, c.payload) == ("CORE", "queued", {"actionId": s["action_id"]})
        assert c.requested_by == org["u"]["responder"]["id"]
        ev = db.execute(
            select(AuditEvent).where(AuditEvent.target_id == s["id"], AuditEvent.action == "terminal.session.end")
        ).scalar_one()
        assert ev.detail["agent_stop"] == f"cancel_action:{c.id}"


def test_transcript_is_append_only_for_the_application_role(api, org, lr):
    sid = _create(api, org).json()["session"]["id"]
    for sql in (
        "UPDATE terminal_transcript SET data = 'x' WHERE session_id = :s",
        "DELETE FROM terminal_transcript WHERE session_id = :s",
    ):
        with pytest.raises(DBAPIError, match="permission denied"), session_scope() as db:
            db.execute(text(sql), {"s": sid})


# ------------------------------------------------------------------------------------- the relay


@pytest.fixture
def relay(monkeypatch):
    monkeypatch.setattr(relay_module, "TICK_S", 0.05)
    with TestClient(relay_module.app, base_url="http://relay") as client:
        yield client


def _auth_op(ws, ticket):
    ws.send_text(json.dumps({"type": "auth", "ticket": ticket}))
    return ws.receive_json()


def _wait(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (value := predicate()) is not None and value is not False:
            return value
        time.sleep(0.05)
    return predicate()


def test_relay_bridges_agent_and_operator_and_records_everything(api, org, lr, relay):
    created = _create(api, org).json()
    sid = created["session"]["id"]
    token = _agent_token(sid)
    with relay.websocket_connect(f"/terminal/ws/{sid}", headers=OP_H) as op:
        assert _auth_op(op, created["ticket"]) == {"type": "status", "state": "waiting_agent"}
        op.send_bytes(b"\x02" + struct.pack(">HH", 40, 132))  # remembered until the agent joins
        op.send_bytes(b"\x00typed too early\n")  # nothing to type into yet: dropped
        with relay.websocket_connect(f"/terminal/agent/{sid}", headers=AGENT_H) as agent:
            agent.send_text(json.dumps({"type": "auth", "token": token}))
            assert agent.receive_json() == {"type": "auth_ack", "ok": True, "reason": ""}
            assert agent.receive_bytes() == b"\x02" + struct.pack(">HH", 40, 132)
            assert op.receive_json() == {"type": "status", "state": "connected"}
            op.send_bytes(b"\x00id; echo openedr-lr-ok\n")
            assert agent.receive_bytes() == b"\x00id; echo openedr-lr-ok\n"
            out = b"uid=10001(sensor-spl) gid=10001(sensor-spl)\r\nopenedr-lr-ok\r\n\x1b[01;32m$\x1b[0m "
            agent.send_bytes(b"\x01" + out)
            assert op.receive_bytes() == b"\x01" + out
            op.send_bytes(b"\x02" + struct.pack(">HH", 50, 160))
            assert agent.receive_bytes() == b"\x02" + struct.pack(">HH", 50, 160)
            op.send_bytes(b"\x07nonsense")  # unknown channel from a browser: never forwarded
            assert _session(sid).state == "connected"
            op.send_text(json.dumps({"type": "end"}))
            assert op.receive_json() == {"type": "closed", "reason": "ended_by_operator"}
            with pytest.raises(WebSocketDisconnect):
                agent.receive_bytes()
    s = _wait(lambda: (row := _session(sid)).state == "closed" and row)
    assert s.close_reason == "ended_by_operator" and s.agent_connected_at and s.operator_connected_at
    assert s.bytes_from_agent == len(out) and s.bytes_to_agent == len(b"id; echo openedr-lr-ok\n")
    rows = _transcript(sid)
    directions = [d for d, _ in rows]
    assert ("in", b"id; echo openedr-lr-ok\n") in rows and ("out", out) in rows
    assert ("resize", b"40x132") in rows and ("resize", b"50x160") in rows
    assert b"typed too early" not in b"".join(data for _, data in rows)
    events = [json.loads(d)["event"] for k, d in rows if k == "event"]
    assert events[0] == "session_requested" and "operator_connected" in events and "agent_connected" in events
    assert "session_end" in events and directions.index("in") < directions.index("out")
    assert _audit(sid) == [
        "terminal.session.create",
        "terminal.operator.connect",
        "terminal.agent.connect",
        "terminal.session.end",
    ]
    with session_scope() as db:
        assert db.get(Action, s.action_id).state == "cancelled"  # never delivered in this test: cancelled
    # the transcript: readable text (control sequences removed) and the full-fidelity JSON lines
    txt = api.get(f"/api/terminal-sessions/{sid}/transcript", headers=_tok(org, "responder"))
    assert txt.status_code == 200 and "attachment" in txt.headers["content-disposition"]
    assert "openedr-lr-ok" in txt.text and "\x1b" not in txt.text and "# purpose: triage of alert 42" in txt.text
    lines = [
        json.loads(line)
        for line in api.get(
            f"/api/terminal-sessions/{sid}/transcript", params={"format": "jsonl"}, headers=_tok(org, "admin")
        ).text.splitlines()
    ]
    assert {line["direction"] for line in lines} == {"in", "out", "resize", "event"}
    assert any(base64.b64decode(line["data_b64"]) == out for line in lines)
    assert _audit(sid)[-2:] == ["terminal.transcript.download", "terminal.transcript.download"]
    assert (
        api.get(
            f"/api/terminal-sessions/{sid}/transcript", params={"format": "pdf"}, headers=_tok(org, "admin")
        ).status_code
        == 400
    )


def test_relay_refuses_wrong_tokens_sides_origins_and_second_connections(api, org, lr, relay):
    a = _create(api, org).json()
    b = _create(api, org, who="responder2").json()
    sid_a, sid_b = a["session"]["id"], b["session"]["id"]
    # the agent endpoint is not reachable through the operator location, and the reverse
    with pytest.raises(WebSocketDisconnect), relay.websocket_connect(f"/terminal/agent/{sid_a}", headers=OP_H):
        pass
    with pytest.raises(WebSocketDisconnect), relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=AGENT_H):
        pass
    with pytest.raises(WebSocketDisconnect), relay.websocket_connect(f"/terminal/ws/{sid_a}"):
        pass
    bad_origin = {**OP_H, "origin": "https://evil.example"}
    with pytest.raises(WebSocketDisconnect), relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=bad_origin):
        pass
    # agent: a token of ANOTHER session, an operator ticket, garbage
    for wrong in (_agent_token(sid_b), a["ticket"], "a.b.c"):
        with relay.websocket_connect(f"/terminal/agent/{sid_a}", headers=AGENT_H) as agent:
            agent.send_text(json.dumps({"type": "auth", "token": wrong}))
            assert agent.receive_json() == {"type": "auth_ack", "ok": False, "reason": "invalid_token"}
    with relay.websocket_connect(f"/terminal/agent/{sid_a}", headers=AGENT_H) as agent:
        agent.send_bytes(b"\x01data before auth")
        assert agent.receive_json()["ok"] is False
    # operator: the agent's JWT as a ticket, another session's ticket, a ticket minted for another user
    for wrong in (_agent_token(sid_a), b["ticket"]):
        with relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=OP_H) as op:
            assert _auth_op(op, wrong) == {"type": "error", "code": "auth_failed"}
    other_user = terminal.issue_operator_ticket(
        lr["private"], uuid.UUID(sid_a), org["u"]["responder2"]["id"], utc_now(), 60
    )
    with relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=OP_H) as op:
        assert _auth_op(op, other_user) == {"type": "error", "code": "auth_failed"}
    stale = terminal.issue_operator_ticket(
        lr["private"], uuid.UUID(sid_a), org["u"]["responder"]["id"], utc_now() - timedelta(seconds=200), 60
    )
    with relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=OP_H) as op:
        assert _auth_op(op, stale) == {"type": "error", "code": "ticket_expired"}
    # one operator, once: the same ticket again, then a fresh ticket while connected
    with relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=OP_H) as op:
        assert _auth_op(op, a["ticket"])["state"] == "waiting_agent"
        with relay.websocket_connect(f"/terminal/ws/{sid_a}", headers=OP_H) as op2:
            assert _auth_op(op2, a["ticket"]) == {"type": "error", "code": "auth_failed"}
        r = api.post(f"/api/terminal-sessions/{sid_a}/ticket", headers=_tok(org, "responder"))
        assert r.json()["error"]["code"] == "operator_already_connected"
        # agent: one connection only
        with relay.websocket_connect(f"/terminal/agent/{sid_a}", headers=AGENT_H) as agent:
            agent.send_text(json.dumps({"type": "auth", "token": _agent_token(sid_a)}))
            assert agent.receive_json()["ok"] is True
            assert op.receive_json() == {"type": "status", "state": "connected"}
            with relay.websocket_connect(f"/terminal/agent/{sid_a}", headers=AGENT_H) as agent2:
                agent2.send_text(json.dumps({"type": "auth", "token": _agent_token(sid_a)}))
                assert agent2.receive_json() == {"type": "auth_ack", "ok": False, "reason": "session_not_waiting"}
            # the agent leaving (shell exited) ends the session for the operator
            agent.close()
            assert op.receive_json() == {"type": "closed", "reason": "agent_disconnected"}
    s = _wait(lambda: (row := _session(sid_a)).state == "closed" and row)
    assert s.close_reason == "agent_disconnected"
    with session_scope() as db:
        refused = db.execute(
            select(AuditEvent.action).where(AuditEvent.target_id == sid_a, AuditEvent.action.like("terminal.%connect"))
        ).scalars()
        assert sorted(refused) == ["terminal.agent.connect", "terminal.operator.connect"]  # only the accepted ones


def test_relay_ends_on_api_end_idle_and_warns_before(api, org, lr, relay):
    created = _create(api, org).json()
    sid = created["session"]["id"]
    with relay.websocket_connect(f"/terminal/ws/{sid}", headers=OP_H) as op:
        _auth_op(op, created["ticket"])
        with relay.websocket_connect(f"/terminal/agent/{sid}", headers=AGENT_H) as agent:
            agent.send_text(json.dumps({"type": "auth", "token": _agent_token(sid)}))
            agent.receive_json()
            op.receive_json()
            bridge = relay_module.hub.sessions[sid]
            bridge.last_activity -= get_settings().terminal_idle_timeout_s - 30
            warning = op.receive_json()
            assert warning["type"] == "warning" and warning["code"] == "idle" and 0 < warning["seconds_left"] <= 30
            r = api.post(f"/api/terminal-sessions/{sid}/end", headers=_tok(org, "responder"))
            assert r.json()["state"] == "closed"
            msg = op.receive_json()
            while msg.get("type") == "warning":
                msg = op.receive_json()
            assert msg == {"type": "closed", "reason": "ended_by_operator"}
    # idle timeout
    created = _create(api, org).json()
    sid = created["session"]["id"]
    with relay.websocket_connect(f"/terminal/ws/{sid}", headers=OP_H) as op:
        _auth_op(op, created["ticket"])
        with relay.websocket_connect(f"/terminal/agent/{sid}", headers=AGENT_H) as agent:
            agent.send_text(json.dumps({"type": "auth", "token": _agent_token(sid)}))
            agent.receive_json()
            op.receive_json()
            relay_module.hub.sessions[sid].last_activity -= 100_000
            assert op.receive_json() == {"type": "closed", "reason": "idle_timeout"}
    assert _wait(lambda: _session(sid).close_reason) == "idle_timeout"


def test_sessions_the_agent_never_joins_expire_or_fail_with_the_agents_reason(api, org, lr):
    late = _create(api, org).json()["session"]
    refused = _create(api, org).json()["session"]
    with session_scope() as db:
        db.execute(
            update(TerminalSession)
            .where(TerminalSession.id == uuid.UUID(late["id"]))
            .values(expires_at=utc_now() - timedelta(seconds=1))
        )
        db.execute(
            update(Action)
            .where(Action.id == uuid.UUID(refused["action_id"]))
            .values(state="rejected", result={"result_status": "rejected", "result_reason": "unavailable"})
        )
    assert store.sweep(set()) >= 2  # (sessions of earlier tests may expire in the same pass)
    a, b = _session(late["id"]), _session(refused["id"])
    assert (a.state, a.close_reason) == ("expired", "agent_did_not_connect")
    assert (b.state, b.close_reason) == ("failed", "agent_rejected:unavailable")
    view = api.get(f"/api/terminal-sessions/{late['id']}", headers=_tok(org, "responder")).json()
    assert view["action_state"] == "cancelled" and view["can_end"] is False
    # the relay restarting loses every open session (one instance, sessions in memory)
    third = _create(api, org).json()["session"]
    assert store.fail_open_sessions() >= 1
    assert (_session(third["id"]).state, _session(third["id"]).close_reason) == ("failed", "relay_restarted")


# ------------------------------------------------------------------------------------ site files


def test_site_files_carry_the_terminal_key_and_agentd_section(api, org, lr, tmp_path):
    keyrings = tmp_path / "k"
    keyrings.mkdir()
    ring = json.dumps({"keys": [{"key_id": "k1", "public_key_hex": "ab" * 32}], "revoked_key_ids": []})
    for name in sitebundle.KEYRING_FILES:
        (keyrings / name).write_text(ring)
    ca = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    site = terminal.site_terminal()
    assert site is not None and site.max_session_s == 3600 and site.max_concurrent == 2
    files = sitebundle.site_files(GATEWAY, PINS, ca, keyrings, site)
    assert files["etc/terminal-jwt.pub"] == (terminal.public_key_pem(lr["public"]), 0o644)
    agentd = json.loads(files["site/agentd.overlay.json"][0])
    t = agentd["terminal"]
    assert set(t) == {"relay_binary", "fixed_args", "max_concurrent", "max_duration_secs"}  # TerminalSection
    assert t["relay_binary"] == "/opt/sensor-spl/bin/reverse_terminal"
    assert t["fixed_args"] == [
        "--ca",
        "/etc/sensor-spl/ca.pem",
        "--jwt-key",
        "/etc/sensor-spl/terminal-jwt.pub",
        "--jwt-alg",
        "ES256",
        "--spki-pin",
        PINS[0],
        "--no-cgroup",
    ]
    assert "LiveTerminal" in agentd["backend"]["command_app_ids"]
    # an idle agent must poll within the JWT's 300 s (its own ceiling would be 300 s ±10 %)
    assert agentd["intervals"] == {"command_poll_max_secs": 120}
    # without Live Response nothing changes for the host
    plain = sitebundle.site_files(GATEWAY, PINS, ca, keyrings)
    plain_agentd = json.loads(plain["site/agentd.overlay.json"][0])
    assert "etc/terminal-jwt.pub" not in plain and "terminal" not in plain_agentd and "intervals" not in plain_agentd
    with pytest.raises(sitebundle.SiteBundleError):
        sitebundle.site_files(GATEWAY, PINS, ca, keyrings, sitebundle.TerminalSite(b"-----BEGIN PRIVATE KEY-----"))
    # the bundle the tenant admin downloads
    bundle = sitebundle.build(GATEWAY, PINS, ca, keyrings, site)
    with tarfile.open(fileobj=io.BytesIO(bundle)) as tar:
        names = tar.getnames()
    assert "openedr-site/etc/terminal-jwt.pub" in names


# -------------------------------------------------------------- response actions (agent rules)


@pytest.mark.parametrize(
    ("kind", "payload", "ok"),
    [
        ("Isolation", {"enabled": True, "exclusions": ["10.20.0.0/16", "192.168.10.0/24", "2001:db8::/48"]}, True),
        ("Isolation", {"enabled": True, "exclusions": ["10.0.0.0/8"]}, False),
        ("Isolation", {"enabled": True, "exclusions": ["10.20.0.1/16"]}, False),
        ("Isolation", {"enabled": True, "exclusions": ["127.0.0.0/16"]}, False),
        ("Isolation", {"enabled": True, "exclusions": ["fe80::%eth0/64"]}, False),
        ("ScanNow", {"name": "adhoc-1", "paths": ["/srv", "/home/a b"]}, True),
        ("ScanNow", {"name": "bad name"}, False),
        ("ScanNow", {"name": "x" * 65}, False),
        ("ScanNow", {"paths": []}, False),
        ("ScanNow", {"paths": ["/srv/../etc"]}, False),
        ("ScanNow", {"paths": ["/" + "a" * 1024]}, False),
        ("ScanNow", {"paths": ["/tmp/\x1bx"]}, False),
        ("ThreatClear", {"correlationId": "oa-1"}, True),
        ("ThreatClear", {"correlationId": "has space"}, False),
        ("QuarantineRestore", {"quarantineId": "q-é"}, False),
        ("RunCommands", {"commands": ["a", "b", "c", "d", "e"]}, False),
    ],
)
def test_action_payloads_follow_the_agents_own_rules(api, org, kind, payload, ok):
    app_id = {"Isolation": "ISOLATION", "RunCommands": "CORE"}.get(kind, "AV")
    r = api.post(
        f"/api/devices/{org['device_id']}/actions",
        json={"app_id": app_id, "kind": kind, "payload": payload, "reason": "agent rules"},
        headers=_tok(org, "admin"),
    )
    assert (r.status_code == 201) == ok, r.text


@pytest.mark.usefixtures("second_approval_on")
def test_response_actions_catalog_marks_run_commands_unavailable(api, org):
    items = {
        (i["app_id"], i["kind"]): i
        for i in api.get("/api/response-actions", headers=_tok(org, "viewer")).json()["items"]
    }
    rc = items[("CORE", "RunCommands")]
    assert rc["available"] is False and rc["unavailable_reason"] == "no_command_catalog"
    # The real state: names from the administrator's local allowlist (off by default), as root with the responder.
    assert "lista de permissão local do administrador" in rc["note"] and "desligada por padrão" in rc["note"]
    assert "como root" in rc["note"] and "6d152ee" not in rc["note"] and "recusa" not in rc["note"]
    lt = items[("LiveTerminal", "LiveTerminal")]
    assert lt["available"] and lt["via"] == "terminal-sessions" and lt["needs_approval"] is False
    assert items[("AV", "QuarantineDelete")]["needs_approval"] is True


# --------------------------------------------------------------------------------- quarantine


@pytest.mark.usefixtures("second_approval_on")
def test_quarantine_inventory_is_clean_minus_restore_minus_deleted(api, gw, org):
    def av(event_id, kind, qid, succeeded="true", ts=None):
        row = ar.av_event(event_id, kind, succeeded=succeeded, threat=f"T-{qid}", path=f"/tmp/{qid}", ts=ts)
        row["columns"]["quarantine_id"] = qid
        return row

    now = int(time.time())
    rows = [
        av("e1", "clean", "q-1", ts=now - 50),
        av("e2", "clean", "q-2", ts=now - 40),
        av("e3", "clean", "q-3", ts=now - 30),
        av("e4", "clean", "q-4", succeeded="false", ts=now - 25),  # not quarantined: still on disk
        av("e5", "restore", "q-1", ts=now - 20),
        av("e6", "restore", "q-2", succeeded="false", ts=now - 10),  # failed restore: still in the vault
        av("e7", "clean", "q-5", ts=now - 5),
    ]
    body, headers = feed_request(org["device"], rows, batch_id=1)
    r = gw.post(f"/devices/{org['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text

    def mk(kind, qid):
        return api.post(
            f"/api/devices/{org['device_id']}/actions",
            json={"app_id": "AV", "kind": kind, "payload": {"quarantineId": qid}, "reason": "quarantine review"},
            headers=_tok(org, "responder"),
        ).json()

    deleted = mk("QuarantineDelete", "q-3")
    pending = mk("QuarantineRestore", "q-5")
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(deleted["id"])).values(state="succeeded"))
    inv = api.get(f"/api/devices/{org['device_id']}/quarantine", headers=_tok(org, "analyst")).json()
    assert [i["quarantine_id"] for i in inv["items"]] == ["q-5", "q-2"]
    assert inv["removed"] == {"restored": 1, "deleted": 1} and inv["window_days"] == 90
    q5 = inv["items"][0]
    assert q5["path"] == "/tmp/q-5" and q5["threat_name"] == "T-q-5" and q5["quarantined_at"]
    assert q5["pending_action"] == {"id": pending["id"], "kind": "QuarantineRestore", "state": "requested"}
    assert api.get(f"/api/devices/{org['device_id']}/quarantine", headers=_tok(org, "viewer")).status_code == 403
    assert (
        api.get(f"/api/devices/{org['device_id']}/quarantine", headers=auth(org["outsider"]["token"])).status_code
        == 404
    )
    assert (
        api.get(f"/api/devices/{org['device_id']}/quarantine?days=0", headers=_tok(org, "analyst")).status_code == 400
    )


def test_fleet_quarantine_lists_every_file_with_its_state_device_and_detection(api, gw, org):
    def av(event_id, kind, qid, ts, threat=None, path=None):
        row = ar.av_event(
            event_id, kind, succeeded="true", threat=threat or f"T-{qid}", path=path or f"/srv/{qid}", ts=ts
        )
        row["columns"]["quarantine_id"] = qid
        return row

    now = int(time.time())
    rows = [
        av("g1", "clean", "fq-vault", now - 50, threat="PHP.Webshell", path="/var/www/html/shell.php"),
        av("g2", "clean", "fq-back", now - 40),
        av("g3", "restore", "fq-back", now - 30),  # the rescan no longer flagged it
        av("g4", "clean", "fq-gone", now - 20),
    ]
    rows[2]["columns"]["trigger"] = "rescan_content"
    body, headers = feed_request(org["device"], rows, batch_id=11)
    assert (
        gw.post(f"/devices/{org['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code == 202
    )
    gone = api.post(
        f"/api/devices/{org['device_id']}/actions",
        json={"app_id": "AV", "kind": "QuarantineDelete", "payload": {"quarantineId": "fq-gone"}, "reason": "purge"},
        headers=_tok(org, "responder"),
    ).json()
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(gone["id"])).values(state="succeeded"))

    url = f"/api/quarantine?device_id={org['device_id']}"
    body = api.get(url, headers=_tok(org, "analyst")).json()
    by_id = {i["quarantine_id"]: i for i in body["items"] if i["quarantine_id"].startswith("fq-")}
    assert by_id["fq-vault"]["state"] == "in_vault" and by_id["fq-vault"]["hostname"] == "lr-host-01"
    assert by_id["fq-vault"]["path"] == "/var/www/html/shell.php" and by_id["fq-vault"]["alert_id"]
    detection = api.get(f"/api/alerts/{by_id['fq-vault']['alert_id']}", headers=_tok(org, "analyst")).json()
    assert detection["summary"]["quarantine_id"] == "fq-vault"
    assert by_id["fq-back"]["state"] == "restored" and by_id["fq-back"]["restored_by"] == "rescan_content"
    assert by_id["fq-gone"]["state"] == "deleted" and by_id["fq-gone"]["state_at"]
    assert body["counts"]["in_vault"] >= 1 and body["counts"]["deleted"] >= 1

    # Filters: state, text (path, threat or hash) and one quarantine id (the detection's card).
    only = api.get(f"{url}&state=restored", headers=_tok(org, "analyst")).json()["items"]
    assert {i["state"] for i in only} == {"restored"}
    found = api.get(f"{url}&q=webshell", headers=_tok(org, "analyst")).json()["items"]
    assert [i["quarantine_id"] for i in found] == ["fq-vault"]
    one = api.get(f"{url}&quarantine_id=fq-gone", headers=_tok(org, "analyst")).json()
    assert [i["quarantine_id"] for i in one["items"]] == ["fq-gone"] and one["total"] == 1

    # The tenant's view without a device; another tenant sees none of it; viewers are refused; bad input is 400.
    tenant_wide = api.get("/api/quarantine?q=fq-", headers=_tok(org, "analyst")).json()["items"]
    assert {i["quarantine_id"] for i in tenant_wide} >= {"fq-vault", "fq-back", "fq-gone"}
    outsider = api.get("/api/quarantine?q=fq-", headers=auth(org["outsider"]["token"])).json()["items"]
    assert outsider == []
    assert api.get(url, headers=auth(org["outsider"]["token"])).status_code == 404
    assert api.get("/api/quarantine", headers=_tok(org, "viewer")).status_code == 403
    assert api.get("/api/quarantine?state=lost", headers=_tok(org, "analyst")).status_code == 400
    assert api.get("/api/quarantine?days=400", headers=_tok(org, "analyst")).status_code == 400


def test_fleet_quarantine_survives_a_file_restored_without_its_clean_in_the_window(api, gw, org):
    """Regression (500 in the dev environment, 2026-11-27): a file quarantined before the window and restored inside
    it has no ``clean`` row, so ``argMaxIf(event_id, …)`` returns the ``FixedString(64)`` default, 64 NUL bytes. The
    endpoint sent that to PostgreSQL in the alert lookup, which refuses NUL in text: ``DataError`` → HTTP 500."""
    row = ar.av_event("h1", "restore", succeeded="true", threat="T-old", path="/srv/old", ts=int(time.time()) - 10)
    row["columns"]["quarantine_id"] = "oa-restored-only"
    body, headers = feed_request(org["device"], [row], batch_id=21)
    assert (
        gw.post(f"/devices/{org['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code == 202
    )
    for url in ("/api/quarantine", f"/api/quarantine?device_id={org['device_id']}"):
        r = api.get(url, headers=_tok(org, "analyst"))
        assert r.status_code == 200, r.text
        assert "oa-restored-only" not in {i["quarantine_id"] for i in r.json()["items"]}
    states, _ = quarantine.vault_states(str(org["tenant"]), org["device_id"], 90, "oa-restored-only")
    assert [(s["has_clean"], s["event_id"]) for s in states] == [(False, "")]  # never the NUL-filled default


def test_fleet_quarantine_build_follows_actions_and_events():
    from datetime import UTC, datetime

    at = datetime(2026, 10, 22, tzinfo=UTC)
    base = {"has_clean": True, "columns": {"path": "/tmp/x", "event_id": "ev"}, "quarantined_at": at, "event_id": "e"}
    states = [
        {**base, "device_id": "d1", "quarantine_id": "q-v", "last_kind": "clean", "restored_at": None},
        {**base, "device_id": "d1", "quarantine_id": "q-old", "last_kind": "restore", "has_clean": False},
    ]
    pending = Action(
        device_id=uuid.UUID(int=1), kind="QuarantineRestore", payload={"quarantineId": "q-v"}, state="requested"
    )
    pending.created_at = at
    items = quarantine.fleet(states, [], {"d1": "web-01"}, {("d1", "ev"): "a-1"})
    assert [(i["quarantine_id"], i["state"], i["alert_id"], i["hostname"]) for i in items] == [
        ("q-v", "in_vault", "a-1", "web-01")
    ]
    # An action of another device never touches this file.
    assert quarantine.fleet(states, [pending], {}, {})[0]["pending_action"] is None


def test_quarantine_build_is_pure():
    from datetime import UTC, datetime

    at = datetime(2026, 10, 22, tzinfo=UTC)
    base = {"has_clean": True, "columns": {"path": "/tmp/x"}, "quarantined_at": at, "event_id": "e"}
    states = [
        {**base, "quarantine_id": "", "last_kind": "clean"},  # no id: ignored
        {**base, "quarantine_id": "q-r", "last_kind": "restore"},  # back on disk
        {**base, "quarantine_id": "q-old", "last_kind": "restore", "has_clean": False},  # cleaned before the window
        {**base, "quarantine_id": "q-v", "last_kind": "clean"},
    ]
    inv = quarantine.build(states, [], 30, truncated=True)
    assert [i["quarantine_id"] for i in inv["items"]] == ["q-v"]
    assert inv["removed"] == {"restored": 1, "deleted": 0} and inv["truncated"] is True


def test_quarantine_inventory_follows_the_last_event_and_keeps_the_newest(api, gw, org, monkeypatch):
    """The state of each file is its LAST successful event (re-quarantine after a restore counts), and
    when there are more files than the cap the oldest are left out, not the newest, and it says so."""

    def av(event_id, kind, qid, ts):
        row = ar.av_event(event_id, kind, succeeded="true", threat=f"T-{qid}", path=f"/tmp/{qid}", ts=ts)
        row["columns"]["quarantine_id"] = qid
        return row

    now = int(time.time())
    rows = [
        av("f1", "clean", "q-again", ts=now - 60),
        av("f2", "restore", "q-again", ts=now - 50),
        av("f3", "clean", "q-again", ts=now - 40),  # quarantined again: in the vault
        av("f4", "clean", "q-mid", ts=now - 30),
        av("f5", "clean", "q-old", ts=now - 70),
        av("f6", "restore", "q-old", ts=now - 1),  # restored last of all
    ]
    body, headers = feed_request(org["device"], rows, batch_id=7)
    assert (
        gw.post(f"/devices/{org['device_id']}/feeds/scheduled_query", content=body, headers=headers).status_code == 202
    )
    url = f"/api/devices/{org['device_id']}/quarantine"
    full = api.get(url, headers=_tok(org, "analyst")).json()
    assert [i["quarantine_id"] for i in full["items"]] == ["q-mid", "q-again"] and full["truncated"] is False
    assert full["removed"]["restored"] == 1
    monkeypatch.setattr(quarantine, "MAX_ITEMS", 2)  # newest by last event: q-old (restore), q-mid
    capped = api.get(url, headers=_tok(org, "analyst")).json()
    assert [i["quarantine_id"] for i in capped["items"]] == ["q-mid"] and capped["truncated"] is True
