"""Device lifecycle (agent contract §10, W4.3): ``superseded``, 410 with a code on every agent route,
presence (``last_command_poll_at``) and the Live Response gate, and migration 0018."""

import json
import threading
import time
import uuid
from datetime import timedelta

from alembic import command
from sqlalchemy import create_engine, select, text, update

from openedr.cli import _alembic
from openedr.db import session_scope
from openedr.models import Action, AuditEvent, Device, DevicePresence, DeviceSession, TerminalSession
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import (
    auth,
    authorize_uninstall,
    enroll,
    feed_request,
    login,
    make_enrollment_token,
    make_tenant,
    make_user,
    set_presence,
)
from tests.test_policy_migration import scratch  # noqa: F401 - pytest fixture

STATUS = (
    '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
    '<meta timestamp="2026-10-23T10:00:00Z" softwareVersion="3.0.0"/><computerName>h</computerName>'
    "</cs:computerStatus>"
)


def _bearer(device):
    return {"Authorization": f"Bearer {device['session_bearer']}"}


def _assert_gone(r, code):
    assert r.status_code == 410, r.text
    body = r.json()
    assert body["code"] == code and body["error"]["code"] == code  # agent reads the top-level code
    assert r.headers["retry-after"] == "86400"


def _go_quiet(device_id: str, seconds: int = 3 * 3600) -> None:
    """The record's agent has not been heard from for ``seconds`` (a reinstall: the old agent is gone)."""
    then = utc_now() - timedelta(seconds=seconds)
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(device_id)).values(last_seen_at=then))
        db.execute(
            update(DevicePresence)
            .where(DevicePresence.device_id == uuid.UUID(device_id))
            .values(polled_at=then, stream_seen_at=then)
        )


def _poll(gw, device):
    return gw.get(f"/devices/{device['device_id']}/commands/applications/CORE", headers=_bearer(device))


def _record(device) -> tuple[str, str | None, str | None]:
    """``(state, superseded_by, possible_clone_of)`` of an enrolled device."""
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        return (
            d.state,
            str(d.superseded_by) if d.superseded_by else None,
            (str(d.possible_clone_of) if d.possible_clone_of else None),
        )


def _audits(action: str, target: str) -> list[AuditEvent]:
    with session_scope() as db:
        rows = db.execute(select(AuditEvent).where(AuditEvent.action == action, AuditEvent.target_id == target))
        return list(rows.scalars())


def test_reinstall_supersedes_the_old_record_and_every_old_route_answers_410(gw):
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    old = enroll(gw, token, machine_id="11" * 32, hostname="web-01")
    _go_quiet(old["device_id"])  # the old agent stopped long ago (reinstall)
    new = enroll(gw, token, machine_id="11" * 32, hostname="web-01")
    did = old["device_id"]
    with session_scope() as db:
        row = db.get(Device, uuid.UUID(did))
        assert row.state == "superseded" and str(row.superseded_by) == new["device_id"]
        sessions = db.execute(select(DeviceSession).where(DeviceSession.device_id == row.id)).scalars().all()
        assert sessions and all(s.revoked_at is not None and s.revoke_reason == "superseded" for s in sessions)
        audit = db.execute(
            select(AuditEvent).where(AuditEvent.action == "device.superseded", AuditEvent.target_id == did)
        ).scalar_one()
        assert audit.detail["superseded_by"] == new["device_id"]
    _assert_gone(gw.post(f"/devices/{did}/status", content=STATUS, headers=_bearer(old)), "device_superseded")
    _assert_gone(gw.get(f"/devices/{did}/commands/applications/CORE", headers=_bearer(old)), "device_superseded")
    _assert_gone(
        gw.post(f"/devices/{did}/commands/{uuid.uuid4()}/ack", json={}, headers=_bearer(old)), "device_superseded"
    )
    _assert_gone(gw.get(f"/devices/{did}/policy", headers=_bearer(old)), "device_superseded")
    body, headers = feed_request(old, [], batch_id=1)
    _assert_gone(gw.post(f"/devices/{did}/feeds/scheduled_query", content=body, headers=headers), "device_superseded")
    _assert_gone(gw.post(f"/devices/{did}/session", json={}, headers=_bearer(old)), "device_superseded")
    # A route this platform does not have (an older or newer agent) answers the same.
    _assert_gone(gw.post(f"/devices/{did}/something/else", json={}, headers=_bearer(old)), "device_superseded")
    # deregister keeps contract §1.3: "already removed", so the agent deletes its credentials.
    r = gw.post(f"/devices/{did}/deregister", json={}, headers=_bearer(old))
    assert r.status_code == 410 and r.json() == {"code": "device_superseded"}
    # The new record works; exactly one active record per host.
    assert gw.post(f"/devices/{new['device_id']}/status", content=STATUS, headers=_bearer(new)).status_code == 200
    with session_scope() as db:
        active = (
            db.execute(select(Device).where(Device.machine_id_hash == "11" * 32, Device.state == "active"))
            .scalars()
            .all()
        )
        assert [str(d.id) for d in active] == [new["device_id"]]


def test_a_stranger_does_not_learn_the_state_of_a_device(gw):
    """Review item 5: the 410 + code only answers a bearer that is (or was) a credential of that very device;
    any other bearer, or none, gets the same 401 for a live device, a gone device and an unknown id, on every
    route and on the session refresh."""
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    old = enroll(gw, token, machine_id="12" * 32)
    other = enroll(gw, token, machine_id="13" * 32)
    foreign = enroll(gw, make_enrollment_token(make_tenant()), machine_id="12" * 32)  # another tenant
    _go_quiet(old["device_id"])
    enroll(gw, token, machine_id="12" * 32)  # reinstall: the old record is superseded
    did = old["device_id"]
    lost = {"Authorization": "Bearer oas_credential-of-a-device-this-platform-never-had"}
    for target in (did, other["device_id"], str(uuid.uuid4())):  # gone, live, never existed
        strangers = [{}, lost, _bearer(foreign)] + ([_bearer(other)] if target != other["device_id"] else [])
        for headers in strangers:
            r = gw.post(f"/devices/{target}/status", content=STATUS, headers=headers)
            assert r.status_code == 401 and "code" not in r.json(), (target, headers, r.text)
            r = gw.post(f"/devices/{target}/session", json={}, headers=headers)
            assert r.status_code == 401 and "code" not in r.json(), (target, headers, r.text)
            assert gw.get(f"/devices/{target}/nope", headers=headers).status_code == 401
    # The device's own bearer (revoked with it when it was superseded): 410 + code, refresh included.
    _assert_gone(gw.post(f"/devices/{did}/status", content=STATUS, headers=_bearer(old)), "device_superseded")
    _assert_gone(gw.post(f"/devices/{did}/session", json={}, headers=_bearer(old)), "device_superseded")
    # Unknown route of a live device: 404 (credentials checked first).
    assert gw.get(f"/devices/{other['device_id']}/nope", headers=_bearer(other)).status_code == 404


def test_the_agent_confirms_the_410_on_the_session_route(gw):
    """Contract §10.2: the first 410 with a code puts the agent's session on hold; about 60 s later it sends ONE
    confirmation as a refresh (``POST /devices/{id}/session`` with its current bearer, the body it always
    sends). The session route answers the same 410 + code for each state that is not ``active``, to the
    device's own bearer only; any other bearer gets the 401 (review item 5)."""
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    stranger = enroll(gw, make_enrollment_token(make_tenant()))
    superseded = enroll(gw, token, machine_id="36" * 32)
    _go_quiet(superseded["device_id"])
    enroll(gw, token, machine_id="36" * 32)  # reinstall
    removed = enroll(gw, token)
    authorize_uninstall(removed["device_id"])
    assert gw.post(f"/devices/{removed['device_id']}/deregister", json={}, headers=_bearer(removed)).status_code == 200
    revoked = enroll(gw, token)
    with session_scope() as db:
        db.get(Device, uuid.UUID(revoked["device_id"])).state = "revoked"
    for device, code in ((superseded, "device_superseded"), (removed, "device_removed"), (revoked, "device_revoked")):
        did = device["device_id"]
        _assert_gone(gw.get(f"/devices/{did}/commands/applications/CORE", headers=_bearer(device)), code)
        # The confirmation, a minute later, with the same (current) bearer: the same answer, nothing renewed.
        confirm = gw.post(f"/devices/{did}/session", json={"device_id": did}, headers=_bearer(device))
        _assert_gone(confirm, code)
        assert "session_bearer" not in confirm.json()
        r = gw.post(f"/devices/{did}/session", json={"device_id": did}, headers=_bearer(stranger))
        assert r.status_code == 401 and "code" not in r.json()
    with session_scope() as db:  # no session was issued to a gone device
        for device in (superseded, removed, revoked):
            rows = db.execute(select(DeviceSession).where(DeviceSession.device_id == uuid.UUID(device["device_id"])))
            assert [s.generation for s in rows.scalars()] == [1]


def test_supersede_cancels_undelivered_actions_and_fails_waiting_terminal_sessions(api, gw):
    tenant = make_tenant()
    _, responder = make_user(tenant, "responder")
    token = make_enrollment_token(tenant)
    old = enroll(gw, token, machine_id="14" * 32)
    did = old["device_id"]
    r = api.post(
        f"/api/devices/{did}/actions",
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "IR-7"},
        headers=auth(login(api, responder)),
    )
    assert r.status_code == 201 and r.json()["state"] == "queued"
    action_id = r.json()["id"]
    sid = uuid.uuid4()
    with session_scope() as db:
        db.add(
            TerminalSession(
                id=sid,
                tenant_id=tenant,
                device_id=uuid.UUID(did),
                action_id=uuid.UUID(action_id),
                purpose="triage",
                state="pending",
                jwt_jti=str(sid),
                created_at=utc_now(),
                expires_at=utc_now() + timedelta(seconds=300),
            )
        )
    _go_quiet(did)
    new = enroll(gw, token, machine_id="14" * 32)
    with session_scope() as db:
        action = db.get(Action, uuid.UUID(action_id))
        assert action.state == "cancelled" and action.result["reason"] == "device_superseded"
        assert action.result["superseded_by"] == new["device_id"]
        s = db.get(TerminalSession, sid)
        assert s.state == "failed" and s.close_reason == "device_superseded"
    # No new action for the old record (contract §10: only active devices).
    admin = make_user(tenant, "admin")[1]
    r = api.post(
        f"/api/devices/{did}/actions",
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "IR-8"},
        headers=auth(login(api, admin)),
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_state"


def test_command_poll_marks_presence_and_gates_the_console_view(api, gw):
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    tok = login(api, viewer)
    device = enroll(gw, make_enrollment_token(tenant), machine_id="15" * 32)
    did = device["device_id"]
    view = api.get(f"/api/devices/{did}", headers=auth(tok)).json()
    assert view["present"] is False and view["presence_reason"] == "never_polled"
    assert view["last_command_poll_at"] is None
    assert gw.get(f"/devices/{did}/commands/applications/CORE", headers=_bearer(device)).status_code == 200
    view = api.get(f"/api/devices/{did}", headers=auth(tok)).json()
    assert view["present"] is True and view["presence_reason"] is None and view["last_command_poll_at"]
    with session_scope() as db:
        row = db.get(DevicePresence, uuid.UUID(did))  # in its own narrow table (migration 0020)
        assert row is not None and row.polled_at is not None and row.stream_id is None
        assert db.get(Device, uuid.UUID(did)).updated_at < row.polled_at  # the device row was not rewritten
    set_presence(did, polled_at=utc_now() - timedelta(seconds=301))
    view = api.get(f"/api/devices/{did}", headers=auth(tok)).json()
    assert view["present"] is False and view["presence_reason"] == "offline"
    _go_quiet(did)
    enroll(gw, make_enrollment_token(tenant), machine_id="15" * 32)
    view = api.get(f"/api/devices/{did}", headers=auth(tok)).json()
    assert view["state"] == "superseded" and view["present"] is False and view["presence_reason"] == "superseded"


# ----------------------------------------------------------------------------- reinstall vs clone (review items 1, 7)


def test_an_immediate_reinstall_is_settled_once_the_old_record_goes_quiet(gw):
    """The host is reinstalled right after its old agent stopped: at enrollment the old record was heard from
    moments ago, so nothing is closed yet (both active, the new one flagged). When the new agent talks and the
    old record has been quiet for the presence window, the old one is superseded then."""
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    old = enroll(gw, token, machine_id="31" * 32, hostname="web-01")
    assert _poll(gw, old).status_code == 200  # the old agent, alive a moment ago
    new = enroll(gw, token, machine_id="31" * 32, hostname="web-01")
    assert _record(old) == ("active", None, None)
    assert _record(new) == ("active", None, old["device_id"])
    [clone] = _audits("device.possible_clone", old["device_id"])
    assert clone.detail["device"] == new["device_id"] and clone.detail["other_last_contact"]
    # Within the window the new agent's polls and status change nothing.
    assert _poll(gw, new).status_code == 200
    assert gw.post(f"/devices/{new['device_id']}/status", content=STATUS, headers=_bearer(new)).status_code == 200
    assert _record(old)[0] == "active"
    # The old agent never comes back: past the window, the new record's next poll closes the old one.
    _go_quiet(old["device_id"], seconds=get_settings().presence_timeout_s + 60)
    assert _poll(gw, new).status_code == 200
    assert _record(old) == ("superseded", new["device_id"], None)
    assert _record(new) == ("active", None, None)  # a reinstall after all: the hint is cleared
    [superseded] = _audits("device.superseded", old["device_id"])
    assert superseded.detail["deferred"] is True and superseded.detail["superseded_by"] == new["device_id"]
    _assert_gone(_poll(gw, old), "device_superseded")
    # The status report settles it the same way (another reinstall of another host).
    first = enroll(gw, token, machine_id="34" * 32)
    second = enroll(gw, token, machine_id="34" * 32)
    _go_quiet(first["device_id"], seconds=get_settings().presence_timeout_s + 60)
    r = gw.post(f"/devices/{second['device_id']}/status", content=STATUS, headers=_bearer(second))
    assert r.status_code == 200 and _record(first) == ("superseded", second["device_id"], None)


def test_a_live_clone_is_never_superseded(api, gw):
    """Two VMs cloned from one image (same machine-id) both keep talking: both records stay active, the second
    is flagged, one platform alert per pair, and neither agent is ever told 410."""
    tenant = make_tenant()
    token = make_enrollment_token(tenant)
    a = enroll(gw, token, machine_id="32" * 32, hostname="vm-a")
    # `a` is running (it has authenticated) before the clone appears. An identity that never authenticated is the
    # lost-answer retry of the same host and is replaced one for one (gateway/enroll_retry.py).
    assert _poll(gw, a).status_code == 200
    b = enroll(gw, token, machine_id="32" * 32, hostname="vm-a")
    for _ in range(3):
        for device in (a, b):
            assert _poll(gw, device).status_code == 200
            r = gw.post(f"/devices/{device['device_id']}/status", content=STATUS, headers=_bearer(device))
            assert r.status_code == 200
    assert _record(a) == ("active", None, None)
    assert _record(b) == ("active", None, a["device_id"])
    token_ = login(api, make_user(tenant, "viewer")[1])
    alerts = api.get("/api/alerts", params={"source": "platform"}, headers=auth(token_)).json()["items"]
    assert [(x["device_id"], x["policy_id"], x["severity"]) for x in alerts] == [
        (b["device_id"], "device.possible_clone", "medium")
    ]
    assert alerts[0]["summary"]["possible_clone_of"] == a["device_id"]
    # A third clone of the same image: flagged too, against the record heard from last.
    c = enroll(gw, token, machine_id="32" * 32, hostname="vm-a")
    assert _record(c)[0] == "active" and _record(c)[2] in (a["device_id"], b["device_id"])
    assert _record(a)[0] == _record(b)[0] == "active"


def test_a_forged_machine_id_never_takes_a_live_host_down(api, gw):
    """Someone with an enrollment token of the tenant and the machine_id of a live host (it comes from the
    client) enrolls: the real host keeps working, the impostor is flagged and alerted, and its own polls and
    status reports never close the live record."""
    tenant = make_tenant()
    victim = enroll(gw, make_enrollment_token(tenant), machine_id="33" * 32, hostname="db-01")
    assert _poll(gw, victim).status_code == 200
    impostor = enroll(gw, make_enrollment_token(tenant), machine_id="33" * 32, hostname="db-01")
    for _ in range(3):
        assert _poll(gw, impostor).status_code == 200
        r = gw.post(f"/devices/{impostor['device_id']}/status", content=STATUS, headers=_bearer(impostor))
        assert r.status_code == 200
        assert _poll(gw, victim).status_code == 200  # the real host keeps talking, so it stays
    assert gw.post(f"/devices/{victim['device_id']}/status", content=STATUS, headers=_bearer(victim)).status_code == 200
    r = gw.post(f"/devices/{victim['device_id']}/session", json={}, headers=_bearer(victim))
    assert r.status_code == 200
    assert _record(victim) == ("active", None, None)
    assert _record(impostor) == ("active", None, victim["device_id"])
    assert len(_audits("device.possible_clone", victim["device_id"])) == 1
    token_ = login(api, make_user(tenant, "viewer")[1])
    alerts = api.get("/api/alerts", params={"source": "platform"}, headers=auth(token_)).json()["items"]
    assert [x["device_id"] for x in alerts] == [impostor["device_id"]]


def test_concurrent_enrollments_of_one_host_see_each_other(monkeypatch):
    """Review item 7: two enrollments of the same machine_id at the same time (two tokens, so no shared token
    row lock) are serialised by an advisory lock on (tenant, machine): the second sees the first. Without it
    both would read "no other record" and two unflagged active records would be left."""
    from fastapi.testclient import TestClient

    from openedr import presence
    from openedr.gateway.app import app as gateway_app

    tenant = make_tenant()
    tokens = [make_enrollment_token(tenant), make_enrollment_token(tenant)]
    real = presence.rows

    def slow_rows(db, ids):  # widen the window between the read and the insert
        found = real(db, ids)
        time.sleep(0.5)
        return found

    monkeypatch.setattr(presence, "rows", slow_rows)
    results: list[dict] = []
    errors: list[BaseException] = []
    start = threading.Barrier(2)

    def run(token: str) -> None:
        try:
            client = TestClient(gateway_app, base_url="https://gateway")
            start.wait()
            r = client.post("/enroll", json={"registration_token": token, "hostname": "h", "machine_id": "35" * 32})
            assert r.status_code == 200, r.text
            results.append(r.json())
        except BaseException as exc:  # reported below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(t,)) for t in tokens]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors and len(results) == 2
    records = [_record(r) for r in results]
    assert [state for state, _, _ in records] == ["active", "active"]
    flagged = [(r["device_id"], clone) for r, (_, _, clone) in zip(results, records, strict=True) if clone]
    ids = {r["device_id"] for r in results}
    assert len(flagged) == 1 and flagged[0][1] in ids - {flagged[0][0]}


def test_migration_0018_supersedes_only_quiet_records_and_downgrades(scratch):  # noqa: F811
    """Review item 4: the keeper of a host is the record heard from last (not the last enrolled); a record is
    superseded only when quiet for a day (two live records stay active, the keeper flagged as a possible clone);
    the superseded ones get what the gateway's _supersede does (sessions revoked, requested/queued actions
    cancelled with the reason, an isolation request rolled back, open terminal sessions failed)."""
    cfg = _alembic()
    command.upgrade(cfg, "0017")
    engine = create_engine(scratch, isolation_level="AUTOCOMMIT")
    tenant, other_tenant = uuid.uuid4(), uuid.uuid4()
    names = (
        "quiet_old",
        "keeper",
        "live_old",
        "never_talked",
        "linked_quiet",
        "linked_live",
        "target",
        "solo",
        "foreign",
    )
    ids = {name: uuid.uuid4() for name in names}
    minute = timedelta(minutes=1)
    day = timedelta(days=1)
    now = utc_now()
    rows = [
        # name, tenant, machine, state, enrolled, last seen, link
        ("quiet_old", tenant, "aa", "active", now - 30 * day, now - 20 * day, None),
        ("keeper", tenant, "aa", "active", now - 10 * day, now - minute, None),
        ("live_old", tenant, "aa", "active", now - 40 * day, now - 5 * minute, None),  # alive with the keeper
        ("never_talked", tenant, "aa", "active", now - 2 * day, None, None),  # enrolled LAST, never heard from
        ("foreign", other_tenant, "aa", "active", now - 5 * day, now - 50 * day, None),  # another tenant
        ("solo", tenant, "bb", "active", now - day, now - 30 * day, None),
        ("target", tenant, "cc", "deregistered", now - day, None, None),
        ("linked_quiet", tenant, "dd", "active", now - 9 * day, now - 3 * day, "target"),  # the old code's link
        ("linked_live", tenant, "ee", "active", now - 9 * day, now - 60 * minute, "target"),
    ]
    with engine.connect() as conn:
        for t in (tenant, other_tenant):
            conn.execute(
                text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:id, :s, 'T', now())"),
                {"id": t, "s": f"t-{t.hex[:8]}"},
            )
        for name, t, machine, state, enrolled, seen, link in rows:
            conn.execute(
                text(
                    "INSERT INTO device (id, tenant_id, hostname, machine_id_hash, group_name, tags, state,"
                    " enrolled_at, last_seen_at, isolation_state, status_snapshot, updated_at, superseded_by)"
                    " VALUES (:id, :t, :h, :m, 'default', '{}', :s, :e, :seen, :iso, '{}', now(), :link)"
                ),
                {
                    "id": ids[name],
                    "t": t,
                    "h": name,
                    "m": machine,
                    "s": state,
                    "e": enrolled,
                    "seen": seen,
                    "iso": "isolation_pending" if name == "quiet_old" else "not_isolated",
                    "link": ids[link] if link else None,
                },
            )
        for device in ("quiet_old", "keeper"):
            conn.execute(
                text(
                    "INSERT INTO device_session (id, device_id, tenant_id, token_hash, generation, created_at,"
                    " expires_at) VALUES (:id, :d, :t, :h, 1, now(), now() + interval '1 hour')"
                ),
                {"id": uuid.uuid4(), "d": ids[device], "t": tenant, "h": device.ljust(64, "0")},
            )
        actions = {
            # name: device, app, kind, state, result
            "isolate": ("quiet_old", "ISOLATION", "Isolation", "queued", {"prior_isolation_state": "not_isolated"}),
            "approval": ("quiet_old", "CORE", "Reboot", "requested", {}),
            "running": ("quiet_old", "CORE", "Reboot", "delivered", {}),
            "keeper_queued": ("keeper", "CORE", "Reboot", "queued", {}),
        }
        action_ids = {name: uuid.uuid4() for name in actions}
        for name, (device, app, kind, state, result) in actions.items():
            conn.execute(
                text(
                    "INSERT INTO action (id, tenant_id, device_id, app_id, kind, payload, state, reason, created_at,"
                    " expires_at, delivery_count, result, updated_at) VALUES (:id, :t, :d, :app, :kind,"
                    " CAST(:payload AS jsonb), :state, 'IR-1', now(), now() + interval '15 minutes', 0,"
                    " CAST(:result AS jsonb), now())"
                ),
                {
                    "id": action_ids[name],
                    "t": tenant,
                    "d": ids[device],
                    "app": app,
                    "kind": kind,
                    "payload": json.dumps({"enabled": True} if app == "ISOLATION" else {}),
                    "state": state,
                    "result": json.dumps(result),
                },
            )
        terminal_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO terminal_session (id, tenant_id, device_id, purpose, state, jwt_jti, created_at,"
                " expires_at, bytes_from_agent, bytes_to_agent)"
                " VALUES (:id, :t, :d, 'triage', 'pending', :j, now(), now() + interval '5 minutes', 0, 0)"
            ),
            {"id": terminal_id, "t": tenant, "d": ids["quiet_old"], "j": str(terminal_id)},
        )
    command.upgrade(cfg, "0018")
    with engine.connect() as conn:
        state = {
            r.hostname: (r.state, r.superseded_by, r.possible_clone_of)
            for r in conn.execute(text("SELECT hostname, state, superseded_by, possible_clone_of FROM device"))
        }
        # The record heard from last keeps the host, flagged: the other live record stays active too.
        assert state["keeper"] == ("active", None, ids["live_old"])
        assert state["live_old"] == ("active", None, None)
        assert state["quiet_old"] == ("superseded", ids["keeper"], None)
        assert state["never_talked"] == ("superseded", ids["keeper"], None)  # not kept for enrolling last
        assert state["foreign"] == ("active", None, None) and state["solo"] == ("active", None, None)
        assert state["linked_quiet"] == ("superseded", ids["target"], None)
        assert state["linked_live"] == ("active", None, None)  # alive: back to the new model, visible
        assert state["target"] == ("deregistered", None, None)
        sessions = {
            r.device_id: r.revoke_reason
            for r in conn.execute(text("SELECT device_id, revoke_reason FROM device_session"))
        }
        assert sessions == {ids["quiet_old"]: "superseded", ids["keeper"]: None}
        result = {
            r.id: (r.state, r.result, r.completed_at is not None)
            for r in conn.execute(text("SELECT id, state, result, completed_at FROM action"))
        }
        cancelled = {"reason": "device_superseded", "superseded_by": str(ids["keeper"])}
        assert result[action_ids["isolate"]] == (
            "cancelled",
            {"prior_isolation_state": "not_isolated", **cancelled},
            True,
        )
        assert result[action_ids["approval"]] == ("cancelled", cancelled, True)
        assert result[action_ids["running"]] == ("delivered", {}, False)  # already with the agent
        assert result[action_ids["keeper_queued"]] == ("queued", {}, False)
        events = conn.execute(
            text("SELECT action_id, from_state, to_state, actor, detail FROM action_event ORDER BY action_id")
        ).all()
        assert sorted((e.action_id, e.from_state, e.to_state, e.actor) for e in events) == sorted(
            [
                (action_ids["isolate"], "queued", "cancelled", "system:lifecycle"),
                (action_ids["approval"], "requested", "cancelled", "system:lifecycle"),
            ]
        )
        assert all(e.detail == cancelled for e in events)
        iso = conn.execute(text("SELECT isolation_state FROM device WHERE id = :id"), {"id": ids["quiet_old"]})
        assert iso.scalar_one() == "not_isolated"  # the cancelled isolation request is rolled back
        terminal_row = conn.execute(
            text("SELECT state, close_reason, closed_at FROM terminal_session WHERE id = :id"), {"id": terminal_id}
        ).one()
        assert terminal_row.state == "failed" and terminal_row.close_reason == "device_superseded"
        assert terminal_row.closed_at is not None
    command.downgrade(cfg, "0017")
    with engine.connect() as conn:
        states = conn.execute(text("SELECT DISTINCT state FROM device ORDER BY 1")).scalars().all()
        assert states == ["active", "deregistered"]
    command.upgrade(cfg, "head")
    engine.dispose()


def _columns(conn, table: str) -> set[str]:
    rows = conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = :t"), {"t": table})
    return set(rows.scalars().all())


def test_migration_0020_moves_presence_out_of_the_device_row(scratch):  # noqa: F811
    """Review item 3: presence lives in device_presence. A development database that ran the first draft of 0018
    (device.last_command_poll_at) keeps its values; the column goes away; the downgrade drops the table."""
    cfg = _alembic()
    command.upgrade(cfg, "0019")
    engine = create_engine(scratch, isolation_level="AUTOCOMMIT")
    tenant, polled, never = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with engine.connect() as conn:
        assert "last_command_poll_at" not in _columns(conn, "device")
        assert not _columns(conn, "device_presence")
        # What the first draft of 0018 added (and the gateway of that draft wrote).
        conn.execute(text("ALTER TABLE device ADD COLUMN last_command_poll_at timestamptz"))
        conn.execute(
            text("INSERT INTO tenant (id, slug, name, created_at) VALUES (:id, :s, 'T', now())"),
            {"id": tenant, "s": f"t-{tenant.hex[:8]}"},
        )
        for did, polled_at in ((polled, utc_now() - timedelta(seconds=30)), (never, None)):
            conn.execute(
                text(
                    "INSERT INTO device (id, tenant_id, hostname, group_name, tags, state, enrolled_at,"
                    " isolation_state, status_snapshot, updated_at, last_command_poll_at)"
                    " VALUES (:id, :t, 'h', 'default', '{}', 'active', now(), 'not_isolated', '{}', now(), :p)"
                ),
                {"id": did, "t": tenant, "p": polled_at},
            )
    command.upgrade(cfg, "0020")
    with engine.connect() as conn:
        assert "last_command_poll_at" not in _columns(conn, "device")
        rows = conn.execute(
            text("SELECT device_id, tenant_id, polled_at, stream_replacements FROM device_presence")
        ).all()
        assert [(r.device_id, r.tenant_id, r.stream_replacements) for r in rows] == [(polled, tenant, 0)]
        assert rows[0].polled_at is not None
        options = conn.execute(text("SELECT reloptions FROM pg_class WHERE relname = 'device_presence'")).scalar_one()
        assert options == ["fillfactor=70"]
    command.downgrade(cfg, "0019")
    with engine.connect() as conn:
        assert not _columns(conn, "device_presence")
    command.upgrade(cfg, "head")
    engine.dispose()
