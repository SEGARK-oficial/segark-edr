"""Onda 4 round 2, team TLS: the ``tls_pins`` and ``self_protection`` chunks (agent contract §17.1, §15.1), the
Live Response reserve pin (``relaySpkiPins``, §17.3), ``<tlsPins>`` (§17.4) and the maintenance tokens (§15).

Hostile cases first: an agent that does not announce a kind never receives it (its parser is
``deny_unknown_fields`` and would refuse the whole manifest or action); a token needs an admin, an account with
MFA and a fresh TOTP code, at most 24 h, and only its requester downloads it."""

import json
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import mfa
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_status, parse_tls_pins
from openedr.models import Action, AuditEvent, Device, MaintenanceToken, TerminalSession, User
from openedr.policy.compiler import compile_device, tls_pins_chunk
from openedr.policy.schemas import PolicyContentError, normalise
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user, set_presence
from tests.test_gateway_status import agent_status_xml
from tests.test_policies import ALL_KINDS, _chunk, _manifest, report_status

PIN_A, PIN_B, PIN_C = "a1" * 32, "b2" * 32, "c3" * 32
NEW_KINDS = ALL_KINDS + ",updating,tls_pins,self_protection"


@pytest.fixture
def pins(monkeypatch):
    def set_pins(values: list[str], not_before: int = 0) -> None:
        monkeypatch.setenv("OPENEDR_SPKI_PINS", json.dumps(values))
        monkeypatch.setenv("OPENEDR_TLS_PINS_NOT_BEFORE", str(not_before))
        get_settings.cache_clear()

    set_pins([PIN_A, PIN_B])
    yield set_pins
    get_settings.cache_clear()


# ------------------------------------------------------------------------------ chunk mirrors


def test_tls_pins_and_self_protection_mirror_the_agents_parsers():
    assert normalise("tls_pins", {"v": 1, "pins": [PIN_A, PIN_B]}) == {"v": 1, "pins": [PIN_A, PIN_B], "not_before": 0}
    assert normalise("self_protection", {"v": 1}) == {"v": 1, "uninstall_requires_token": False}
    for bad in (
        {"v": 1, "pins": []},
        {"v": 1, "pins": ["A1" * 32]},
        {"v": 1, "pins": ["0" * 64]},
        {"v": 1, "pins": [PIN_A, PIN_A]},
        {"v": 1, "pins": [f"f{i:063x}" for i in range(9)]},
        {"v": 2, "pins": [PIN_A]},
        {"v": True, "pins": [PIN_A]},
        {"v": 1, "pins": [PIN_A], "extra": 1},
        {"v": 1, "pins": [PIN_A], "not_before": -1},
        {"v": 1, "pins": [PIN_A], "not_before": 1.5},
    ):
        with pytest.raises(PolicyContentError):
            normalise("tls_pins", bad)
    for bad in (
        {"v": 1, "uninstall_requires_token": "true"},
        {"v": 1, "uninstall_requires_token": 1},
        {"v": 2},
        {"v": 1, "x": 0},
        {"uninstall_requires_token": True},
    ):
        with pytest.raises(PolicyContentError):
            normalise("self_protection", bad)


def test_site_pins_make_the_chunk_only_when_valid(pins):
    assert tls_pins_chunk() == {"v": 1, "pins": [PIN_A, PIN_B], "not_before": 0}
    pins([PIN_A, PIN_A, PIN_B], 1_900_000_000)  # repeated in the setting: sent once
    assert tls_pins_chunk() == {"v": 1, "pins": [PIN_A, PIN_B], "not_before": 1_900_000_000}
    for bad in ([], ["A1" * 32], ["0" * 64], ["xyz"], [f"f{i:063x}" for i in range(9)]):
        pins(bad)
        assert tls_pins_chunk() is None, bad


# ------------------------------------------------------------------------------ delivery gating


@pytest.fixture
def fleet(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    _, admin2 = make_user(tenant, "admin")
    token = make_enrollment_token(tenant)
    old, new = enroll(gw, token, hostname="old-1"), enroll(gw, token, hostname="new-1")
    return {"tenant": tenant, "admin": login(api, admin), "admin2": login(api, admin2), "old": old, "new": new}


def _compile(device: dict) -> None:
    with session_scope() as db:
        compile_device(db, db.get(Device, uuid.UUID(device["device_id"])))


def test_new_chunks_reach_only_agents_that_announce_them(api, gw, fleet, pins):
    api.get("/api/policies", headers=auth(fleet["admin"]))  # base policies exist
    report_status(gw, fleet["old"], kinds=ALL_KINDS + ",updating")  # round 1 agent
    report_status(gw, fleet["new"], kinds=NEW_KINDS)
    old_kinds = {c["kind"] for c in _manifest(fleet["old"]).chunks}
    assert "tls_pins" not in old_kinds and "self_protection" not in old_kinds
    assert _chunk(fleet["new"], "tls_pins") == {"v": 1, "pins": [PIN_A, PIN_B], "not_before": 0}
    # tamper protection on by default (migration 0042): uninstalling needs a maintenance token
    assert _chunk(fleet["new"], "self_protection") == {"v": 1, "uninstall_requires_token": True}

    # rotation: new pins change the desired manifest (a new signature), only for the announcing agent
    before_new, before_old = _manifest(fleet["new"]).desired_hash, _manifest(fleet["old"]).desired_hash
    pins([PIN_B, PIN_C], 1_900_000_000)
    _compile(fleet["new"])
    _compile(fleet["old"])
    assert _manifest(fleet["new"]).desired_hash != before_new
    assert _manifest(fleet["old"]).desired_hash == before_old
    assert _chunk(fleet["new"], "tls_pins") == {"v": 1, "pins": [PIN_B, PIN_C], "not_before": 1_900_000_000}

    # no valid site pins: no chunk (the agents keep the pins they have)
    pins([])
    _compile(fleet["new"])
    assert _chunk(fleet["new"], "tls_pins") is None


def test_uninstall_token_requirement_follows_the_threat_protection_policy(api, gw, fleet):
    api.get("/api/policies", headers=auth(fleet["admin"]))
    report_status(gw, fleet["new"], kinds=NEW_KINDS)
    types = api.get("/api/policy-types", headers=auth(fleet["admin"])).json()["types"]
    section = next(
        s for t in types if t["type"] == "threat_protection" for s in t["sections"] if s["id"] == "self_protection"
    )
    field = section["fields"][0]
    assert field["path"] == ["self_protection", "uninstall_requires_token"] and field["recommended"] is True
    assert _chunk(fleet["new"], "self_protection") == {"v": 1, "uninstall_requires_token": True}  # base policy
    # this tenant requires a second administrator for sensitive changes (optional since migration 0042)
    r = api.put("/api/policy-settings", json={"require_second_approval": True}, headers=auth(fleet["admin"]))
    assert r.status_code == 200
    tp = api.post(
        "/api/policies", json={"name": "lock", "type": "threat_protection"}, headers=auth(fleet["admin"])
    ).json()
    pub = api.post(f"/api/policies/{tp['id']}/versions/1/publish", headers=auth(fleet["admin"]))
    assert pub.status_code == 200 and pub.json()["state"] == "published"  # the base values: nothing sensitive
    api.put(
        f"/api/policies/{tp['id']}/targets",
        json={"targets": [{"type": "all", "value": ""}]},
        headers=auth(fleet["admin"]),
    )
    assert _chunk(fleet["new"], "self_protection") == {"v": 1, "uninstall_requires_token": True}

    # A1: switching it off (true -> false) waits for a second administrator; the hosts keep the requirement
    off = api.post(
        f"/api/policies/{tp['id']}/versions",
        json={"content": {"self_protection": {"uninstall_requires_token": False}}, "note": "unlock uninstall"},
        headers=auth(fleet["admin"]),
    )
    assert off.status_code == 201, off.text
    assert off.json()["risky_changes"][0]["path"] == ["self_protection", "uninstall_requires_token"]
    assert off.json()["risky_changes"][0]["before"] is True and off.json()["risky_changes"][0]["after"] is False
    pub = api.post(f"/api/policies/{tp['id']}/versions/2/publish", headers=auth(fleet["admin"]))
    assert pub.status_code == 200 and pub.json()["state"] == "pending_approval", pub.text
    assert _chunk(fleet["new"], "self_protection") == {"v": 1, "uninstall_requires_token": True}
    selfie = api.post(f"/api/policies/{tp['id']}/versions/2/approve", headers=auth(fleet["admin"]))
    assert (selfie.status_code, selfie.json()["error"]["code"]) == (403, "four_eyes")
    assert api.post(f"/api/policies/{tp['id']}/versions/2/approve", headers=auth(fleet["admin2"])).status_code == 200
    assert _chunk(fleet["new"], "self_protection") == {"v": 1, "uninstall_requires_token": False}
    bad = api.post(
        f"/api/policies/{tp['id']}/versions",
        json={"content": {"self_protection": {"uninstall_requires_token": "yes"}}, "note": "x"},
        headers=auth(fleet["admin"]),
    )
    assert bad.status_code == 400, bad.text


# ------------------------------------------------------------------------------ Live Response reserve pin


def test_relay_pins_go_only_to_agents_that_announce_tls_pins(api, gw, fleet, pins, monkeypatch):
    from openedr import terminal

    private, public = terminal.generate_keypair()
    monkeypatch.setenv("OPENEDR_TERMINAL_JWT_KEY", private)
    monkeypatch.setenv("OPENEDR_TERMINAL_JWT_PUBLIC_KEY", public)
    monkeypatch.setenv("OPENEDR_PUBLIC_GATEWAY_URL", "https://edr.example.com:9080")
    get_settings.cache_clear()
    uid, name = make_user(fleet["tenant"], "responder")
    token = login(api, name)
    with session_scope() as db:  # after the login: the account "has" a second factor from now on
        db.get(User, uid).mfa_enabled_at = utc_now()
    report_status(gw, fleet["old"], kinds=ALL_KINDS + ",updating")
    report_status(gw, fleet["new"], kinds=NEW_KINDS)

    def payload(device: dict) -> dict[str, Any]:
        set_presence(device["device_id"], polled_at=utc_now())
        r = api.post(
            f"/api/devices/{device['device_id']}/terminal-sessions",
            json={"purpose": "triage of alert 42 on the web tier"},
            headers=auth(token),
        )
        assert r.status_code == 201, r.text
        with session_scope() as db:
            s = db.get(TerminalSession, uuid.UUID(r.json()["session"]["id"]))
            return dict(db.get(Action, s.action_id).payload)

    assert "relaySpkiPins" not in payload(fleet["old"])  # the old TerminalPayload would refuse the field
    assert payload(fleet["new"])["relaySpkiPins"] == [PIN_A, PIN_B]
    pins([])
    assert "relaySpkiPins" not in payload(fleet["new"])


def test_live_terminal_payload_refuses_bad_relay_pins():
    from openedr.actions import validate_payload
    from openedr.http import ApiError

    base = {"relayUrl": "wss://edr.example.com/terminal/agent/x", "token": "a.b.c"}
    ok, _, _ = validate_payload("LiveTerminal", "LiveTerminal", {**base, "relaySpkiPins": [PIN_A]}, internal=True)
    assert ok["relaySpkiPins"] == [PIN_A]
    for bad in ([], [PIN_A, PIN_A], ["A1" * 32], ["0" * 64], [f"f{i:063x}" for i in range(9)]):
        with pytest.raises(ApiError):
            validate_payload("LiveTerminal", "LiveTerminal", {**base, "relaySpkiPins": bad}, internal=True)


# ------------------------------------------------------------------------------ <tlsPins>


def test_tls_pins_element_is_kept_with_recognised_tokens_only(api, gw, fleet):
    assert parse_tls_pins({"source": "policy", "active": "2", "retiring": "1", "policyRev": "12-abc"}) == {
        "source": "policy",
        "active": "2",
        "retiring": "1",
        "policyRev": "12-abc",
    }
    assert parse_tls_pins({"source": "evil", "active": "99", "retiring": "-1", "policyRev": "<x>"}) == {}
    assert parse_tls_pins("x") == {}
    device = fleet["new"]
    xml = agent_status_xml(device["device_id"], device["tenant_id"]).replace(
        "</cs:computerStatus>", '<tlsPins source="policy" active="3" retiring="1" policyRev="r42"/></cs:computerStatus>'
    )
    assert parse_status(xml.encode()).extensions["tlsPins"]["active"] == "3"
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text
    view = api.get(f"/api/devices/{device['device_id']}", headers=auth(fleet["admin"])).json()
    check = {c["key"]: c for c in view["health"]["checks"]}["tls_pins"]
    assert check["state"] == "ok" and check["codes"] == ["tls_pins_rotating"]
    assert check["metrics"] == {
        "tlsPinsSource": "policy",
        "tlsPinsActive": 3,
        "tlsPinsRetiring": 1,
        "tlsPinsPolicyRev": "r42",
    }
    assert "tls_pins_rotating" not in view["health"]["reasons"]  # informational, never degrades


# ------------------------------------------------------------------------------ maintenance tokens

SECRET = b"0123456789abcdef0123"


def _with_totp(user_id: uuid.UUID) -> None:
    with session_scope() as db:
        user = db.get(User, user_id)
        user.mfa_secret_enc = mfa.seal(SECRET, user_id)
        user.mfa_enabled_at = utc_now()
        user.mfa_last_step = None


def _code(offset: int = 0) -> str:
    return mfa.totp(SECRET, mfa.current_step() + offset)


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    users = {}
    for name, role, with_mfa in (
        ("admin", "admin", True),
        ("admin2", "admin", True),
        ("nomfa", "admin", False),
        ("responder", "responder", True),
    ):
        uid, username = make_user(tenant, role)
        users[name] = {"id": uid, "token": login(api, username)}
        if with_mfa:
            _with_totp(uid)
    device = enroll(gw, make_enrollment_token(tenant), hostname="srv-01")
    other = make_tenant()
    other_device = enroll(gw, make_enrollment_token(other), hostname="other-01")
    return {
        "tenant": tenant,
        "u": users,
        "device_id": device["device_id"],
        "other_device_id": other_device["device_id"],
    }


def _issue(api, org, who="admin", device=None, code=None, **body):
    data = {"reason": "decommission of srv-01 (ticket 77)", "validity_hours": 4, "mfa_code": code or _code(), **body}
    return api.post(
        f"/api/devices/{device or org['device_id']}/maintenance-tokens",
        json=data,
        headers=auth(org["u"][who]["token"]),
    )


def _audit(tenant) -> list[tuple[str, str]]:
    with session_scope() as db:
        return [
            (a.action, a.outcome)
            for a in db.execute(
                select(AuditEvent).where(AuditEvent.tenant_id == tenant).order_by(AuditEvent.id)
            ).scalars()
        ]


def test_issue_needs_admin_mfa_a_fresh_code_and_at_most_24_hours(api, org):
    assert _issue(api, org, who="responder").status_code == 403
    r = _issue(api, org, who="nomfa")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "mfa_required")
    r = _issue(api, org, code="000000")
    assert (r.status_code, r.json()["error"]["code"]) == (403, "mfa_invalid")
    assert ("device.maintenance_token.mfa", "failure") in _audit(org["tenant"])
    assert _issue(api, org, validity_hours=25).status_code == 400
    assert _issue(api, org, validity_hours=0).status_code == 400
    assert _issue(api, org, reason="x").status_code == 400
    assert _issue(api, org, purpose="everything").status_code == 400
    assert _issue(api, org, code="12345").status_code == 400
    assert _issue(api, org, device=org["other_device_id"]).status_code == 404  # another tenant's device
    with session_scope() as db:
        refused = db.execute(select(MaintenanceToken).where(MaintenanceToken.tenant_id == org["tenant"])).all()
        assert refused == [], "a refused request leaves no token"

    r = _issue(api, org)
    assert r.status_code == 201, r.text
    view = r.json()
    assert view["state"] == "queued" and view["purpose"] == "uninstall" and "envelope" not in view
    assert view["device_hostname"] == "srv-01"
    # the same code twice is a replay (the last accepted TOTP step is remembered)
    replay = _issue(api, org, code=_code())
    assert (replay.status_code, replay.json()["error"]["code"]) == (403, "mfa_invalid")
    assert ("device.maintenance_token.issue", "success") in _audit(org["tenant"])
    with session_scope() as db:
        t = db.get(MaintenanceToken, uuid.UUID(view["id"]))
        assert (t.not_after - t.not_before) == timedelta(hours=4)
        # never an action, never in the command queue
        assert db.execute(select(Action).where(Action.device_id == t.device_id)).scalars().all() == []


def test_windows_password_reset_token_requires_announced_capability_and_preserves_mfa(api, gw, org):
    device = enroll(gw, make_enrollment_token(org["tenant"]), os="windows", hostname="windows-reset")
    did = device["device_id"]
    assert _issue(api, org, device=did, purpose="maintenance").status_code == 400
    # Tokens must not be offered for an unsupported uninstall path.
    assert _issue(api, org, device=did, purpose="uninstall").status_code == 400
    xml = (
        agent_status_xml(did, str(org["tenant"]))
        .replace("Ubuntu 24.04.1 LTS", "Windows 11")
        .replace("</cs:computerStatus>", '<capabilities schema="1" tamperPasswordReset="true"/></cs:computerStatus>')
    )
    posted = gw.post(
        f"/devices/{did}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert posted.status_code == 200, posted.text
    result = _issue(api, org, device=did, purpose="maintenance")
    assert result.status_code == 201, result.text
    assert result.json()["purpose"] == "maintenance" and "envelope" not in result.json()
    assert _issue(api, org, device=did, purpose="maintenance").json()["error"]["code"] == "mfa_invalid"


def test_inactive_device_gets_no_token(api, org):
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(org["device_id"])).values(state="blocked"))
    r = _issue(api, org)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "invalid_state")


def test_download_only_signed_valid_and_by_its_requester_and_audited(api, org):
    r = _issue(api, org)
    tid = r.json()["id"]
    url = f"/api/maintenance-tokens/{tid}/download"
    tok = auth(org["u"]["admin"]["token"])
    assert api.get(url, headers=tok).json()["error"]["code"] == "not_signed"
    envelope = json.dumps({"appId": "MAINTENANCE", "kind": "MaintenanceAuthorization", "signature": "ab" * 64})
    with session_scope() as db:
        t = db.get(MaintenanceToken, uuid.UUID(tid))
        t.state, t.envelope, t.key_id = "signed", envelope, "action-k1"
    # list and detail never carry the envelope
    listed = api.get(f"/api/devices/{org['device_id']}/maintenance-tokens", headers=tok).json()["items"]
    assert [i["id"] for i in listed] == [tid] and "envelope" not in listed[0] and listed[0]["state"] == "signed"
    assert "ab" * 64 not in api.get(f"/api/maintenance-tokens/{tid}", headers=tok).text
    assert api.get(f"/api/maintenance-tokens/{tid}", headers=auth(org["u"]["responder"]["token"])).status_code == 403

    got = api.get(url, headers=tok)
    assert got.status_code == 200 and got.text == envelope
    assert got.headers["content-disposition"].startswith('attachment; filename="maintenance-srv-01-')
    assert got.headers["cache-control"] == "no-store"
    assert ("device.maintenance_token.download", "success") in _audit(org["tenant"])
    # B2: delivered once; the envelope leaves the database with the download
    again = api.get(url, headers=tok)
    assert (again.status_code, again.json()["error"]["code"]) == (410, "already_downloaded")
    with session_scope() as db:
        t = db.get(MaintenanceToken, uuid.UUID(tid))
        assert t.envelope is None and t.downloaded_at is not None and t.state == "signed"
    view = api.get(f"/api/maintenance-tokens/{tid}", headers=tok).json()
    assert view["state"] == "downloaded" and view["downloaded_at"]
    # another administrator (even with MFA) cannot take it
    assert api.get(url, headers=auth(org["u"]["admin2"]["token"])).status_code == 403
    assert api.get(url, headers=auth(org["u"]["responder"]["token"])).status_code == 403
    # expired: gone
    with session_scope() as db:
        t = db.get(MaintenanceToken, uuid.UUID(tid))
        t.not_before, t.not_after = utc_now() - timedelta(hours=5), utc_now() - timedelta(hours=1)
    assert api.get(url, headers=tok).status_code == 410
    assert api.get(f"/api/maintenance-tokens/{tid}", headers=tok).json()["state"] == "expired"


def test_window_over_24_hours_never_reaches_the_table(org):
    from sqlalchemy.exc import IntegrityError

    now = utc_now()
    with pytest.raises(IntegrityError), session_scope() as db:
        tenant_id = db.get(Device, uuid.UUID(org["device_id"])).tenant_id
        db.add(
            MaintenanceToken(
                tenant_id=tenant_id,
                device_id=uuid.UUID(org["device_id"]),
                purpose="uninstall",
                reason="direct insert",
                not_before=now,
                not_after=now + timedelta(hours=24, seconds=1),
            )
        )
        db.flush()
