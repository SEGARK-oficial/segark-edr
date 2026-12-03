"""Effective prevention per device (agent contract docs/contratos/prevencao-opt-in.md §3 item 4 and §4): "ativa",
"só detecção" or "pedida sem aceite", from the agent's own verdict in ``<policy preventionOptIn
preventionRequestedWithoutOptIn preventionForcedByPackage/>`` when it sends one, otherwise from the
``feature_flags`` chunk the platform compiled for the device (older agents: absent is not empty)."""

import hashlib
import json
import uuid

import pytest

from openedr import prevention as P
from openedr.db import session_scope
from openedr.models import Device, DevicePolicy, PolicyChunk
from openedr.policy import types as T
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS

FLAGS = list(P.PREVENTION_FLAGS)


# ------------------------------------------------------------------------------ rules


def test_reported_reads_the_contract_attributes():
    assert P.reported({}) is None
    assert P.reported({"policy": {"revApplied": "5", "hasError": "false"}}) is None  # an older agent
    assert P.reported(
        {
            "policy": {
                "preventionOptIn": "false",
                "preventionRequestedWithoutOptIn": "onaccess.block,response.kill_enforce",
                "preventionForcedByPackage": "",
            }
        }
    ) == {"opt_in": False, "suppressed": ["onaccess.block", "response.kill_enforce"], "forced": []}
    # Garbage names and duplicates are dropped; an unknown schema name is kept; the lists are bounded.
    got = P.reported(
        {
            "policy": {
                "preventionOptIn": "yes",
                "preventionRequestedWithoutOptIn": "onaccess.block,<x>,onaccess.block,new.flag",
                "preventionForcedByPackage": ",".join(f"f{i}" for i in range(20)),
            }
        }
    )
    assert got == {
        "opt_in": None,
        "suppressed": ["onaccess.block", "new.flag"],
        "forced": [f"f{i}" for i in range(P.MAX_LISTED)],
    }


def _report(opt_in: bool | None, suppressed: list[str] | None = None, forced: list[str] | None = None) -> dict:
    return {"opt_in": opt_in, "suppressed": suppressed, "forced": forced}


@pytest.mark.parametrize(
    ("report", "opt_in", "policy", "expected"),
    [
        # Older agents: only the policy is known.
        (None, True, {"onaccess.block": True}, P.ACTIVE),
        (None, False, {"onaccess.block": True}, P.REQUESTED_WITHOUT_OPT_IN),
        (None, None, {"onaccess.block": True}, P.REQUESTED_WITHOUT_OPT_IN),
        (None, True, {"onaccess.block": False, "response.kill_enabled": True}, P.DETECT_ONLY),  # audit mode
        (None, False, {}, P.DETECT_ONLY),
        # The agent's verdict decides.
        (_report(False, ["onaccess.block"], []), False, {}, P.REQUESTED_WITHOUT_OPT_IN),
        (_report(True, ["onaccess.block"], []), True, {"onaccess.block": True}, P.REQUESTED_WITHOUT_OPT_IN),
        (_report(False, [], []), False, {"onaccess.block": True}, P.DETECT_ONLY),  # e.g. the package vetoes it
        (_report(True, [], []), True, {"isolation.auto_enabled": True}, P.ACTIVE),
        (_report(True, [], []), True, {}, P.DETECT_ONLY),
        (_report(False, [], ["response.kill_enforce"]), False, {}, P.ACTIVE),  # forced: outside the gate
        (_report(None, None, []), True, {"onaccess.block": True}, P.ACTIVE),  # nothing usable: inferred
    ],
)
def test_decide(report, opt_in, policy, expected):
    assert P.decide(report, opt_in=opt_in, policy_flags=policy) == expected


# ------------------------------------------------------------------------------ device page


def _status(gw, device: dict, prevention: str = "", rev: str = "") -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="t" softwareVersion="3.0.0"/>'
        f"<deviceId>{device['device_id']}</deviceId><tenantId>{device['tenant_id']}</tenantId>"
        '<sensorHealth state="connected" programsLoaded="12" programsAttached="12"/>'
        f'<policy revApplied="{rev}" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" '
        f'bytesSaved="0" rollbacks="0" chunkKinds="{ALL_KINDS}"{prevention}/></cs:computerStatus>'
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def _set_flags(device: dict, flags: dict[str, bool], *, signed_rev: str | None = None) -> None:
    """Point the device's manifest at a ``feature_flags`` chunk with these flags (the compiler's job, done here)."""
    blob = json.dumps(flags, sort_keys=True, separators=(",", ":")).encode()
    sha = hashlib.sha256(blob).hexdigest()
    with session_scope() as db:
        if db.get(PolicyChunk, sha) is None:
            db.add(PolicyChunk(sha256=sha, kind="feature_flags", size=len(blob), content=blob))
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        others = [c for c in manifest.chunks if c["kind"] != "feature_flags"]
        manifest.chunks = [*others, {"kind": "feature_flags", "sha256": sha, "size": len(blob)}]
        if signed_rev is not None:
            manifest.status, manifest.rev = "signed", signed_rev


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    api.get("/api/policies", headers=auth(admin))  # base policies exist
    host = enroll(gw, make_enrollment_token(tenant), hostname="web-1")
    return {"admin": admin, "host": host}


def _prevention(api, org) -> dict | None:
    r = api.get(f"/api/devices/{org['host']['device_id']}", headers=auth(org["admin"]))
    assert r.status_code == 200, r.text
    return r.json()["prevention"]


def test_the_device_page_shows_the_effective_prevention(api, gw, org):
    host = org["host"]
    # Before any policy: the agent package leaves prevention to the cloud, so it only detects.
    view = _prevention(api, org)
    assert view["state"] == P.DETECT_ONLY and view["source"] == "none" and view["requested"] == []

    # An older agent (no prevention attributes) under the recommended policy, which carries the acceptance (#31).
    _status(gw, host)
    view = _prevention(api, org)
    assert view["state"] == P.ACTIVE and view["source"] == "policy" and view["opt_in"] is True
    recommended = T.recommended("threat_protection")["flags"]
    assert view["requested"] == [f for f in FLAGS if recommended[f]] and "onaccess.block" in view["requested"]
    assert view["suppressed"] is None and view["forced_by_package"] is None
    assert view["applied"] is None  # nothing signed yet

    # A policy that asks for prevention without the acceptance: inferred "pedida sem aceite".
    _set_flags(
        host, {"onaccess.block": True, "response.kill_enforce": True, "prevention.opt_in": False}, signed_rev="7"
    )
    view = _prevention(api, org)
    assert view["state"] == P.REQUESTED_WITHOUT_OPT_IN and view["opt_in"] is False
    assert view["requested"] == ["onaccess.block", "response.kill_enforce"]
    assert view["policy_rev"] == "7" and view["applied"] is False

    # The agent of pacote 5 says it itself (contract §4), byte for byte as policy.rs writes it.
    attrs = (
        ' preventionOptIn="false" preventionRequestedWithoutOptIn="onaccess.block,response.kill_enforce"'
        ' preventionForcedByPackage=""'
    )
    _status(gw, host, attrs, rev="7")
    view = _prevention(api, org)
    assert view["state"] == P.REQUESTED_WITHOUT_OPT_IN and view["source"] == "agent" and view["applied"] is True
    assert view["suppressed"] == ["onaccess.block", "response.kill_enforce"] and view["forced_by_package"] == []

    # Acceptance on: nothing suppressed, prevention acts.
    _set_flags(host, {"onaccess.block": True, "prevention.opt_in": True})
    _status(gw, host, ' preventionOptIn="true" preventionRequestedWithoutOptIn="" preventionForcedByPackage=""')
    assert _prevention(api, org)["state"] == P.ACTIVE

    # Nothing asked: detection only (the contract's "prevenção não pedida").
    _set_flags(host, {"onaccess.block": False, "prevention.opt_in": False})
    _status(gw, host, ' preventionOptIn="false" preventionRequestedWithoutOptIn="" preventionForcedByPackage=""')
    assert _prevention(api, org)["state"] == P.DETECT_ONLY

    # A package outside the standard forces a prevention flag: active, and the console says so.
    _status(
        gw,
        host,
        ' preventionOptIn="false" preventionRequestedWithoutOptIn="" preventionForcedByPackage="onaccess.block"',
    )
    view = _prevention(api, org)
    assert view["state"] == P.ACTIVE and view["forced_by_package"] == ["onaccess.block"]


def test_windows_devices_have_no_indicator(api, gw, org):
    _status(gw, org["host"])
    with session_scope() as db:
        db.get(Device, uuid.UUID(org["host"]["device_id"])).os = "windows"
    assert _prevention(api, org) is None
