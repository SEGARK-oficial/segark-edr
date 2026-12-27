"""Controle de aplicativos nativo do Windows (contrato do agente ``controle-aplicativos.md`` §4.4.1;
``openedr/app_control_native.py``).

Quem anuncia ``appControlNative="1"`` recebe o ``app_control`` inteiro (v1/v2, nunca a v3), com a captura das conversas
dentro; o Windows que não anuncia segue com os bytes de antes. O estado vem em números e códigos, e o que não se lê é
descartado sem recusar o contato. Dados fictícios.
"""

import time
import uuid
from typing import Any

import pytest

from openedr import ai_governance_policy as gp
from openedr import app_control_native, exec_trust
from openedr.db import session_scope
from openedr.models import Device, DeviceGroup
from openedr.policy import compiler
from tests import agent_rows as ar
from tests.conftest import auth, enroll
from tests.test_ai_capture_windows import WAITING, WINDOWS, _get_policy, _save, _signed, _status, org  # noqa: F401
from tests.test_ai_governance_active import _doc, _post
from tests.test_ai_governance_delivery import _app_control, _manifest

NATIVE = (
    'chunkKinds="updating,app_control" aiConversationPolicy="1" appControlNative="1" appControlPolicyVersions="1,2"'
)
STATE = (
    ' appControlNativePhase="audit" appControlNativeDenials="12"'
    ' appControlNativeSkipped="command_line_only=3 hash_not_seen=1 other=4" appControlNativeHold="smart_app_control"'
)


def _device(gw, org, attributes: str = NATIVE, hostname: str = "estacao-win-01") -> dict[str, Any]:  # noqa: F811
    device = enroll(gw, org["token"], hostname=hostname)
    _status(gw, device, attributes)
    return device


def _publish(api, org, doc: dict[str, Any]) -> None:  # noqa: F811
    r = api.post("/api/ai/governance/policy", json={"document": doc}, headers=auth(org["admin"]))
    assert r.status_code == 201, r.text


def _view(api, org, device: dict[str, Any]) -> dict[str, Any] | None:  # noqa: F811
    r = api.get(f"/api/devices/{device['device_id']}", headers=auth(org["analyst"]))
    assert r.status_code == 200, r.text
    return r.json()["app_control_native"]


def test_the_native_host_gets_the_whole_document_and_the_others_the_bytes_of_today(api, gw, org):  # noqa: F811
    doc = _doc()
    doc["rules"] = [{"id": "nega", "action": "block", "match": {"path_prefix": "C:\\Ferramentas\\"}}]
    doc["governance"]["conversation_capture"] = {"mode": "metadata"}
    _publish(api, org, doc)
    native = _device(gw, org)
    plain = _device(gw, org, WINDOWS, "estacao-win-02")
    got = _app_control(native["device_id"])
    capture = got["governance"].pop("conversation_capture")
    want = {**doc, "governance": {k: v for k, v in doc["governance"].items() if k != "conversation_capture"}}
    assert got == want and capture["mode"] == "metadata"
    # sem o anúncio: o documento reduzido de sempre, byte a byte
    reduced = _app_control(plain["device_id"])
    assert compiler.canonical_bytes(reduced) == compiler.canonical_bytes(
        compiler.conversation_only_chunk(doc["rev"], capture)
    )
    hosts = {
        d["hostname"]: d for d in api.get("/api/ai/governance/policy", headers=auth(org["analyst"])).json()["delivery"]
    }
    seen = hosts["estacao-win-01"]
    assert (seen["delivers"], seen["conversation_only"], seen["state"]) == (2, False, "signing")
    # ganchos, gateway e broker não existem no Windows: a console não diz que a governança vale ali
    assert seen["governance"] == "not_applicable" and seen["app_control_native"]["phase"] is None
    assert hosts["estacao-win-02"]["app_control_native"] is None


def test_the_capture_choice_survives_a_v1_document(api, gw, org):  # noqa: F811
    native = _device(gw, org)
    with session_scope() as db:
        db.add(DeviceGroup(tenant_id=org["tenant"], name="default", kind="static"))
    _save(api, org, None, [{"id": "g", "group": "default", "mode": "off"}], v=1)
    got = _app_control(native["device_id"])
    assert got["v"] == 2 and got["governance"]["mode"] == "off"
    assert got["governance"]["conversation_capture"]["mode"] == "off"
    assert "conversation_capture_groups" not in got
    gp.validate(got)
    view = api.get("/api/ai/governance/policy", headers=auth(org["analyst"])).json()["delivery"][0]
    assert (view["delivers"], view["state"], view["governance"]) == (1, "signing", "absent")


def test_a_pending_capture_policy_waits_on_the_native_host_too(api, gw, org):  # noqa: F811
    _save(api, org, {"mode": "off"})
    device = enroll(gw, org["token"], hostname="estacao-win-01")
    _status(gw, device, NATIVE, WAITING)
    assert _get_policy(gw, device).status_code == 503
    _signed(device, "r-1")
    assert _get_policy(gw, device).status_code == 200
    hosts = api.get("/api/ai/conversations/capture", headers=auth(org["analyst"])).json()["windows_hosts"]
    assert (hosts["honoring"], hosts["not_honoring"]) == (1, 0)


def test_the_v3_never_goes_to_windows():
    policy = {"appControlNative": "1", "appControlPolicyVersions": "1,2,3"}
    device = Device(os="windows", status_snapshot={"policy": policy})
    assert compiler.app_control_versions_announced(device) == frozenset({1, 2})
    linux = Device(os="linux", status_snapshot={"policy": policy})
    assert compiler.app_control_versions_announced(linux) == frozenset({1, 2, 3})
    assert app_control_native.report(linux) is None


def test_the_announcement_recompiles_the_device(api, gw, org):  # noqa: F811
    _publish(api, org, _doc())
    device = _device(gw, org, WINDOWS)
    before = _manifest(device["device_id"]).chunks
    _status(gw, device, NATIVE)
    assert _manifest(device["device_id"]).chunks != before
    _status(gw, device, WINDOWS)
    assert _manifest(device["device_id"]).chunks == before


def test_the_state_is_shown_and_what_cannot_be_read_is_dropped(api, gw, org):  # noqa: F811
    device = _device(gw, org, NATIVE + STATE)
    assert _view(api, org, device) == {
        "phase": "audit",
        "denials": 12,
        "skipped": [
            {"code": "command_line_only", "items": 3},
            {"code": "hash_not_seen", "items": 1},
            {"code": "other", "items": 4},
        ],
        "hold": "smart_app_control",
    }
    # vazio = tudo traduzido; ausente = não há política a traduzir
    _status(gw, device, f'{NATIVE} appControlNativePhase="enforced" appControlNativeSkipped=""')
    assert _view(api, org, device) == {"phase": "enforced", "denials": None, "skipped": [], "hold": None}
    # malformado: o contato é aceito, o resto fica
    bad = (
        ' appControlNativePhase="bloqueando" appControlNativeDenials="100001"'
        ' appControlNativeSkipped="hash_not_seen=1 C:\\x=2" appControlNativeHold="Texto Livre"'
    )
    _status(gw, device, f'{NATIVE}{bad} revApplied="r-9"')
    assert _view(api, org, device) == {"phase": None, "denials": None, "skipped": None, "hold": None}
    with session_scope() as db:
        policy = db.get(Device, uuid.UUID(device["device_id"])).status_snapshot["policy"]
    assert policy["revApplied"] == "r-9" and not [k for k in policy if k.startswith("appControlNative") and len(k) > 16]
    # quem não anuncia não tem estado, mesmo que mande os atributos
    _status(gw, device, WINDOWS + STATE)
    assert _view(api, org, device) is None


@pytest.mark.parametrize(
    ("name", "raw"),
    [
        ("Phase", ""),
        ("Phase", "Audit"),
        ("Denials", "-1"),
        ("Denials", "1.5"),
        ("Denials", "9" * 40),
        ("Denials", "²"),
        ("Skipped", "a=1 " * 80),
        ("Skipped", "a"),
        ("Skipped", "a=1,b=2"),
        ("Skipped", f"{'a' * 41}=1"),
        ("Hold", ""),
        ("Hold", "a" * 41),
        ("Hold", "<b>"),
    ],
)
def test_malformed_values_never_reach_the_snapshot(name, raw):
    policy = {"chunkKinds": "app_control", f"appControlNative{name}": raw}
    app_control_native.clean(policy)
    assert policy == {"chunkKinds": "app_control"}


def test_the_native_events_enter_without_a_user(gw, org):  # noqa: F811
    device = _device(gw, org)
    now = int(time.time())
    base = {
        "schema": "1",
        "kind": "app_control",
        "path": "C:\\Users\\ana\\renomeado.exe",
        "threat_name": "Codex CLI",
        "app_id": "codex_cli",
        "app_category": "ai_agent",
        "app_action": "block",
        "app_decision_source": "group_default",
        "event_ts": str(now),
    }
    seen = {"app_event": "would_block", "app_enforcement": "observation", "result": "would_block"}
    denied = {"app_event": "blocked", "app_enforcement": "prevention", "result": "blocked"}
    rows = [
        {**base, **seen, "event_id": "win-appctl-1", "app_evidence": "windows_app_control:3076;original_filename"},
        {**base, **denied, "event_id": "win-appctl-2", "app_evidence": "windows_app_control:3077;hash"},
    ]
    _post(gw, device, [ar.item("av_events", r, now) for r in rows], 1)
    with session_scope() as db:
        got = exec_trust.enforcement_summary(db, org["tenant"])
    assert [(d["hostname"], d["prevention"], d["observation"], d["mismatched"]) for d in got] == [
        ("estacao-win-01", 1, 1, 0)
    ]
