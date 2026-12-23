"""A política de captura das conversas chega ao agente Windows (contrato C1) e a console diz onde ela vale.

O agente que anuncia ``<policy aiConversationPolicy="1">`` sem ``appControlPolicyVersions`` recebe um ``app_control``
v2 reduzido: a captura resolvida para o host e nada que imponha. Dados fictícios.
"""

import json
import uuid
from typing import Any

import pytest
from sqlalchemy import update

from openedr import ai_governance_policy as gp
from openedr.db import session_scope
from openedr.models import Device, DeviceGroup, DevicePolicy
from openedr.policy import compiler
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_conversations import _app_control as _doc
from tests.test_ai_governance_delivery import _app_control, _manifest
from tests.test_vendor_revocations import _sign_until_settled, keyrings_tmp  # noqa: F401
from tests.test_windows_agent import needs_signer, real_signer  # noqa: F401

CAPTURE = "/api/ai/conversations/capture"
WINDOWS = 'chunkKinds="updating" aiConversationPolicy="1"'
WAITING = '<aiConversations v="1" sources="transcript" policy="waiting"/>'


def _status(gw, device: dict[str, Any], policy: str, extra: str = "", os_name: str = "Windows 11 Pro") -> None:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta softwareVersion="1.0.0" timestamp="2026-12-22T12:00:00Z"/>'
        f"<operatingSystem>{os_name}</operatingSystem><isServer>false</isServer>"
        f"<policy {policy}/>{extra}</cs:computerStatus>"
    ).encode()
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=body,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def _get_policy(gw, device: dict[str, Any]):
    return gw.get(
        f"/devices/{device['device_id']}/policy", headers={"Authorization": f"Bearer {device['session_bearer']}"}
    )


def _signed(device: dict[str, Any], rev: str) -> None:
    with session_scope() as db:
        db.execute(
            update(DevicePolicy)
            .where(DevicePolicy.device_id == uuid.UUID(device["device_id"]))
            .values(status="signed", rev=rev, document={"manifest": {}})
        )


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    return {
        "tenant": tenant,
        "token": make_enrollment_token(tenant),
        "admin": login(api, make_user(tenant, "admin")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }


def _save(api, org, section: dict[str, Any] | None, groups: list[dict[str, Any]] | None = None, v: int = 2) -> None:
    body = {**_doc(section, groups, v), "rev": f"rev-{uuid.uuid4().hex[:8]}"}
    r = api.post("/api/ai/governance/policy", json={"document": body}, headers=auth(org["admin"]))
    assert r.status_code in (200, 201), r.text


def test_the_windows_agent_gets_the_capture_and_nothing_that_enforces(api, gw, org):
    device = enroll(gw, org["token"], hostname="estacao-win-01")
    section = {"mode": "full", "exclusions": [{"id": "x1", "mode": "off", "users": ["diretoria"]}]}
    with session_scope() as db:
        db.add(DeviceGroup(tenant_id=org["tenant"], name="Juridico", kind="static"))
        db.execute(update(Device).where(Device.id == uuid.UUID(device["device_id"])).values(group_name="Juridico"))
    _save(api, org, section, [{"id": "g", "group": "Juridico", "mode": "metadata"}])
    _status(gw, device, 'chunkKinds="updating"')
    assert _app_control(device["device_id"]) is None  # an agent before the contract: nothing it cannot read
    _status(gw, device, WINDOWS)  # the announcement alone recompiles, with or without the kind in chunkKinds
    doc = _app_control(device["device_id"])
    assert set(doc) == {"v", "rev", "mode", "governance"} and (doc["v"], doc["mode"]) == (2, "off")
    gov = doc["governance"]
    assert set(gov) == {"mode", "unknown", "contingency", "conversation_capture"} and gov["mode"] == "off"
    assert set(gov["unknown"].values()) == {"allow"}
    # the group reduction is resolved for this host, and the exclusions go along
    assert gov["conversation_capture"]["mode"] == "metadata"
    assert gov["conversation_capture"]["exclusions"] == section["exclusions"]
    gp.validate(doc)
    # the console does not turn that into governance
    view = api.get("/api/ai/governance/policy", headers=auth(org["analyst"])).json()["delivery"][0]
    assert (view["state"], view["delivers"], view["conversation_only"]) == ("not_announced", None, True)


def test_an_agent_that_reads_app_control_keeps_the_whole_document():
    device = Device(status_snapshot={"policy": {"aiConversationPolicy": "1", "appControlPolicyVersions": "1,2"}})
    assert compiler.conversation_policy_only(device) is False
    for raw in ("0", "", "2", "sim"):
        assert not compiler.conversation_policy_only(Device(status_snapshot={"policy": {"aiConversationPolicy": raw}}))


def test_group_reductions_reach_windows_even_with_a_v1_document(api, gw, org):
    device = enroll(gw, org["token"], hostname="estacao-win-01")
    with session_scope() as db:
        db.add(DeviceGroup(tenant_id=org["tenant"], name="default", kind="static"))
    _save(api, org, None, [{"id": "g", "group": "default", "mode": "off"}], v=1)
    _status(gw, device, WINDOWS)
    assert _app_control(device["device_id"])["governance"]["conversation_capture"]["mode"] == "off"


def test_a_pending_capture_policy_is_never_answered_as_nothing_changed(api, gw, org):
    """O agente trata "nada mudou" como "a plataforma não tem política" e captura tudo: com um ``off`` esperando a
    assinatura, a resposta é 503."""
    device = enroll(gw, org["token"], hostname="estacao-win-01")
    _save(api, org, {"mode": "off"})
    _status(gw, device, WINDOWS, WAITING)
    r = _get_policy(gw, device)
    assert r.status_code == 503 and r.headers["Retry-After"] == "15"
    _signed(device, "r-1")
    assert _get_policy(gw, device).status_code == 200
    # once it applied a policy, a later pending manifest is the usual "Same": the last one holds
    _status(gw, device, WINDOWS + ' revApplied="r-1"', WAITING.replace("waiting", "signed"))
    _save(api, org, {"mode": "metadata"})
    assert _manifest(device["device_id"]).status == "pending"
    assert _get_policy(gw, device).json() == {"res": "Same"}


def test_linux_also_waits_for_the_signature_of_its_first_capture(api, gw, org):
    """O agente Linux que acabou de ler a captura também adota ``full`` com um "nada mudou": até a primeira captura
    dele ser assinada, 503. Depois, a última válida continua, e uma troca pendente é o "nada mudou" de sempre."""
    device = enroll(gw, org["token"], hostname="estacao-linux-01")
    before = 'chunkKinds="app_control" appControlPolicyVersions="1,2"'
    linux = f'{before} aiConversationCapture="1"'

    def status(policy: str) -> None:
        _status(gw, device, policy, os_name="Debian GNU/Linux 12")

    def sign(rev: str) -> None:
        _signed(device, rev)
        with session_scope() as db:
            row = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
            row.document = {"manifest": {"chunks": row.chunks}}

    _save(api, org, {"mode": "off"})
    status(before)
    assert _get_policy(gw, device).json() == {"res": "Same"}, "agente anterior à captura: nada a esperar"
    sign("r-1")
    status(linux)  # a versão nova do agente: o manifesto assinado ainda é o da antiga, sem a captura
    assert _manifest(device["device_id"]).status == "pending"
    assert _get_policy(gw, device).status_code == 503
    sign("r-2")
    assert _get_policy(gw, device).status_code == 200
    _save(api, org, {"mode": "metadata"})
    assert _manifest(device["device_id"]).status == "pending"
    assert _get_policy(gw, device).json() == {"res": "Same"}


def test_without_a_saved_policy_nothing_is_sent_and_nothing_waits(api, gw, org):
    device = enroll(gw, org["token"], hostname="estacao-win-01")
    _status(gw, device, WINDOWS, WAITING)
    assert _app_control(device["device_id"]) is None
    assert _get_policy(gw, device).status_code == 200


def test_the_privacy_view_says_where_the_choice_holds(api, gw, org):
    hosts = {
        name: enroll(gw, org["token"], hostname=name)
        for name in ("a-win-novo", "b-win-antigo", "c-win-sem-captura", "d-linux", "e-win-espera")
    }
    _save(api, org, {"mode": "off"})
    _status(gw, hosts["a-win-novo"], WINDOWS)
    _signed(hosts["a-win-novo"], "r-1")
    _status(gw, hosts["a-win-novo"], WINDOWS + ' revApplied="r-1"', WAITING.replace("waiting", "signed"))
    _status(gw, hosts["b-win-antigo"], 'chunkKinds="updating"', WAITING.replace("waiting", "default"))
    _status(gw, hosts["c-win-sem-captura"], 'chunkKinds="updating"')
    linux = 'chunkKinds="app_control" appControlPolicyVersions="1,2" aiConversationCapture="1"'
    _status(gw, hosts["d-linux"], linux, os_name="Debian GNU/Linux 12")
    _status(gw, hosts["e-win-espera"], WINDOWS, WAITING)
    body = api.get(CAPTURE, headers=auth(org["analyst"])).json()
    assert body["section"]["mode"] == "off"
    assert body["hosts"] == {
        "total": 5,
        "applying": 1,
        "waiting": 2,
        "unsupported": 1,
        "no_capture": 1,
        "by_os": {
            "linux": {"applying": 0, "waiting": 1, "unsupported": 0, "no_capture": 0},
            "windows": {"applying": 1, "waiting": 1, "unsupported": 1, "no_capture": 1},
        },
    }
    assert [h["hostname"] for h in body["unsupported_hosts"]] == ["b-win-antigo"]
    assert body["windows_hosts"] == {"total": 4, "honoring": 2, "not_honoring": 2}
    stranger = login(api, make_user(make_tenant(), "analyst")[1])
    assert api.get(CAPTURE, headers=auth(stranger)).json()["hosts"]["total"] == 0


@needs_signer
def test_the_real_signer_signs_the_reduced_document(api, gw, org, keyrings_tmp, real_signer):  # noqa: F811
    """O assinador confere o chunk com o parser estrito do agente (vendorizado) antes de assinar."""
    env, _ = real_signer
    device = enroll(gw, org["token"], hostname="estacao-win-01")
    _save(api, org, {"mode": "off"})
    _status(gw, device, WINDOWS, WAITING)
    _sign_until_settled(env, uuid.UUID(device["device_id"]))
    row = _manifest(device["device_id"])
    assert (row.status, row.error) == ("signed", None), row.error
    assert "app_control" in {c["kind"] for c in row.document["manifest"]["chunks"]}
    assert json.loads(json.dumps(_get_policy(gw, device).json())) == row.document
