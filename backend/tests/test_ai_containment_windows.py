"""Contenção da instância de IA no Windows (contrato C2): decide o anúncio do agente, não o sistema operacional.

Dados fictícios (hosts, usuários e caminhos inventados para o teste).
"""

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import update

from openedr import ai_containment
from openedr.actions import KillProcessPayload, kill_result_summary, platform_payload_error
from openedr.db import session_scope
from openedr.models import Device
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_ai_governance import _action, _create, _observation, _post, _result

PID, START = 4321, 133_000_000_000_000_001  # past 2^53: a JSON number would lose the last digit in a browser
INSTANCE = f"win:{PID}:{START}"
EXE = r"C:\Program Files\Agente Fictício\agente.exe"
CAPS = {"schema": "1", "responseV1": "true", "liveQuery": "true"}
ANNOUNCED = {"aiInstanceContainment": "1", "aiConversationPolicy": "1"}


def _windows(device_id: str, policy: dict[str, str], caps: dict[str, str] = CAPS) -> None:
    with session_scope() as db:
        db.execute(
            update(Device)
            .where(Device.id == uuid.UUID(device_id))
            .values(status_snapshot={"policy": policy, "capabilities": caps}, os="windows")
        )


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="estacao-win-01")
    _windows(device["device_id"], ANNOUNCED)
    _post(gw, device, [_observation("b-1-1", instance=INSTANCE)], batch_id=1)
    return {
        "tenant": tenant,
        "device": device,
        "first": login(api, make_user(tenant, "responder")[1]),
        "second": login(api, make_user(tenant, "responder")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }


def _data(order_id: str, *, confirmed: bool | None = None) -> dict[str, Any]:
    proc: dict[str, Any] = {"pid": PID, "ppid": 900, "startTime": str(START), "exe": EXE, "killed": False}
    if confirmed is not None:
        proc.update(killed=True, confirmed=confirmed)
    return {
        "dryRun": confirmed is None,
        "tree": True,
        "executed": confirmed is not None,
        "processes": [proc],
        "scope": "ai_instance",
        "instance": INSTANCE,
        "app": {"name": "Agente fictício", "category": "ai_agent"},
        "orderId": order_id,
        **({"confirmed": int(confirmed)} if confirmed is not None else {}),
    }


def test_a_windows_instance_is_contained_with_four_eyes(api, gw, org):
    queued = api.get("/api/ai/instances?days=7", headers=auth(org["analyst"])).json()["items"]
    assert [(i["instance"], i["pid"], i["containment"]["supported"]) for i in queued] == [(INSTANCE, PID, True)]
    r = _create(api, org)
    assert r.status_code == 201, r.text
    order = r.json()
    assert order["start_time"] == str(START)
    plan = _action(order["plan"]["action"]["id"])
    assert {k: v for k, v in plan.payload.items() if k != "operator"} == {
        "pid": PID,
        "startTime": str(START),
        "tree": True,
        "scope": "ai_instance",
        "instance": INSTANCE,
        "orderId": order["id"],
        "dryRun": True,
    }
    _post(gw, org["device"], [_result(str(plan.id), "success", _data(order["id"]))], batch_id=2)
    url = f"/api/ai/containments/{order['id']}"
    view = api.get(url, headers=auth(org["first"])).json()
    assert view["state"] == "awaiting_approval" and view["plan"]["processes"][0]["startTime"] == str(START)
    approval = {"device_id": view["device"]["id"], "instance": INSTANCE, "plan_digest": view["plan"]["digest"]}
    # four eyes, as on Linux: never the requester
    assert api.post(f"{url}/approve", json=approval, headers=auth(org["first"])).status_code in (403, 409)
    assert api.post(f"{url}/approve", json=approval, headers=auth(org["second"])).status_code == 200
    view = api.post(f"{url}/execute", headers=auth(org["first"])).json()
    done = _action(view["execution"]["action"]["id"])
    assert done.payload["expectExe"] == EXE and "dryRun" not in done.payload
    _post(gw, org["device"], [_result(str(done.id), "success", _data(order["id"], confirmed=True))], batch_id=3)
    view = api.get(url, headers=auth(org["first"])).json()
    assert view["state"] == "confirmed" and view["receipt"]["confirmed"] == 1


def test_only_the_announcement_opens_the_containment(api, org):
    device_id = org["device"]["device_id"]
    url = f"/api/devices/{device_id}/ai"
    assert api.get(url, headers=auth(org["analyst"])).json() == {
        "os": "windows",
        "app_control_versions": None,
        "inventory_supported": True,
        "inventory_mode": "on_demand",
        "containment": {"supported": True, "code": None, "text": None},
    }
    for policy, caps in (({"aiConversationPolicy": "1"}, CAPS), (ANNOUNCED, {"schema": "1"})):
        _windows(device_id, policy, caps)
        r = _create(api, org)
        assert r.status_code == 409 and r.json()["error"]["code"] == "ai_containment_agent_too_old"
    assert api.get(url, headers=auth(org["analyst"])).json()["inventory_supported"] is False
    # an instance of the other platform never becomes a payload
    _windows(device_id, ANNOUNCED)
    with session_scope() as db:
        db.execute(update(Device).where(Device.id == uuid.UUID(device_id)).values(os="linux"))
    r = _create(api, org)
    assert r.status_code == 409 and r.json()["error"]["code"] == "ai_containment_invalid_instance"


def test_hooks_gateway_and_lock_stay_linux_only(api, org):
    from openedr import ai_governance

    _windows(org["device"]["device_id"], {**ANNOUNCED, "aiGovernance": "1", "aiGatewayLock": "1"})
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(org["device"]["device_id"]))
        for kind in ("approval", "lock"):
            cap = ai_governance.capability(device, kind)
            assert cap["code"] == "unsupported_os" and "Linux" in cap["text"]


def _payload(**extra: Any) -> dict[str, Any]:
    return {"pid": PID, "startTime": str(START), "tree": True, "scope": "ai_instance", "instance": INSTANCE, **extra}


def test_the_payload_is_checked_per_platform():
    KillProcessPayload.model_validate(_payload(expectExe=EXE))
    for bad in ({"expectExe": "/usr/bin/x"}, {"expectExe": r"C:\a\b:fluxo"}, {"expectExe": "C:\\a\nb"}, {"pid": 4322}):
        with pytest.raises(ValidationError):
            KillProcessPayload.model_validate(_payload(**bad))
    assert platform_payload_error("windows", "CORE", "KillProcess", _payload()) is None
    assert platform_payload_error("linux", "CORE", "KillProcess", _payload()) is not None
    linux = {"pid": 4242, "startTime": 90012, "tree": True, "scope": "ai_instance", "instance": "1a2b3c4d:4242:90012"}
    assert platform_payload_error("linux", "CORE", "KillProcess", linux) is None
    assert platform_payload_error("windows", "CORE", "KillProcess", linux) is not None
    assert platform_payload_error("windows", "CORE", "KillProcess", _payload(startTime=START)) is not None
    assert platform_payload_error("windows", "CORE", "KillProcess", _payload(pid=4)) is not None
    # without the scope, the tree stays refused on Windows
    assert platform_payload_error("windows", "CORE", "KillProcess", {"pid": 99, "startTime": "1", "tree": True})


def test_the_receipt_keeps_one_form_of_the_start_time():
    as_text, as_number = _data("o"), _data("o")
    as_number["processes"][0]["startTime"] = START
    got = [kill_result_summary(json.dumps(d))["processes"][0]["startTime"] for d in (as_text, as_number)]
    assert got == [str(START), str(START)]
    as_text["processes"][0].update(startTime="90012", ppid="7")
    assert kill_result_summary(json.dumps(as_text))["processes"][0]["startTime"] == 90012
    as_text["processes"][0]["startTime"] = "-1; x"
    assert "startTime" not in kill_result_summary(json.dumps(as_text))["processes"][0]


def test_processes_left_out_of_the_receipt_are_never_confirmed_by_omission():
    """The Windows agent drops the end of a list that would not fit the result and counts it in ``processesOmitted``."""
    order = SimpleNamespace(cancelled_at=None, approved_at=None)
    plan = SimpleNamespace(state="succeeded", result={})

    def execution(confirmed: int) -> SimpleNamespace:
        data = {**_data("o-1", confirmed=True), "processesOmitted": 3, "confirmed": confirmed}
        data["processes"][0]["late"] = True
        kill = kill_result_summary(json.dumps(data))
        assert kill is not None and kill["processes_total"] == 4 and kill["processes"][0]["late"] is True
        return SimpleNamespace(state="succeeded", result={"kill": kill}, delivered_at=None)

    assert ai_containment.order_state(order, plan, execution(1)) == "partial"
    assert ai_containment.order_state(order, plan, execution(4)) == "confirmed"


def test_the_receipt_counts_every_process_and_tells_the_spared_service():
    """Recibo do Linux (contrato resposta-remota): a lista para em 256; ``total``, ``spared`` e ``complete`` contam."""
    order = SimpleNamespace(cancelled_at=None)

    def execution(state: str, **data):
        body = {"dryRun": False, "tree": True, "executed": True, "scope": "ai_instance", **data}
        kill = kill_result_summary(json.dumps(body))
        assert kill is not None
        return SimpleNamespace(state=state, result={"kill": kill}, delivered_at=None), kill

    procs = [{"pid": n, "startTime": n, "killed": True, "confirmed": True} for n in range(1, 300)]
    full, kill = execution("succeeded", processes=procs, total=1504, confirmed=1504, spared=0, complete=True)
    assert (kill["processes_total"], len(kill["processes"])) == (1504, 256)
    assert ai_containment.order_state(order, None, full) == "confirmed"
    short, _ = execution("succeeded", processes=procs, total=1504, confirmed=1500, spared=0, complete=True)
    assert ai_containment.order_state(order, None, short) == "partial"
    growing, _ = execution("succeeded", processes=procs[:2], total=2, confirmed=2, complete=False)
    assert ai_containment.order_state(order, None, growing) == "partial"
    # um serviço protegido dentro da árvore fica vivo: falha com recibo, nunca "confirmada"
    kept = [*procs[:3], {"pid": 9, "startTime": 9, "killed": False, "protected": "serviço crítico"}]
    spared, kill = execution("failed", processes=kept, total=4, confirmed=3, spared=1, alive=1, complete=True)
    assert kill["spared"] == 1 and ai_containment.order_state(order, None, spared) == "partial"
