"""Inventário de periféricos do controle de dispositivos (openedr/api/routes_device_control.py): os feeds do Windows
(``security_policy_events``, módulo device_control) e do Linux (``device_control``) normalizados para um vocabulário,
agregados por identidade, com os filtros ``device_id``/``key``/``result``, o cursor, os papéis e o tenant.

Os fixtures seguem o formato REAL do agente (não há capturas gravadas; o formato vem do código): Windows em
27_device_control/events.rs ``row`` + 13_cloud_agent/uploader.rs (``win_subject`` e ``journal_seq``, sem ``eid``; campo
vazio omitido; VID/PID em 4 hex maiúsculos) e Linux em 17_sensor_wire/usb_control.rs ``event_row`` (colunas sempre
presentes, ``""`` quando vazio; ``instance_id`` = nome no sysfs; o horário do item é o do ENVIO, o do evento em
``event_ts``)."""

import time
from datetime import UTC, datetime
from typing import Any

import pytest

from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_control_alerts import linux_device, win_device

KINGSTON = "usb:0951:1666:001a"
WEBCAM = "usb:046d:082d:"
SANDISK = "usb:0781:5581:4c530001"
BLUETOOTH = "bt:004c:2002:"
# Instance ids reais (ids.rs): USB com série real, USB com id gerado pelo Windows (série ausente) e Bluetooth.
WEBCAM_INSTANCE = r"USB\VID_046D&PID_082D\8&1A2B3C4D&0&2"
BT_INSTANCE = (
    r"BTHENUM\{0000110B-0000-1000-8000-00805F9B34FB}_VID&0001004C_PID&2002\7&1C4E5B46&0&00025B00C7B6_C00000000"
)


def _post(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int = 1) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _win(action: str, ts: int, seq: int, **cols: str) -> dict[str, Any]:
    """Item do uploader: o horário do item é o do journal (``time`` da linha), a chave é ``journal_seq``."""
    return ar.item(
        "security_policy_events", _omit_empty(win_device(action, journal_seq=str(seq), time=str(ts), **cols)), ts
    )


def _arrival(ts: int, seq: int, **cols: str) -> dict[str, Any]:
    """``connected`` do engine.rs: camada ``pnp``, acesso ``allow``, o modo e a revisão da política."""
    return _win("connected", ts, seq, device_layer="pnp", device_access="allow", **cols)


def _lin(event_type: str, event_ts: int, seq: int, sent: int, **cols: str) -> dict[str, Any]:
    """Item do agentd: ``timestamp`` = horário do envio (``sent``), o do evento em ``event_ts``."""
    return ar.item("device_control", linux_device(event_type, seq, event_ts=str(event_ts), **cols), sent)


WEBCAM_COLS = {
    "device_vid": "046D",
    "device_pid": "082D",
    "device_instance_id": WEBCAM_INSTANCE,
    "device_name": "Logitech Webcam C920",
    "device_category": "imaging",
}
WEBCAM_COLS_NO_SERIAL = {**WEBCAM_COLS, "device_serial": ""}  # o Windows não manda a série gerada: coluna omitida
SANDISK_COLS = {
    "device_vid": "0781",
    "device_pid": "5581",
    "device_serial": "4C530001",
    "device_instance_id": r"USB\VID_0781&PID_5581\4C530001",
    "device_name": "SanDisk Ultra",
}
BT_COLS = {
    "device_vid": "004C",
    "device_pid": "2002",
    "device_instance_id": BT_INSTANCE,
    "device_name": "AirPods",
    "device_category": "bluetooth_file_transfer",
    "device_bus": "bluetooth",
    "device_serial": "",  # o endereço do rádio não é série: coluna omitida
}


def _omit_empty(cols: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in cols.items() if v != ""}


def _win_item(action: str, ts: int, seq: int, cols: dict[str, str], **extra: str) -> dict[str, Any]:
    """Como ``_win``, mas com a coluna vazia OMITIDA (o ``put`` do agente) em vez de ``""``."""
    row = win_device(action, journal_seq=str(seq), time=str(ts), **cols, **extra)
    return ar.item("security_policy_events", _omit_empty(row), ts)


@pytest.fixture
def org(api, gw) -> dict[str, Any]:
    tenant = make_tenant()
    win = enroll(gw, make_enrollment_token(tenant), hostname="pc-win")
    lin = enroll(gw, make_enrollment_token(tenant), hostname="pc-lin")
    now = int(time.time()) - 600
    sent = now + 100  # o Linux envia depois: o item leva este horário, não o do evento
    _post(
        gw,
        win,
        [
            # a chegada e a decisão do mesmo Kingston: o mesmo segundo, `connected` primeiro no journal
            _arrival(now, 1, device_user=""),
            _win("blocked", now, 2),
            _win("write_denied", now + 20, 3, device_layer="minifilter", device_process=r"C:\Windows\explorer.exe"),
            _win("access_requested", now + 30, 4, device_user="CORP\\bia"),
            # a webcam sem série (id gerado pelo Windows): chegada e `would_block` em auditoria no mesmo segundo
            _win_item("connected", now + 40, 5, WEBCAM_COLS_NO_SERIAL, device_layer="pnp", device_access="allow"),
            _win_item(
                "would_block",
                now + 40,
                6,
                WEBCAM_COLS_NO_SERIAL,
                device_layer="audit",
                device_mode="audit",
                device_user="",
            ),
            # imposição que falhou (enforce): não é auditoria
            _win_item("would_block", now + 50, 7, SANDISK_COLS, device_layer="failed", detail="would_block: erro"),
            _win_item("blocked", now + 55, 8, BT_COLS, device_user=""),
            # um evento fora do vocabulário e um serviço qualquer não entram
            _win("service_started", now + 60, 9),
            ar.item(
                "security_policy_events", {"module": "applocker", "action": "blocked", "journal_seq": "10"}, now + 61
            ),
        ],
    )
    _post(
        gw,
        lin,
        [
            _lin("connected", now + 5, 1, sent),
            _lin("read_only", now + 15, 2, sent, exception_id="ex-1", layer="blkroset"),
            _lin("allowed_by_exception", now + 25, 3, sent, exception_id="ex-2"),
            # sem VID: a identidade é o instance_id (o nome do dispositivo no sysfs); auditoria de verdade
            _lin(
                "would_read_only",
                now + 35,
                4,
                sent,
                vendor_id="",
                product_id="",
                serial="",
                instance_id="3-2.1",
                name="",
                layer="none",
            ),
            # imposição que falhou no Linux: `reason` não vazio
            _lin(
                "would_block",
                now + 45,
                5,
                sent,
                vendor_id="",
                product_id="",
                serial="",
                instance_id="4-1",
                name="",
                layer="none",
                reason="no_interface_authorization",
            ),
        ],
    )
    return {
        "tenant": tenant,
        "win": win["device_id"],
        "lin": lin["device_id"],
        "win_dev": win,
        "lin_dev": lin,
        "now": now,
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "viewer": login(api, make_user(tenant, "viewer")[1]),
    }


def _devices(api, token: str, **params: Any) -> dict[str, Any]:
    r = api.get("/api/device-control/devices", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def _events(api, token: str, **params: Any) -> dict[str, Any]:
    r = api.get("/api/device-control/events", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def _at(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).timestamp())


def test_roles_below_analyst_are_refused(api, org):
    for path in ("/api/device-control/devices", "/api/device-control/events"):
        assert api.get(path).status_code == 401
        assert api.get(path, headers=auth(org["viewer"])).status_code == 403
        assert api.get(path, headers=auth(org["analyst"])).status_code == 200


def test_the_inventory_merges_both_feeds_by_identity(api, org):
    body = _devices(api, org["analyst"])
    assert body["truncated"] is False and body["from"] < body["to"]
    by_key = {i["key"]: i for i in body["items"]}
    assert set(by_key) == {KINGSTON, WEBCAM, SANDISK, BLUETOOTH, "inst:3-2.1", "inst:4-1"}

    kingston = by_key[KINGSTON]
    # o Windows grava VID/PID em maiúsculas e o Linux em minúsculas: a normalização os iguala
    assert (kingston["vid"], kingston["pid"], kingston["serial"].lower()) == ("0951", "1666", "001a")
    assert kingston["platforms"] == ["linux", "windows"] and kingston["hosts"] == 2
    # Windows: connected, blocked, write_denied, access_requested; Linux: connected, read_only, allowed_by_exception
    assert kingston["events"] == 7
    # o connected do Windows é chegada: só o do Linux (e a exceção) contam como allowed
    assert (kingston["blocked"], kingston["read_only"], kingston["audit"], kingston["allowed"]) == (2, 1, 0, 2)
    assert (kingston["requested"], kingston["not_enforced"]) == (1, 0)
    assert kingston["name"] == "Kingston DataTraveler 3.0" and kingston["category"] == "removable_storage"
    assert kingston["last_result"] == "requested" and kingston["last_device_id"] == org["win"]
    assert kingston["last_hostname"] == "pc-win" and kingston["last_user"] == "CORP\\bia"
    assert kingston["last_seen"].endswith("Z") or "+" in kingston["last_seen"]
    assert _at(kingston["last_seen"]) == org["now"] + 30  # o horário do evento (journal), não o do envio

    # sem série (id gerado pelo Windows): a chegada e a auditoria no mesmo segundo; o resultado é a decisão
    cam = by_key[WEBCAM]
    assert (cam["vid"], cam["pid"], cam["serial"], cam["name"], cam["category"]) == (
        "046d",
        "082d",
        "",
        "Logitech Webcam C920",
        "imaging",
    )
    assert (cam["events"], cam["audit"], cam["allowed"], cam["last_result"], cam["last_user"]) == (
        2,
        1,
        0,
        "audit",
        "CORP\\ana",
    )

    sandisk = by_key[SANDISK]
    assert (sandisk["not_enforced"], sandisk["audit"], sandisk["events"]) == (1, 0, 1)
    assert sandisk["last_result"] == "not_enforced" and sandisk["serial"] == "4C530001"

    # Bluetooth: outra chave que a de um USB com o mesmo VID/PID
    bt = by_key[BLUETOOTH]
    assert (bt["blocked"], bt["events"], bt["category"], bt["platforms"]) == (
        1,
        1,
        "bluetooth_file_transfer",
        ["windows"],
    )

    audited = by_key["inst:3-2.1"]
    assert (audited["vid"], audited["instance_id"], audited["platforms"], audited["audit"]) == (
        "",
        "3-2.1",
        ["linux"],
        1,
    )
    assert audited["last_hostname"] == "pc-lin" and audited["name"] == ""
    failed = by_key["inst:4-1"]
    assert (failed["not_enforced"], failed["audit"], failed["last_result"]) == (1, 0, "not_enforced")

    # mais recente primeiro
    assert [i["last_seen"] for i in body["items"]] == sorted((i["last_seen"] for i in body["items"]), reverse=True)
    assert set(kingston) == {
        "key",
        "vid",
        "pid",
        "serial",
        "instance_id",
        "name",
        "category",
        "platforms",
        "hosts",
        "events",
        "blocked",
        "read_only",
        "audit",
        "not_enforced",
        "allowed",
        "requested",
        "last_result",
        "last_seen",
        "last_device_id",
        "last_hostname",
        "last_user",
    }


def test_inventory_filters(api, org):
    token = org["analyst"]
    assert [i["key"] for i in _devices(api, token, q="WEBCAM")["items"]] == [WEBCAM]
    assert [i["key"] for i in _devices(api, token, q="082d")["items"]] == [WEBCAM]
    assert [i["key"] for i in _devices(api, token, q="001A")["items"]] == [KINGSTON]
    assert _devices(api, token, q="nenhum")["items"] == []
    assert [i["key"] for i in _devices(api, token, category="imaging")["items"]] == [WEBCAM]
    only_linux = _devices(api, token, device_id=org["lin"])["items"]
    assert {i["key"] for i in only_linux} == {KINGSTON, "inst:3-2.1", "inst:4-1"}
    kingston = next(i for i in only_linux if i["key"] == KINGSTON)
    assert (kingston["hosts"], kingston["platforms"], kingston["events"]) == (1, ["linux"], 3)
    assert kingston["allowed"] == 2 and kingston["last_result"] == "allowed"
    assert len(_devices(api, token, limit=1)["items"]) == 1
    assert _devices(api, token, limit=1)["truncated"] is True


def test_the_window(api, org):
    token = org["analyst"]
    assert _devices(api, token, days=1)["items"]
    for days in (0, 32, 90):
        r = api.get("/api/device-control/devices", params={"days": days}, headers=auth(token))
        assert r.status_code == 400, days
        r = api.get("/api/device-control/events", params={"days": days}, headers=auth(token))
        assert r.status_code == 400, days
    assert api.get("/api/device-control/devices", params={"days": 31}, headers=auth(token)).status_code == 200


def test_the_events_are_normalized_newest_first(api, org):
    items = _events(api, org["analyst"])["items"]
    assert len(items) == 13  # 8 do Windows, 5 do Linux; o que está fora do vocabulário não entra
    assert [i["observed_at"] for i in items] == sorted((i["observed_at"] for i in items), reverse=True)
    newest = items[0]
    # o do Windows (journal now+55) vem antes do Linux mais novo (event_ts now+45), que foi ENVIADO depois (now+100)
    assert newest["event"] == "blocked" and newest["platform"] == "windows" and newest["key"] == BLUETOOTH
    assert items[2]["event"] == "would_block" and items[2]["platform"] == "linux"
    assert _at(items[2]["observed_at"]) == org["now"] + 45
    assert set(newest) >= {
        "observed_at",
        "device_id",
        "hostname",
        "platform",
        "event",
        "result",
        "category",
        "vid",
        "pid",
        "serial",
        "instance_id",
        "name",
        "user",
        "exception_id",
        "access",
        "mode",
        "policy_rev",
        "layer",
        "reason",
        "key",
    }
    win = next(i for i in items if i["event"] == "access_requested")
    assert (win["user"], win["access"], win["mode"], win["policy_rev"]) == ("CORP\\bia", "block", "enforce", "r9")
    assert win["instance_id"] == r"USB\VID_0951&PID_1666\001A" and win["result"] == "requested"
    assert (win["layer"], win["reason"]) == ("pnp_disable", None)
    lin = next(i for i in items if i["event"] == "read_only")
    assert (lin["platform"], lin["result"], lin["exception_id"], lin["user"], lin["access"]) == (
        "linux",
        "read_only",
        "ex-1",
        None,
        None,
    )
    assert lin["hostname"] == "pc-lin" and lin["vid"] == "0951" and lin["policy_rev"] == "r9"
    assert (lin["layer"], lin["reason"], lin["instance_id"]) == ("blkroset", None, "1-2")
    failed_linux = next(i for i in items if i["event"] == "would_block" and i["platform"] == "linux")
    assert (failed_linux["result"], failed_linux["layer"], failed_linux["reason"]) == (
        "not_enforced",
        "none",
        "no_interface_authorization",
    )
    failed_win = next(i for i in items if i["key"] == SANDISK)
    assert (failed_win["result"], failed_win["layer"], failed_win["mode"]) == ("not_enforced", "failed", "enforce")
    audit = next(i for i in items if i["event"] == "would_block" and i["key"] == WEBCAM)
    assert (audit["result"], audit["layer"], audit["mode"]) == ("audit", "audit", "audit")
    # a chegada do Windows aparece, sem resultado (não é decisão); a do Linux é `allowed`
    arrivals = {i["platform"]: i for i in items if i["event"] == "connected" and i["key"] == KINGSTON}
    assert arrivals["windows"]["result"] == "" and arrivals["linux"]["result"] == "allowed"


@pytest.mark.parametrize(
    ("event", "result"),
    [
        ("blocked", "blocked"),
        ("write_denied", "blocked"),
        ("read_only", "read_only"),
        ("would_block", "audit"),
        ("would_read_only", "audit"),
        ("connected", "allowed"),  # só vale no Linux; no Windows é '' (testado pela API)
        ("allowed_by_exception", "allowed"),
        ("access_requested", "requested"),
    ],
)
def test_the_result_vocabulary(event, result):
    from openedr.api.routes_device_control import RESULT_OF

    assert RESULT_OF[event] == result


def test_event_filters(api, org):
    token = org["analyst"]
    by_key = _events(api, token, key=KINGSTON)["items"]
    assert len(by_key) == 7 and {i["vid"] for i in by_key} == {"0951"}
    assert sorted(i["event"] for i in _events(api, token, key=WEBCAM)["items"]) == ["connected", "would_block"]
    assert [i["event"] for i in _events(api, token, key="inst:3-2.1")["items"]] == ["would_read_only"]
    blocked = _events(api, token, result="blocked")["items"]
    assert sorted(i["event"] for i in blocked) == ["blocked", "blocked", "write_denied"]
    # connected e allowed_by_exception do Linux, allowed_by_exception... o connected do Windows não conta
    assert len(_events(api, token, result="allowed")["items"]) == 2
    assert sorted(i["key"] for i in _events(api, token, result="not_enforced")["items"]) == ["inst:4-1", SANDISK]
    assert [i["key"] for i in _events(api, token, result="audit")["items"]] == [WEBCAM, "inst:3-2.1"]
    assert {i["platform"] for i in _events(api, token, device_id=org["lin"])["items"]} == {"linux"}
    assert len(_events(api, token, device_id=org["lin"])["items"]) == 5
    assert len(_events(api, token, device_id=org["lin"], key=KINGSTON, result="allowed")["items"]) == 2
    assert _events(api, token, key="usb:ffff:ffff:")["items"] == []
    r = api.get("/api/device-control/events", params={"result": "nope"}, headers=auth(token))
    assert r.status_code == 400


def test_the_cursor_walks_every_event_once(api, org):
    token = org["analyst"]
    seen: list[tuple[str, str]] = []
    cursor = None
    pages = 0
    while True:
        page = _events(api, token, limit=2, **({"cursor": cursor} if cursor else {}))
        seen += [(i["observed_at"], i["event"], i["key"]) for i in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(seen) == 13 == len(set(seen)) and pages == 7
    assert seen == [(i["observed_at"], i["event"], i["key"]) for i in _events(api, token)["items"]]
    r = api.get("/api/device-control/events", params={"cursor": "%%%"}, headers=auth(token))
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_cursor"


def test_a_resent_batch_counts_once(api, gw, org):
    now = org["now"]
    # o mesmo evento Linux (producer + seq) noutro lote: uma linha só no data lake
    _post(gw, org["lin_dev"], [_lin("read_only", now + 15, 2, now + 100, exception_id="ex-1", layer="blkroset")], 9)
    # e o do Windows (win_subject + journal_seq + horário do journal; não há eid) noutro lote também
    _post(gw, org["win_dev"], [_win("blocked", now, 2)], batch_id=9)
    kingston = next(i for i in _devices(api, org["analyst"])["items"] if i["key"] == KINGSTON)
    assert (kingston["read_only"], kingston["blocked"], kingston["events"]) == (1, 2, 7)
    assert len(_events(api, org["analyst"])["items"]) == 13


def test_another_tenant_sees_nothing_and_cannot_name_the_device(api, gw, org):
    other = make_tenant()
    token = login(api, make_user(other, "analyst")[1])
    assert _devices(api, token)["items"] == [] and _events(api, token)["items"] == []
    for path in ("/api/device-control/devices", "/api/device-control/events"):
        r = api.get(path, params={"device_id": org["win"]}, headers=auth(token))
        assert r.status_code == 404, path
    # e o dispositivo do outro tenant não vaza para o primeiro
    foreign = enroll(gw, make_enrollment_token(other), hostname="other-pc")
    _post(gw, foreign, [_win("blocked", int(time.time()) - 30, 1, device_serial="ZZZ")])
    assert [i["key"] for i in _devices(api, token)["items"]] == ["usb:0951:1666:zzz"]
    assert "usb:0951:1666:zzz" not in {i["key"] for i in _devices(api, org["analyst"])["items"]}
    assert len(_events(api, org["analyst"])["items"]) == 13


def test_queries_are_audited_once_per_query(api, org):
    from sqlalchemy import select

    from openedr.db import session_scope
    from openedr.models import AuditEvent

    token = org["analyst"]
    _devices(api, token, q="secreto")
    page = _events(api, token, limit=2)
    _events(api, token, limit=2, cursor=page["next_cursor"])
    with session_scope() as db:
        rows = db.execute(
            select(AuditEvent.action, AuditEvent.detail).where(
                AuditEvent.tenant_id == org["tenant"], AuditEvent.action.like("device_control.%")
            )
        ).all()
    assert sorted(a for a, _ in rows) == ["device_control.events", "device_control.inventory"]
    assert "secreto" not in str(rows)


def test_real_agent_events_through_the_gateway_end_to_end(api, gw):
    """Os eventos no formato do agente, pelo gateway (batch do feed), e a resposta das duas rotas. O formato vem do
    código do agente (events.rs, uploader.rs, usb_control.rs, device_status.rs): não há capturas reais gravadas."""
    tenant = make_tenant()
    win = enroll(gw, make_enrollment_token(tenant), hostname="pc-win")
    lin = enroll(gw, make_enrollment_token(tenant), hostname="pc-lin")
    analyst = login(api, make_user(tenant, "analyst")[1])
    sent = int(time.time()) - 60
    t = sent - 1200
    # Windows: a chegada e a decisão do MESMO dispositivo no mesmo `time` (o par do engine), em journal_seq seguidos
    pair = [_arrival(t, 41), _win("blocked", t, 42)]
    # em enforce, a camada falhou: o would_block não é auditoria
    failed = _win_item(
        "would_block", t + 30, 43, SANDISK_COLS, device_layer="failed", detail="would_block: acesso negado"
    )
    bluetooth = _win_item("blocked", t + 40, 44, BT_COLS, device_user="")
    # um USB com o mesmo VID/PID do Bluetooth: outra chave
    usb_cols = {
        **BT_COLS,
        "device_instance_id": r"USB\VID_004C&PID_2002\ABC1",
        "device_bus": "usb",
        "device_serial": "ABC1",
    }
    usb_same_ids = _win_item("blocked", t + 50, 45, usb_cols)
    _post(gw, win, [*pair, failed, bluetooth, usb_same_ids], batch_id=1)
    # reenvio do mesmo `blocked` noutro lote (a fila do agente reenvia ao perder o ack): continua um evento
    _post(gw, win, [_win("blocked", t, 42)], batch_id=2)
    # Linux: o evento aconteceu uma hora antes de ser enviado
    one_hour_before = sent - 3600
    _post(
        gw,
        lin,
        [
            ar.item(
                "device_control",
                linux_device("blocked", 7, event_ts=str(one_hour_before), layer="usb_device", instance_id="1-2"),
                sent,
            )
        ],
    )

    devices = {i["key"]: i for i in _devices(api, analyst)["items"]}
    assert set(devices) == {KINGSTON, SANDISK, BLUETOOTH, "usb:004c:2002:abc1"}
    kingston = devices[KINGSTON]
    # Windows connected+blocked (+ Linux blocked): três eventos, dois bloqueios e nenhum allowed
    assert (kingston["events"], kingston["blocked"], kingston["allowed"]) == (3, 2, 0)
    assert kingston["last_result"] == "blocked" and kingston["platforms"] == ["linux", "windows"]
    assert _at(kingston["last_seen"]) == t  # o do Windows; o Linux (hora antes do envio) é mais antigo
    assert (devices[SANDISK]["not_enforced"], devices[SANDISK]["audit"]) == (1, 0)
    assert devices[SANDISK]["last_result"] == "not_enforced"
    assert devices[BLUETOOTH]["blocked"] == 1 and devices[BLUETOOTH]["serial"] == ""

    events = _events(api, analyst)["items"]
    assert len(events) == 6  # o reenvio do blocked não duplicou
    linux = next(i for i in events if i["platform"] == "linux")
    assert _at(linux["observed_at"]) == one_hour_before and linux["key"] == KINGSTON
    assert (linux["layer"], linux["reason"], linux["instance_id"]) == ("usb_device", None, "1-2")
    assert events[-1] == linux  # a mais antiga: o horário do evento, não o do envio
    win_events = {(i["event"], i["key"]): i for i in events if i["platform"] == "windows"}
    assert win_events[("connected", KINGSTON)]["result"] == ""
    assert win_events[("blocked", KINGSTON)]["result"] == "blocked"
    assert _at(win_events[("connected", KINGSTON)]["observed_at"]) == _at(
        win_events[("blocked", KINGSTON)]["observed_at"]
    )
    assert win_events[("would_block", SANDISK)]["result"] == "not_enforced"
    assert win_events[("would_block", SANDISK)]["layer"] == "failed"
    assert [i["key"] for i in _events(api, analyst, key=BLUETOOTH)["items"]] == [BLUETOOTH]
