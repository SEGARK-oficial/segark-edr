"""Painel da frota da criptografia de disco: ``GET /api/disk-encryption/devices`` (routes_disk_encryption.py).

A função pura de estado/atenção, a igualdade entre o resumo e o filtro ``state`` (o total clicável abre a lista com o
mesmo número), os filtros, o cursor, o isolamento do tenant e a contagem de senhas de recuperação."""

import uuid
from datetime import timedelta
from typing import Any

import pytest

from openedr import recovery_keys
from openedr.api.routes_disk_encryption import STATES, device_type, posture
from openedr.db import session_scope
from openedr.models import Device, DeviceState, RecoveryKey
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user

KEK = bytes(range(32))  # a mesma chave dos testes de guarda
# O C: do RF-DC01 como a 3.3.0-dev.981 o mandou (18/12/2026), com o ``bootDetail`` do agente consertado.
DC01_C = {
    "id": "{27ea7e35-cbcd-468d-825b-c95820b3621d}",
    "mount": "C:",
    "kind": "os",
    "protection": "off",
    "conversion": "fully_decrypted",
    "percent": 0,
    "reason": "boot_config_unknown",
    "blocked": "boot_config_unknown",
    "escrowed": False,
    "recoveryKeyIds": "",
    "bootDetail": "leitura da BCD falhou: OpenStore: 0x80041006",
}


# ------------------------------------------------------------------------------ a função pura


@pytest.mark.parametrize(
    ("raw", "reported", "state", "reasons"),
    [
        (None, True, "not_reported", ()),
        ({"state": "protected"}, False, "not_reported", ()),  # sem status
        ("texto", True, "not_reported", ()),
        ({"state": "protected", "compliant": True}, True, "protected", ()),
        ({"state": "pending"}, True, "pending", ()),
        ({"state": "unprotected"}, True, "unprotected", ()),
        ({"state": "not_supported"}, True, "not_supported", ()),
        ({"state": "PROTECTED"}, True, "protected", ()),
        # estado desconhecido ou ausente: depende do compliant
        ({"state": "novo", "compliant": False}, True, "unprotected", ()),
        ({"state": "novo", "compliant": "false"}, True, "unprotected", ()),
        ({"state": "novo", "compliant": True}, True, "not_reported", ()),
        ({"state": "novo"}, True, "not_reported", ()),
        ({}, True, "not_reported", ()),
        # atenção, com booleanos e com o texto dos gateways antigos
        ({"state": "protected", "error": "tpm"}, True, "protected", ("error",)),
        ({"state": "protected", "error": "false"}, True, "protected", ()),
        # Server sem o recurso e Home: o ``error`` dos agentes antigos (HRESULT do WMI) não é falha
        (
            {"state": "not_supported", "capability": "server_feature_missing", "error": "BitLocker indisponível: x"},
            True,
            "not_supported",
            (),
        ),
        ({"state": "not_supported", "capability": "edition_unsupported", "error": "x"}, True, "not_supported", ()),
        (
            {"state": "not_supported", "capability": "wmi_namespace_missing", "error": "x"},
            True,
            "not_supported",
            ("error",),
        ),
        ({"state": "protected", "error": "0"}, True, "protected", ()),
        ({"state": "pending", "policyError": "x"}, True, "pending", ("policy_error",)),
        ({"state": "protected", "escrowVerify": "error"}, True, "protected", ("escrow_error",)),
        ({"state": "protected", "escrowVerify": "ok"}, True, "protected", ()),
        (
            {"state": "protected", "volumes": [{"protection": "on", "escrowed": False}]},
            True,
            "protected",
            ("escrow_missing",),
        ),
        (
            {"state": "protected", "volumes": [{"protection": "on", "escrowed": "false"}]},
            True,
            "protected",
            ("escrow_missing",),
        ),
        ({"state": "protected", "volumes": [{"protection": "on", "escrowed": True}]}, True, "protected", ()),
        ({"state": "protected", "volumes": [{"protection": "on"}]}, True, "protected", ()),  # Linux: sem escrowed
        ({"state": "pending", "volumes": [{"protection": "off", "escrowed": False}]}, True, "pending", ()),
        ({"state": "protected", "stale": "true"}, True, "protected", ("stale",)),
        ({"state": "protected", "stale": False}, True, "protected", ()),
        ({"state": "protected", "tamper": "service_stopped"}, True, "protected", ("tamper",)),
        ({"state": "protected", "rebootPending": True}, True, "protected", ("reboot_pending",)),
        ({"state": "protected", "rebootPending": "false"}, True, "protected", ()),
        (
            {"state": "unprotected", "error": "e", "stale": True, "rebootPending": "1"},
            True,
            "unprotected",
            ("error", "stale", "reboot_pending"),
        ),
        # volume do sistema segurado pela configuração de boot (agente: criptografia-disco.md §3.3.1)
        ({"state": "unprotected", "volumes": [DC01_C]}, True, "unprotected", ("boot_config_unknown",)),
        (
            {"state": "pending", "volumes": [{"kind": "os", "reason": "boot_config_locate", "blocked": ""}]},
            True,
            "pending",
            ("boot_config_locate",),
        ),
        (
            {"state": "unprotected", "volumes": [{"kind": "os", "blocked": "boot_config_unknown"}]},
            True,
            "unprotected",
            ("boot_config_unknown",),
        ),
        # só o volume do sistema; outros motivos não contam
        (
            {"state": "unprotected", "volumes": [{"kind": "fixed", "reason": "boot_config_unknown"}]},
            True,
            "unprotected",
            (),
        ),
        (
            {"state": "unprotected", "volumes": [{"kind": "os", "reason": "no_recovery_password"}]},
            True,
            "unprotected",
            (),
        ),
    ],
)
def test_posture(raw, reported, state, reasons):
    result = posture(raw, reported)
    assert (result.state, result.reasons, result.attention) == (state, reasons, bool(reasons))


@pytest.mark.parametrize(
    ("column", "snapshot", "expected"),
    [
        (True, None, "server"),
        (False, None, "workstation"),
        (None, False, "workstation"),
        (None, "false", "workstation"),
        (None, True, "server"),
        (None, None, "server"),
        (True, False, "server"),  # a coluna manda
    ],
)
def test_device_type(column, snapshot, expected):
    assert device_type(column, snapshot) == expected


# ------------------------------------------------------------------------------ a rota


def _protected(**over: Any) -> dict[str, Any]:
    return {"state": "protected", "mode": "enforce", "compliant": True, "tpm": "present", **over}


C_VOLUME = {"mount": "C:", "kind": "os", "protection": "on", "conversion": "done", "percent": "100", "escrowed": True}
FLEET: dict[str, dict[str, Any]] = {
    "a-prot-linux": {"os": "linux", "server": True, "de": _protected()},
    "b-prot-win": {"os": "windows", "server": False, "de": _protected(managedBy="platform", volumes=[C_VOLUME])},
    "c-pending": {"os": "windows", "server": False, "de": {"state": "pending", "compliant": "false"}},
    "d-unprot": {"os": "windows", "server": True, "de": {"state": "unprotected", "compliant": False}},
    "e-na": {"os": "linux", "server": True, "de": {"state": "not_supported"}},
    "f-silent": {"os": "linux", "server": True, "de": None},
    "g-weird-bad": {"os": "windows", "server": False, "de": {"state": "novo", "compliant": "false"}},
    "h-weird-ok": {"os": "windows", "server": False, "de": {"state": "novo", "compliant": True}},
    "i-escrow": {
        "os": "windows",
        "server": True,
        "de": _protected(volumes=[{"mount": "C:", "protection": "on", "escrowed": "false"}]),
    },
    "j-reboot": {"os": "windows", "server": False, "de": _protected(rebootPending="true", error="boom")},
    "k-unprot-err": {"os": "linux", "server": False, "de": {"state": "unprotected", "policyError": "x"}},
    "l-boot": {
        "os": "windows",
        "server": False,
        "de": {
            "state": "unprotected",
            "mode": "enforce",
            "capability": "available",
            "compliant": False,
            "volumes": [DC01_C],
        },
    },
}


def _make(tenant, hostname: str, spec: dict[str, Any], gw) -> str:
    device = enroll(gw, make_enrollment_token(tenant), hostname=hostname)
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        d.os, d.is_server = spec["os"], spec["server"]
        d.last_status_at = utc_now()
        d.status_snapshot = {} if spec["de"] is None else {"diskEncryption": spec["de"]}
    return device["device_id"]


@pytest.fixture
def org(api, gw) -> dict[str, Any]:
    tenant = make_tenant()
    ids = {h: _make(tenant, h, spec, gw) for h, spec in FLEET.items()}
    # fora do painel: um dispositivo que não está ativo
    gone = _make(tenant, "z-revoked", {"os": "linux", "server": True, "de": _protected()}, gw)
    with session_scope() as db:
        db.get(Device, uuid.UUID(gone)).state = DeviceState.REVOKED.value
    return {"tenant": tenant, "ids": ids, "viewer": login(api, make_user(tenant, "viewer")[1])}


def _get(api, token: str, **params: Any) -> dict[str, Any]:
    r = api.get("/api/disk-encryption/devices", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def _all(api, token: str, **params: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor = None
    while True:
        page = _get(api, token, limit=3, **({"cursor": cursor} if cursor else {}), **params)
        items += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            return items


def test_requires_authentication(api):
    assert api.get("/api/disk-encryption/devices").status_code == 401


def test_the_fleet_summary_and_the_states(api, org):
    body = _get(api, org["viewer"])  # o papel mínimo é o da lista de dispositivos: viewer
    assert body["summary"] == {
        "total": 12,
        "protected": 4,
        "pending": 1,
        "unprotected": 4,
        "not_supported": 1,
        "not_reported": 2,
        "attention": 4,
        "escrow_missing": 1,
    }
    by_host = {i["hostname"]: i for i in body["items"]}
    assert "z-revoked" not in by_host
    assert by_host["g-weird-bad"]["state"] == "unprotected" and by_host["h-weird-ok"]["state"] == "not_reported"
    assert by_host["f-silent"]["state"] == "not_reported" and by_host["f-silent"]["volumes"] == []
    assert by_host["i-escrow"]["reasons"] == ["escrow_missing"] and by_host["i-escrow"]["attention"] is True
    assert by_host["j-reboot"]["reasons"] == ["error", "reboot_pending"] and by_host["j-reboot"]["error"] == "boom"
    assert by_host["k-unprot-err"]["policy_error"] == "x"
    win = by_host["b-prot-win"]
    assert win["volumes"] == [
        {
            "mount": "C:",
            "kind": "os",
            "protection": "on",
            "conversion": "done",
            "percent": 100,
            "escrowed": True,
            "reason": None,
            "blocked": None,
            "boot_detail": None,
        }
    ]
    # o RF-DC01: o motivo do volume chega à lista (antes vinha só o estado) e o host pede atenção
    dc = by_host["l-boot"]
    assert (dc["state"], dc["attention"], dc["reasons"]) == ("unprotected", True, ["boot_config_unknown"])
    assert {k: dc["volumes"][0][k] for k in ("reason", "blocked", "boot_detail")} == {
        "reason": "boot_config_unknown",
        "blocked": "boot_config_unknown",
        "boot_detail": "leitura da BCD falhou: OpenStore: 0x80041006",
    }
    assert (win["os"], win["device_type"], win["mode"], win["compliant"], win["tpm"], win["managed_by"]) == (
        "windows",
        "workstation",
        "enforce",
        True,
        "present",
        "platform",
    )
    assert win["recovery_keys"] == 0 and win["last_status_at"] and win["online"] in (True, False)
    assert set(win) == {
        "device_id", "hostname", "os", "os_name", "device_type", "online", "last_status_at", "state", "attention",
        "reasons", "mode", "compliant", "tpm", "managed_by", "escrow_verify", "reboot_pending", "error",
        "policy_error", "volumes", "recovery_keys",
    }  # fmt: skip
    assert by_host["c-pending"]["compliant"] is False  # o texto "false" vira booleano


@pytest.mark.parametrize("filters", [{}, {"os": "windows"}, {"device_type": "workstation"}, {"q": "-"}, {"q": "PROT"}])
def test_the_summary_equals_the_filtered_lists(api, org, filters):
    summary = _get(api, org["viewer"], **filters)["summary"]
    assert summary["total"] == len(_all(api, org["viewer"], **filters))
    for state in STATES:
        listed = _all(api, org["viewer"], state=state, **filters)
        assert summary[state] == len(listed), (state, filters)
        assert all(i["attention"] if state == "attention" else i["state"] == state for i in listed)
    # os cinco estados fecham o total (sem sobreposição)
    states = ("protected", "pending", "unprotected", "not_supported", "not_reported")
    assert sum(summary[s] for s in states) == summary["total"]


def test_the_summary_ignores_state_but_not_the_other_filters(api, org):
    unfiltered = _get(api, org["viewer"], device_type="server")
    with_state = _get(api, org["viewer"], device_type="server", state="unprotected")
    assert with_state["summary"] == unfiltered["summary"]
    assert {i["device_type"] for i in with_state["items"]} == {"server"}
    assert [i["hostname"] for i in with_state["items"]] == ["d-unprot"]
    assert _get(api, org["viewer"], os="linux")["summary"]["total"] == 4
    assert _get(api, org["viewer"], q="WEIRD")["summary"]["total"] == 2


def test_the_order_and_the_cursor_walk_every_device_once(api, org):
    items = _all(api, org["viewer"])
    hosts = [i["hostname"] for i in items]
    assert sorted(hosts) == sorted(FLEET) and len(set(hosts)) == 12
    # atenção primeiro; depois a gravidade (desprotegido, pendente, não informado, protegido, sem suporte)
    rank = {"unprotected": 0, "pending": 1, "not_reported": 2, "protected": 3, "not_supported": 4}
    keys = [(not i["attention"], rank[i["state"]], i["hostname"]) for i in items]
    assert keys == sorted(keys)
    one = _get(api, org["viewer"], limit=1)
    assert len(one["items"]) == 1 and one["next_cursor"]
    assert _get(api, org["viewer"], limit=500)["next_cursor"] is None


def test_invalid_parameters(api, org):
    for params in ({"state": "nope"}, {"device_type": "x"}, {"os": "mac"}, {"limit": 0}, {"limit": 501}):
        r = api.get("/api/disk-encryption/devices", params=params, headers=auth(org["viewer"]))
        assert r.status_code in (400, 422), params
    r = api.get("/api/disk-encryption/devices", params={"cursor": "%%%"}, headers=auth(org["viewer"]))
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_cursor"


def test_tenants_do_not_see_each_other(api, gw, org):
    other = make_tenant()
    _make(other, "other-1", {"os": "linux", "server": True, "de": _protected()}, gw)
    mine = _get(api, org["viewer"])
    theirs = _get(api, login(api, make_user(other, "viewer")[1]))
    assert mine["summary"]["total"] == 12 and theirs["summary"]["total"] == 1
    assert {i["hostname"] for i in theirs["items"]} == {"other-1"}
    assert "other-1" not in {i["hostname"] for i in mine["items"]}


def test_recovery_keys_count_only_the_active_ones(api, org):
    device = org["ids"]["b-prot-win"]
    volume = "{0a1b2c3d-0000-1111-2222-333344445555}"
    pairs = (
        ("{ABCDEF01-2345-6789-ABCD-EF0123456789}", "111111-222222-333333-444444-555555-666666-700007-123453"),
        ("{12345678-aaaa-bbbb-cccc-ddddeeeeffff}", "000011-000022-000033-000044-000055-000066-000077-000088"),
    )
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device))
        for protector, secret in pairs:
            body = {"protector_id": protector, "volume_id": volume, "mount": "C:", "secret": secret, "created_at": None}
            recovery_keys.escrow(db, d, body, KEK)
        rows = db.query(RecoveryKey).filter_by(device_id=d.id).all()
        rows[1].state, rows[1].superseded_at = "superseded", utc_now() - timedelta(days=1)
    [item] = _get(api, org["viewer"], q="b-prot")["items"]
    assert item["recovery_keys"] == 1
    assert "111111" not in str(item) and "ciphertext" not in str(item)
