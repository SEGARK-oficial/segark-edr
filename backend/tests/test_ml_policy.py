"""Modo do ML estático pela política (agent PR #112; contratos ``ml-elf.md`` §2 e ``ml-pe.md`` §2.2).

``antimalware.ml.elf`` só a um Linux e ``antimalware.ml.pe`` só a um Windows que anunciam o tipo em
``<policy antimalwareMl>``: o esquema do chunk é estrito e um agente anterior recusaria o chunk inteiro (agenda,
exclusões, PUA). O chunk compartilhado nunca leva ``ml``; ``block`` não é oferecido (o ML só alerta)."""

import copy
import json
import uuid
from typing import Any

import pytest

from openedr.db import session_scope
from openedr.models import Device, DevicePolicy, PolicyChunk
from openedr.policy import compiler
from openedr.policy import types as T
from openedr.policy.schemas import PolicyContentError, normalise
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user


def _content(ml: dict[str, Any]) -> dict[str, Any]:
    rec = T.normalise_content("threat_protection", {})
    return T.normalise_content("threat_protection", {**rec, "antimalware": {**rec["antimalware"], "ml": ml}})


# ------------------------------------------------------------------------------ esquema e conteúdo guardado


def test_the_chunk_mirror_takes_pe_without_block_like_the_agent():
    base = {"v": 1}
    assert normalise("antimalware", {**base, "ml": {"pe": {"mode": "alert"}}})["ml"] == {"pe": {"mode": "alert"}}
    out = normalise("antimalware", {**base, "ml": {"elf": {"mode": "report"}}})
    assert out["ml"] == {"elf": {"mode": "report", "features": False}}
    for bad in (
        {"pe": {"mode": "block"}},
        {"doc": {"mode": "alert"}},
        {"pe": {"mode": "alert", "features": True}},
        {"elf": {"features": "yes"}},
    ):
        with pytest.raises(PolicyContentError):
            normalise("antimalware", {**base, "ml": bad})


def test_the_stored_modes_are_explicit_off_by_default_and_a_fixed_point():
    rec = T.normalise_content("threat_protection", {})
    assert rec["antimalware"]["ml"] == {"elf": {"mode": "off", "features": False}, "pe": {"mode": "off"}}
    assert T.normalise_content("threat_protection", rec) == rec
    on = _content({"elf": {"mode": "alert"}, "pe": {"mode": "report"}})
    assert on["antimalware"]["ml"] == {"elf": {"mode": "alert", "features": False}, "pe": {"mode": "report"}}
    assert T.normalise_content("threat_protection", on) == on
    # o chunk compartilhado nunca leva `ml` (um agente anterior recusaria o chunk inteiro)
    assert "ml" not in T.chunks_for("threat_protection", on)["antimalware"]
    # uma versão salva antes do campo continua igual (ausente = desligado)
    legacy = copy.deepcopy(rec)
    del legacy["antimalware"]["ml"]
    assert T.normalise_content("threat_protection", legacy) == legacy


@pytest.mark.parametrize("kind", ["elf", "pe"])
def test_block_is_not_offered(kind: str):
    with pytest.raises(PolicyContentError, match=f"ml.{kind}.mode"):
        _content({kind: {"mode": "block"}})


def test_the_console_has_one_field_per_system_and_turning_it_on_is_risky():
    fields = {tuple(f["path"]): f for f in T.fields("threat_protection")}
    elf, pe = fields[("antimalware", "ml", "elf", "mode")], fields[("antimalware", "ml", "pe", "mode")]
    assert (elf["platforms"], pe["platforms"]) == (["linux"], ["windows"])
    for f in (elf, pe):
        assert (f["type"], f["recommended"], f["absent"], f["risky"]) == ("enum", "off", "off", True)
        assert [o["value"] for o in f["options"]] == ["off", "report", "alert"]
        assert f["no_effect"]
    rec = T.normalise_content("threat_protection", {})
    paths = {tuple(c["path"]) for c in T.risky_changes("threat_protection", rec, _content({"pe": {"mode": "alert"}}))}
    assert ("antimalware", "ml", "pe", "mode") in paths
    assert ("antimalware", "ml", "elf", "mode") not in paths


# ------------------------------------------------------------------------------ compilador (puro)


def _device(os_name: str, announced: str | None) -> Device:
    snapshot = {"policy": {"antimalwareMl": announced}} if announced is not None else {}
    return Device(os=os_name, status_snapshot=snapshot)


def test_each_system_gets_only_its_own_kind_and_only_when_announced():
    k = compiler.ml_kinds_announced
    assert k(_device("linux", "elf")) == ("elf",)
    assert k(_device("windows", "pe")) == ("pe",)
    assert k(_device("linux", "pe")) == () and k(_device("windows", "elf")) == ()
    assert k(_device("windows", "elf,pe")) == ("pe",)
    assert k(_device("linux", None)) == () and k(Device(os="linux", status_snapshot=None)) == ()
    assert k(_device("linux", "x" * 65)) == ()


def test_elf_goes_only_when_on_and_pe_always_explicit():
    on = _content({"elf": {"mode": "alert"}, "pe": {"mode": "report"}})["antimalware"]
    off = _content({})["antimalware"]
    members = compiler._ml_members
    assert members(on, ("elf",)) == {"elf": {"mode": "alert", "features": False}}
    assert members(on, ("pe",)) == {"pe": {"mode": "report"}}
    assert members(off, ("elf",)) == {}, "ELF desligado = ausente, como o agente aplica"
    assert members(off, ("pe",)) == {"pe": {"mode": "off"}}, "no Windows a ausência devolve o modo ao GPO local"
    legacy = {k: v for k, v in off.items() if k != "ml"}
    assert members(legacy, ("pe",)) == {} and members(None, ("pe",)) == {}


# ------------------------------------------------------------------------------ ponta a ponta (gateway → chunk)


def _status(gw, device: dict, os_name: str, announced: str | None) -> None:
    attr = f' antimalwareMl="{announced}"' if announced is not None else ""
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="2026-11-20T10:00:00Z" softwareVersion="3.2.0"/>'
        f"<computerName>{device['device_id'][:8]}</computerName><operatingSystem>{os_name}</operatingSystem>"
        '<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
        f'rollbacks="0" chunkKinds="antimalware"{attr}/>'
        f"<processorArchitecture>x86_64</processorArchitecture><deviceId>{device['device_id']}</deviceId>"
        f"<tenantId>{device['tenant_id']}</tenantId>"
        "</cs:computerStatus>"
    )
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}", "Content-Type": "application/xml"},
    )
    assert r.status_code == 200, r.text


def _chunk(device: dict[str, Any]) -> dict[str, Any] | None:
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == "antimalware"), None)
        return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content)


def test_only_an_agent_that_announces_its_kind_gets_the_ml_mode(api, gw):
    tenant = make_tenant()
    h = auth(login(api, make_user(tenant, "admin")[1]))
    assert api.get("/api/policies", headers=h).status_code == 200  # políticas base
    token = make_enrollment_token(tenant)
    lnx = enroll(gw, token, hostname="lnx-ml")
    lnx_old = enroll(gw, token, hostname="lnx-old")
    win = enroll(gw, token, os="windows", hostname="win-ml")
    win_old = enroll(gw, token, os="windows", hostname="win-old")
    for device, os_name, announced in (
        (lnx, "Ubuntu 24.04", "elf"),
        (lnx_old, "Ubuntu 24.04", None),
        (win, "Windows 11", "pe"),
        (win_old, "Windows 11", None),
    ):
        _status(gw, device, os_name, announced)
    # política base (ML desligado): o Linux fica no compartilhado; o Windows recebe o `off` explícito
    assert "ml" not in _chunk(lnx) and "ml" not in _chunk(lnx_old) and "ml" not in _chunk(win_old)
    assert _chunk(win)["ml"] == {"pe": {"mode": "off"}}

    ml = {"elf": {"mode": "alert"}, "pe": {"mode": "report"}}
    # o Linux é servidor e o Windows 11 estação (groups.device_type_of): uma política para cada tipo
    for device_type in ("server", "workstation"):
        p = api.post(
            "/api/policies",
            json={"name": f"ml-{device_type}", "type": "threat_protection", "device_type": device_type},
            headers=h,
        )
        assert p.status_code == 201, p.text
        pid = p.json()["id"]
        r = api.put(f"/api/policies/{pid}/targets", json={"targets": [{"type": "all", "value": ""}]}, headers=h)
        assert r.status_code == 200, r.text
        body = {"content": {"antimalware": {"ml": ml}}, "note": "ml"}
        r = api.post(f"/api/policies/{pid}/versions", json=body, headers=h)
        assert r.status_code == 201, r.text
        risky = {tuple(c["path"]) for c in r.json()["risky_changes"]}
        assert {("antimalware", "ml", "elf", "mode"), ("antimalware", "ml", "pe", "mode")} <= risky
        r = api.post(f"/api/policies/{pid}/versions/2/publish", headers=h)
        assert r.status_code == 200, r.text

    shared_lnx, shared_win = _chunk(lnx_old), _chunk(win_old)
    assert "ml" not in shared_lnx and "ml" not in shared_win, "o agente anterior recusaria o chunk"
    assert _chunk(lnx) == {**shared_lnx, "ml": {"elf": {"mode": "alert", "features": False}}}
    assert _chunk(win) == {**shared_win, "ml": {"pe": {"mode": "report"}}}
    # o agente anuncia depois de atualizado: recompilado no mesmo relatório
    _status(gw, lnx_old, "Ubuntu 24.04", "elf")
    assert _chunk(lnx_old) == _chunk(lnx)
    # um Windows que anunciasse `elf` (ou um Linux `pe`) nunca recebe a chave do outro sistema
    _status(gw, win_old, "Windows 11", "elf")
    assert _chunk(win_old) == shared_win


def test_block_is_refused_by_the_api(api):
    tenant = make_tenant()
    h = auth(login(api, make_user(tenant, "admin")[1]))
    p = api.post("/api/policies", json={"name": "ml-block", "type": "threat_protection"}, headers=h)
    assert p.status_code == 201, p.text
    body = {"content": {"antimalware": {"ml": {"pe": {"mode": "block"}}}}, "note": "x"}
    r = api.post(f"/api/policies/{p.json()['id']}/versions", json=body, headers=h)
    assert r.status_code == 400 and "ml.pe.mode" in r.text, r.text
