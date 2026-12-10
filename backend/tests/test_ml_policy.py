"""Modo do ML estático pela política (agent PR #112; contratos ``ml-elf.md`` §2 e ``ml-pe.md`` §2.2).

``antimalware.ml.elf`` só a um Linux e ``antimalware.ml.pe`` só a um Windows que anunciam o tipo em
``<policy antimalwareMl>``: o esquema do chunk é estrito e um agente anterior recusaria o chunk inteiro (agenda,
exclusões, PUA). O chunk compartilhado nunca leva ``ml``. Desde o incidente do Gunra (2026-12-09) o ELF tem ``block``
(recomendado), que vai ao agente só com o aceite de prevenção da política (sem ele, ``alert``); o PE nunca tem."""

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


def test_the_stored_modes_are_explicit_elf_block_by_default_and_a_fixed_point():
    rec = T.normalise_content("threat_protection", {})
    assert rec["antimalware"]["ml"] == {"elf": {"mode": "block", "features": False}, "pe": {"mode": "off"}}
    assert T.normalise_content("threat_protection", rec) == rec
    on = _content({"elf": {"mode": "alert"}, "pe": {"mode": "report"}})
    assert on["antimalware"]["ml"] == {"elf": {"mode": "alert", "features": False}, "pe": {"mode": "report"}}
    assert T.normalise_content("threat_protection", on) == on
    # o chunk compartilhado nunca leva `ml` (um agente anterior recusaria o chunk inteiro)
    assert "ml" not in T.chunks_for("threat_protection", on)["antimalware"]
    # sem `ml` no que foi enviado vale o recomendado: um envio parcial de `antimalware` nunca desliga o ML. Uma versão
    # guardada antes do campo compila sem `ml` (desligado no agente) e, reenviada, ganha o recomendado como mudança
    # de risco (o diff auditado mostra)
    legacy = copy.deepcopy(rec)
    del legacy["antimalware"]["ml"]
    assert T.normalise_content("threat_protection", legacy) == rec
    assert compiler._ml_members(legacy["antimalware"], ("elf",)) == {}
    partial = T.normalise_content("threat_protection", {"antimalware": {"scheduled": {"enabled": True}}})
    assert partial["antimalware"]["ml"] == rec["antimalware"]["ml"]
    assert [c["path"] for c in T.risky_changes("threat_protection", legacy, rec)] == [
        ["antimalware", "ml", "elf", "mode"]
    ]


def test_block_is_offered_for_elf_only():
    with pytest.raises(PolicyContentError, match=r"ml\.pe\.mode"):
        _content({"pe": {"mode": "block"}})
    assert _content({"elf": {"mode": "block"}})["antimalware"]["ml"]["elf"] == {"mode": "block", "features": False}
    with pytest.raises(PolicyContentError, match=r"ml\.elf\.mode"):
        _content({"elf": {"mode": "deny"}})


def test_the_console_has_one_field_per_system_and_changing_it_is_risky():
    fields = {tuple(f["path"]): f for f in T.fields("threat_protection")}
    elf, pe = fields[("antimalware", "ml", "elf", "mode")], fields[("antimalware", "ml", "pe", "mode")]
    assert (elf["platforms"], pe["platforms"]) == (["linux"], ["windows"])
    assert (elf["type"], elf["recommended"], elf["absent"], elf["risky"], elf["advisory"]) == (
        "enum",
        "block",
        "off",
        True,
        True,
    )
    assert [o["value"] for o in elf["options"]] == ["off", "report", "alert", "block"]
    assert (pe["type"], pe["recommended"], pe["absent"], pe["risky"]) == ("enum", "off", "off", True)
    assert [o["value"] for o in pe["options"]] == ["off", "report", "alert"]
    # every supported agent (3.2.0-dev.574+) announces antimalwareMl (agent 3.2.0-dev.445): no "no effect" note
    assert "no_effect" not in elf and "no_effect" not in pe
    # a console label never promises the block: it names the acceptance and the model's measured band
    block = next(o["label"] for o in elf["options"] if o["value"] == "block")
    assert "aceite de prevenção" in block and "senão, alerta" in block
    rec = T.normalise_content("threat_protection", {})
    paths = {tuple(c["path"]) for c in T.risky_changes("threat_protection", rec, _content({"pe": {"mode": "alert"}}))}
    assert ("antimalware", "ml", "pe", "mode") in paths
    assert ("antimalware", "ml", "elf", "mode") not in paths
    lowered = _content({"elf": {"mode": "off"}})
    assert ("antimalware", "ml", "elf", "mode") in {
        tuple(c["path"]) for c in T.risky_changes("threat_protection", rec, lowered)
    }
    assert T.deviations("threat_protection", lowered) == T.deviations("threat_protection", rec) + 1


def test_the_exec_gate_of_agent_pr_d_is_stored_but_never_in_the_shared_chunk():
    """PR D do agente (#225, docs/contratos/exec-elf-novo.md §2): guardado e validado com as faixas do agente, ``auto``
    por padrão, nunca no chunk compartilhado (o esquema estrito de um agente anterior recusaria o chunk inteiro)."""
    rec = T.normalise_content("threat_protection", {})
    assert rec["antimalware"]["exec_gate"] == T.EXEC_GATE_DEFAULT
    assert T.EXEC_GATE_DEFAULT == {
        "mode": "auto",
        "new_window_s": 3600,
        "cloud_timeout_ms": 1500,
        "on_timeout": "allow",
        "ml": True,
    }
    strict = {"mode": "block_unknown_new", "new_window_s": 3600, "cloud_timeout_ms": 1500, "on_timeout": "allow"}
    on = T.normalise_content("threat_protection", {**rec, "antimalware": {**rec["antimalware"], "exec_gate": strict}})
    assert on["antimalware"]["exec_gate"] == {**strict, "ml": True}
    assert T.normalise_content("threat_protection", on) == on
    assert "exec_gate" not in T.chunks_for("threat_protection", on)["antimalware"]
    legacy = copy.deepcopy(rec)
    del legacy["antimalware"]["exec_gate"]
    assert T.normalise_content("threat_protection", legacy) == legacy, "a version stored before the field"
    for bad in (
        {"mode": "always"},
        {"new_window_s": 59},
        {"new_window_s": 604_801},
        {"cloud_timeout_ms": 3001},
        {"cloud_timeout_ms": True},
        {"on_timeout": "block"},  # fail-closed only in the strict mode (the agent refuses the chunk)
        {"mode": "block_on_malicious", "on_timeout": "block"},
        {"ml": "yes"},
        {"reputation_deadline_ms": 2000},
    ):
        with pytest.raises(PolicyContentError, match="exec_gate"):
            T.normalise_content("threat_protection", {**rec, "antimalware": {**rec["antimalware"], "exec_gate": bad}})
    fail_closed = {**strict, "on_timeout": "block"}
    T.normalise_content("threat_protection", {**rec, "antimalware": {**rec["antimalware"], "exec_gate": fail_closed}})
    # the strict mode with the cloud lookup off would deny every new ELF outside packages: refused
    no_cloud = copy.deepcopy(on)
    no_cloud["reputation"]["lookup"]["enabled"] = False
    with pytest.raises(PolicyContentError, match=r"reputation\.lookup\.enabled"):
        T.normalise_content("threat_protection", no_cloud)
    fields = {tuple(f["path"]): f for f in T.fields("threat_protection")}
    gate = fields[("antimalware", "exec_gate", "mode")]
    assert gate["recommended"] == "auto" and gate["risky"] and "3.3.0-dev.870" in gate["no_effect"]
    assert fields[("antimalware", "exec_gate", "on_timeout")]["risky"], "fail-closed is a second explicit acceptance"
    risky = {
        tuple(c["path"])
        for c in T.risky_changes(
            "threat_protection", on, {**on, "antimalware": {**on["antimalware"], "exec_gate": fail_closed}}
        )
    }
    assert ("antimalware", "exec_gate", "on_timeout") in risky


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
    off = _content({"elf": {"mode": "off"}})["antimalware"]
    members = compiler._ml_members
    assert members(on, ("elf",)) == {"elf": {"mode": "alert", "features": False}}
    assert members(on, ("pe",)) == {"pe": {"mode": "report"}}
    assert members(off, ("elf",)) == {}, "ELF desligado = ausente, como o agente aplica"
    assert members(off, ("pe",)) == {"pe": {"mode": "off"}}, "no Windows a ausência devolve o modo ao GPO local"
    legacy = {k: v for k, v in off.items() if k != "ml"}
    assert members(legacy, ("pe",)) == {} and members(None, ("pe",)) == {}


def test_elf_block_goes_only_with_the_prevention_acceptance():
    """O aceite de prevenção (``prevention.opt_in``) da mesma política: com ele, ``block``; sem ele, ``alert`` (o agente
    rebaixaria do mesmo jeito; o manifesto e a console dizem o que vale). Versão anterior à flag = com aceite."""
    stored = _content({"elf": {"mode": "block"}})
    members = compiler._ml_members
    assert members(stored["antimalware"], ("elf",), True) == {"elf": {"mode": "block", "features": False}}
    assert members(stored["antimalware"], ("elf",), False) == {"elf": {"mode": "alert", "features": False}}
    assert compiler.prevention_opt_in(stored) is True
    refused = copy.deepcopy(stored)
    refused["flags"][T.PREVENTION_OPT_IN] = False
    assert compiler.prevention_opt_in(refused) is False
    legacy = copy.deepcopy(stored)
    del legacy["flags"][T.PREVENTION_OPT_IN]
    assert compiler.prevention_opt_in(legacy) is True and compiler.prevention_opt_in(None) is True


def test_the_exec_gate_waits_for_an_agent_that_announces_it():
    def dev(os_name: str, value: str | None) -> Device:
        return Device(os=os_name, status_snapshot={"policy": {"execGate": value}} if value is not None else {})

    assert not compiler.exec_gate_announced(_device("linux", "elf"))
    assert compiler.exec_gate_announced(dev("linux", "1")) and compiler.exec_gate_announced(dev("linux", "2"))
    for os_name, value in (("windows", "1"), ("linux", "0"), ("linux", "x"), ("linux", "")):
        assert not compiler.exec_gate_announced(dev(os_name, value))
    rec = T.normalise_content("threat_protection", {})
    assert compiler._exec_gate_member(rec["antimalware"]) is None, "auto: the agent's default, nothing to send"
    assert compiler._exec_gate_member({}) is None
    on = T.normalise_content(
        "threat_protection",
        {**rec, "antimalware": {**rec["antimalware"], "exec_gate": {"mode": "block_on_malicious"}}},
    )
    member = compiler._exec_gate_member(on["antimalware"])
    assert member == {**T.EXEC_GATE_DEFAULT, "mode": "block_on_malicious"}
    assert normalise("antimalware", {"v": 1, "exec_gate": member})["exec_gate"] == member
    with pytest.raises(PolicyContentError):
        normalise("antimalware", {"v": 1, "exec_gate": {**member, "on_timeout": "block"}})
    # the effective mode, as the agent computes it (ExecGateMode::effective)
    eff = compiler.exec_gate_effective
    assert (eff("auto", True), eff("auto", False)) == ("block_on_malicious", "off")
    assert (eff("block_unknown_new", True), eff("block_unknown_new", False)) == ("block_unknown_new", "alert")
    assert (eff("block_on_malicious", False), eff("alert", False), eff("off", True)) == ("alert", "alert", "off")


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
    # política base (ELF em bloqueio com o aceite de prevenção; PE desligado): o Linux que anuncia recebe `block`;
    # o Windows, o `off` explícito; quem não anuncia fica no compartilhado
    assert "ml" not in _chunk(lnx_old) and "ml" not in _chunk(win_old)
    assert _chunk(lnx)["ml"] == {"elf": {"mode": "block", "features": False}}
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


def test_elf_block_without_the_acceptance_reaches_the_agent_as_alert(api, gw):
    tenant = make_tenant()
    h = auth(login(api, make_user(tenant, "admin")[1]))
    assert api.get("/api/policies", headers=h).status_code == 200
    lnx = enroll(gw, make_enrollment_token(tenant), hostname="lnx-no-opt-in")
    _status(gw, lnx, "Ubuntu 24.04", "elf")
    p = api.post("/api/policies", json={"name": "sem-aceite", "type": "threat_protection"}, headers=h)
    assert p.status_code == 201, p.text
    pid = p.json()["id"]
    r = api.put(f"/api/policies/{pid}/targets", json={"targets": [{"type": "all", "value": ""}]}, headers=h)
    assert r.status_code == 200, r.text
    body = {"content": {"flags": {T.PREVENTION_OPT_IN: False}, "antimalware": {"ml": {"elf": {"mode": "block"}}}}}
    r = api.post(f"/api/policies/{pid}/versions", json={**body, "note": "sem aceite"}, headers=h)
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{pid}/versions/2/publish", headers=h)
    assert r.status_code == 200, r.text
    assert _chunk(lnx)["ml"] == {"elf": {"mode": "alert", "features": False}}
    view = api.get(f"/api/devices/{lnx['device_id']}/effective-policies", headers=h)
    assert view.status_code == 200, view.text
    assert view.json()["ml_elf"] == {
        "policy_mode": "block",
        "sent_mode": "alert",
        "announced": True,
        "downgraded": True,
    }


def test_block_is_refused_by_the_api(api):
    tenant = make_tenant()
    h = auth(login(api, make_user(tenant, "admin")[1]))
    p = api.post("/api/policies", json={"name": "ml-block", "type": "threat_protection"}, headers=h)
    assert p.status_code == 201, p.text
    body = {"content": {"antimalware": {"ml": {"pe": {"mode": "block"}}}}, "note": "x"}
    r = api.post(f"/api/policies/{p.json()['id']}/versions", json=body, headers=h)
    assert r.status_code == 400 and "ml.pe.mode" in r.text, r.text
