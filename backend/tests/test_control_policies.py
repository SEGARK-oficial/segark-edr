"""Políticas de controle (docs/features/politicas-de-controle.md): os tipos ``device_control``, ``firewall`` e
``disk_encryption``, os espelhos estritos dos chunks do agente (``sensor_wire::device_control``, ``firewall_rules`` e
``disk_encryption``), o rebaixamento para a v1 por capacidade, as contagens da versão reduzida e o status
convertido (§3)."""

import copy
import json
from typing import Any

import pytest

from openedr.db import session_scope
from openedr.gateway.status_xml import parse_status
from openedr.models import Device
from openedr.policy import device_control as dc
from openedr.policy import disk_encryption as de
from openedr.policy import firewall as fw
from openedr.policy import types as T
from openedr.policy.compiler import (
    SUPPORTED_KINDS,
    device_control_versions_announced,
    disk_encryption_versions_announced,
)
from openedr.policy.schemas import KIND_MAX_BYTES, PolicyContentError, normalise
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, report_status, status_xml
from tests.test_ransomguard import _chunk

CONTROL_KINDS = f"{ALL_KINDS},device_control,firewall_rules,disk_encryption"
# Um agente que lê a v2 das duas políticas: <capabilities deviceControlPolicyVersions> e <policy
# diskEncryptionPolicyVersions> (a <capabilities> entra depois da <policy> do helper).
V2_EXTRA = ' diskEncryptionPolicyVersions="1,2"/><capabilities deviceControlPolicyVersions="1,2"'

# ------------------------------------------------------------------------------ device_control (espelho do agente)

DC_V2 = {
    "v": 2,
    "mode": "enforce",
    "defaults": {
        "removable_storage": "block",
        "bluetooth_file_transfer": "block",
        "usb_other": "allow",
        "printer": "block",
        "imaging": "allow",
        "encrypted_removable_storage": "allow",
    },
    "exceptions": [
        {"id": "bt", "bt_address": "001a7dda7113", "access": "allow"},
        {
            "id": "cls",
            "vid": "0951",
            "usb_class": {"class": "08", "subclass": "06", "protocol": "50"},
            "access": "read_only",
        },
        {
            "id": "tmp",
            "vid": "0951",
            "pid": "1666",
            "serial_pattern": "AA??*",
            "access": "allow",
            "expires_at": 1900000000,
        },
        {
            "id": "ti",
            "vid": "0951",
            "pid": "1666",
            "serial": "X1",
            "categories": ["removable_storage"],
            "access": "allow",
            "label": "TI",
        },
        {"id": "imp", "vid": "04f9", "categories": ["printer"], "access": "allow"},
    ],
    "portable_read_only_fallback": "block",
    "messages": {"en": "Blocked", "es-419": "Bloqueado", "pt-BR": "Bloqueado pela TI"},
}
DC_V1 = {
    "v": 1,
    "mode": "enforce",
    "defaults": {"removable_storage": "block", "optical": "read_only"},
    "exceptions": [
        {
            "id": "a",
            "vid": "0951",
            "pid": "1666",
            "serial": "X1",
            "categories": ["removable_storage"],
            "access": "allow",
            "label": "TI",
        }
    ],
    "notify_user": False,
    "message": "Bloqueado",
}


@pytest.mark.parametrize("chunk", [DC_V1, DC_V2])
def test_device_control_valid_chunks_keep_the_agent_names(chunk):
    out = normalise("device_control", chunk)
    assert out["v"] == chunk["v"] and out["mode"] == "enforce"
    assert [e["id"] for e in out["exceptions"]] == [e["id"] for e in chunk["exceptions"]]
    assert normalise("device_control", out) == out  # idempotente
    # o texto livre da exceção é ``label`` (o agente recusa ``note``)
    with pytest.raises(PolicyContentError):
        normalise("device_control", {**DC_V1, "exceptions": [{**DC_V1["exceptions"][0], "note": "x"}]})


@pytest.mark.parametrize(
    "chunk",
    [
        {"v": 3, "mode": "audit"},
        {"v": 0, "mode": "audit"},
        {"v": True, "mode": "audit"},
        {"v": 1},
        {"v": 1, "mode": "kill"},
        {"v": 1, "mode": "audit", "x": 1},
        {"v": 1, "mode": "audit", "defaults": {"bluetooth": "read_only"}},
        {"v": 1, "mode": "audit", "defaults": {"usb": "block"}},
        {"v": 1, "mode": "audit", "defaults": {"optical": "audit"}},
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a", "access": "allow"}]},
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a", "vid": "95", "access": "allow"}]},
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a", "vid": "zzzz", "access": "allow"}]},
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a", "instance_id": "x", "pid": "1666", "access": "allow"}]},
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a", "vid": "0951", "serial": "1", "access": "allow"}]},
        {
            "v": 1,
            "mode": "audit",
            "exceptions": [
                {"id": "a", "vid": "0951", "access": "allow"},
                {"id": "a", "vid": "0952", "access": "allow"},
            ],
        },
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a b", "vid": "0951", "access": "allow"}]},
        {
            "v": 1,
            "mode": "audit",
            "exceptions": [{"id": "a", "vid": "0951", "access": "read_only", "categories": ["bluetooth"]}],
        },
        {
            "v": 1,
            "mode": "audit",
            "exceptions": [{"id": "a", "vid": "0951", "access": "allow", "categories": ["optical", "optical"]}],
        },
        {"v": 1, "mode": "audit", "message": ""},
        {"v": 1, "mode": "audit", "message": "a\nb"},
        # campos da v2 num chunk v1
        {"v": 1, "mode": "audit", "defaults": {"usb_other": "allow"}},
        {"v": 1, "mode": "audit", "defaults": {"encrypted_removable_storage": "allow"}},
        {"v": 1, "mode": "audit", "portable_read_only_fallback": "block"},
        {"v": 1, "mode": "audit", "messages": {"en": "x"}},
        {"v": 1, "mode": "audit", "exceptions": [{"id": "a", "bt_address": "001A7DDA7113", "access": "allow"}]},
        {
            "v": 1,
            "mode": "audit",
            "exceptions": [{"id": "a", "vid": "0951", "expires_at": 1900000000, "access": "allow"}],
        },
        # regras da v2
        {"v": 2, "mode": "audit", "defaults": {"usb_other": "read_only"}},
        {"v": 2, "mode": "audit", "portable_read_only_fallback": "allow"},
        {"v": 2, "mode": "audit", "messages": {}},
        {"v": 2, "mode": "audit", "messages": {"portugues": "x"}},
        {
            "v": 2,
            "mode": "audit",
            "exceptions": [{"id": "a", "vid": "0951", "serial_pattern": "AB*", "access": "allow"}],
        },
        {"v": 2, "mode": "audit", "exceptions": [{"id": "a", "bt_address": "00:1A:7D:DA:71:13", "access": "allow"}]},
        {"v": 2, "mode": "audit", "exceptions": [{"id": "a", "usb_class": {"class": "03"}, "access": "allow"}]},
        {"v": 2, "mode": "audit", "exceptions": [{"id": "a", "usb_class": {"class": "09"}, "access": "allow"}]},
        {
            "v": 2,
            "mode": "audit",
            "exceptions": [{"id": "a", "usb_class": {"class": "08", "protocol": "50"}, "access": "allow"}],
        },
        {"v": 2, "mode": "audit", "exceptions": [{"id": "a", "vid": "0951", "expires_at": 0, "access": "allow"}]},
        [],
    ],
)
def test_device_control_schema_is_strict(chunk):
    with pytest.raises(PolicyContentError):
        normalise("device_control", chunk)


def test_device_control_v1_drops_what_only_v2_understands():
    full = _stored("device_control", DC_V2)
    v1, changed = dc.for_v1(full)
    assert changed and v1["v"] == 1
    assert v1["defaults"] == {"removable_storage": "block"}  # v2 categories and the encrypted one leave
    # exceptions with v2 identities leave; the one whose only category is v2 leaves; the rest keep their label
    assert [e["id"] for e in v1["exceptions"]] == ["ti"]
    assert v1["exceptions"][0]["label"] == "TI"
    assert "messages" not in v1 and "portable_read_only_fallback" not in v1
    assert v1["message"] == "Bloqueado pela TI"  # o texto pt-BR vira a mensagem da v1
    assert normalise("device_control", v1) == v1  # um chunk v1 válido
    assert dc.removed_by_v1(full) == 4
    # um v2 que só tem o que a v1 entende: muda só o número da versão
    plain = normalise("device_control", {**DC_V1, "v": 2})
    assert dc.for_v1(plain) == ({**plain, "v": 1}, False)
    assert dc.for_v1(normalise("device_control", DC_V1)) == (normalise("device_control", DC_V1), False)


# ------------------------------------------------------------------------------ firewall_rules

FW = {
    "v": 1,
    "mode": "enforce",
    "inbound_default": "block",
    "outbound_default": "allow",
    "rules": [
        {
            "id": "ssh-adm",
            "name": "SSH da rede de gestao",
            "direction": "in",
            "action": "allow",
            "protocol": "tcp",
            "local_ports": ["22"],
            "remote_addresses": ["10.10.0.0/16", "2001:db8::/32"],
        },
        {"id": "smb", "direction": "out", "action": "block", "protocol": "tcp", "remote_ports": ["139", "445"]},
        {"id": "faixa", "direction": "in", "action": "allow", "protocol": "udp", "local_ports": ["60000-61000"]},
        {
            "id": "app",
            "direction": "out",
            "action": "block",
            "program": "C:\\Tools\\x.exe",
            "profiles": ["public"],
            "enabled": False,
        },
        {"id": "icmp", "direction": "in", "action": "allow", "protocol": "icmp"},
    ],
}


def test_firewall_valid_rules_and_the_name_field():
    out = normalise("firewall_rules", FW)
    assert out["rules"][0]["name"] == "SSH da rede de gestao" and out["rules"][3]["enabled"] is False
    assert out["rules"][3]["protocol"] == "any"
    assert normalise("firewall_rules", out) == out


def _rule(**changes: Any) -> dict[str, Any]:
    return {"v": 1, "mode": "audit", "rules": [{"id": "a", "direction": "in", "action": "allow", **changes}]}


@pytest.mark.parametrize(
    "chunk",
    [
        {"v": 2, "mode": "audit"},
        {"v": 1},
        {"v": 1, "mode": "audit", "x": 1},
        {"v": 1, "mode": "audit", "inbound_default": "deny"},
        {"v": 1, "mode": "audit", "outbound_default": "block_all"},
        _rule(local_ports=["22"]),  # porta sem tcp/udp
        _rule(protocol="icmp", remote_ports=["1"]),
        _rule(protocol="tcp", local_ports=["0"]),
        _rule(protocol="tcp", local_ports=["10-5"]),
        _rule(remote_addresses=["10.0.0.1/8"]),  # bits de host
        _rule(direction="up"),
        _rule(action="drop"),
        _rule(program="x.exe"),
        _rule(program="C:\\a\\*.exe"),
        _rule(program="C:\\a\\..\\b.exe"),
        _rule(profiles=["public", "public"]),
        _rule(note="x"),  # o texto livre da regra é ``name``
        {"v": 1, "mode": "audit", "rules": [{"id": "a", "direction": "in", "action": "allow"}] * 2},
        _rule(id=""),
        [],
    ],
)
def test_firewall_schema_is_strict(chunk):
    with pytest.raises(PolicyContentError):
        normalise("firewall_rules", chunk)


@pytest.mark.parametrize("value", ["0", "65536", "10-5", "", "a", "1-", "-1", "+1", "1 - 2", "000001"])
def test_firewall_bad_ports(value):
    assert not fw.port_range_ok(value)


@pytest.mark.parametrize(
    ("value", "ok"), [("10.0.0.0/8", True), ("::1", True), ("2001:db8::1/32", False), ("x", False)]
)
def test_firewall_addresses(value, ok):
    assert fw.ip_or_cidr_ok(value) is ok


# ------------------------------------------------------------------------------ disk_encryption

DE_V2 = {
    "v": 2,
    "mode": "enforce",
    "os_volume": {
        "require": True,
        "protector": "tpm_pin",
        "pin": {"enroll": "prompt", "min_length": 8, "enhanced": True, "deadline_hours": 24},
    },
    "fixed_data_volumes": {"require": True, "auto_unlock": True},
    "recovery": {"rotate_after_use": True, "rotate_days": 90, "escrow_in_audit": False, "directory_backup": "off"},
    "suspension": {"max_hours": 12},
    "notify_user": False,
    "message": "Defina o PIN de boot",
}


@pytest.mark.parametrize(
    "chunk",
    [
        {"v": 3, "mode": "audit"},
        {"v": 1},
        {"v": 1, "mode": "audit", "escrow": False},
        {"v": 1, "mode": "audit", "recovery": {"rotate_days": 29}},
        {"v": 1, "mode": "audit", "recovery": {"rotate_days": 3651}},
        {"v": 1, "mode": "audit", "os_volume": {"protector": "password"}},
        {"v": 1, "mode": "audit", "os_volume": {"method": "aes_cbc_128"}},
        {"v": 1, "mode": "audit", "fixed_data_volumes": {"require": True}},
        {
            "v": 1,
            "mode": "audit",
            "os_volume": {"require": True},
            "fixed_data_volumes": {"require": True, "auto_unlock": False},
        },
        {"v": 1, "mode": "audit", "recovery": {"escrow_in_audit": True}},
        {"v": 1, "mode": "audit", "notify_user": True},
        {"v": 1, "mode": "audit", "message": "x"},
        {"v": 1, "mode": "audit", "suspension": {"max_hours": 4}},
        {"v": 1, "mode": "audit", "os_volume": {"protector": "tpm_pin", "pin": {"enroll": "prompt"}}},
        {"v": 2, "mode": "audit", "os_volume": {"protector": "tpm", "pin": {"enroll": "prompt"}}},
        {"v": 2, "mode": "audit", "os_volume": {"protector": "tpm_pin", "pin": {"enroll": "prompt", "min_length": 5}}},
        {
            "v": 2,
            "mode": "audit",
            "os_volume": {"protector": "tpm_pin", "pin": {"enroll": "prompt", "deadline_hours": 0}},
        },
        {"v": 2, "mode": "audit", "os_volume": {"protector": "tpm_pin", "pin": {"enroll": "ask"}}},
        {"v": 2, "mode": "audit", "os_volume": {"protector": "tpm_pin", "pin": {"enroll": "prompt", "pin": "123456"}}},
        {"v": 2, "mode": "audit", "suspension": {"max_hours": 721}},
        {"v": 2, "mode": "audit", "message": ""},
        {"v": 2, "mode": "audit", "message": "a\nb"},
        {"v": 2, "mode": "audit", "recovery": {"directory_backup": "cloud"}},
        [],
    ],
)
def test_disk_encryption_schema_is_strict(chunk):
    with pytest.raises(PolicyContentError):
        normalise("disk_encryption", chunk)


def test_disk_encryption_v2_and_its_v1():
    full = _stored("disk_encryption", DE_V2)
    assert full["os_volume"]["pin"]["min_length"] == 8
    assert normalise("disk_encryption", {"v": 1, "mode": "audit", "fixed_data_volumes": {"auto_unlock": False}})
    v1, changed = de.for_v1(full)
    assert changed and v1["v"] == 1
    assert "pin" not in v1["os_volume"] and "suspension" not in v1 and "message" not in v1
    assert v1["recovery"] == {"rotate_after_use": True, "rotate_days": 90}
    assert normalise("disk_encryption", v1) == v1
    plain = normalise("disk_encryption", {"v": 2, "mode": "audit"})
    assert de.for_v1(plain) == ({**plain, "v": 1}, False)
    assert de.for_v1(v1) == (v1, False)


def test_the_kinds_are_the_last_of_the_signing_order_with_the_agent_limits():
    # o bloqueio de rede (tests/test_network_block.py) e o controle de aplicativos (fase 3A) vêm depois
    assert SUPPORTED_KINDS[-5:-2] == ("device_control", "firewall_rules", "disk_encryption")
    assert KIND_MAX_BYTES["device_control"] == 128 * 1024
    assert KIND_MAX_BYTES["firewall_rules"] == 256 * 1024
    assert KIND_MAX_BYTES["disk_encryption"] == 16 * 1024
    with pytest.raises(PolicyContentError):
        normalise("disk_encryption", {"v": 2, "mode": "audit", "message": "x" * 512} | {"pad": " " * 16384})


# ------------------------------------------------------------------------------ tipos de política e formulário


def test_types_recommend_off_and_describe_the_composite_fields():
    for policy_type, key in (
        ("device_control", "device_control"),
        ("firewall", "firewall_rules"),
        ("disk_encryption", "disk_encryption"),
    ):
        rec = T.recommended(policy_type)
        assert rec[key]["mode"] == "off"
        assert T.normalise_content(policy_type, {}) == rec
        assert T.chunks_for(policy_type, rec) == rec
        assert T.TYPE_DEVICE_TYPES[policy_type] == T.DEVICE_TYPES
    assert T.recommended("device_control")["device_control"]["v"] == 2
    assert T.recommended("disk_encryption")["disk_encryption"]["v"] == 2
    fields = {tuple(f["path"]): f for f in T.fields("device_control")}
    defaults = fields[("device_control", "defaults")]
    assert defaults["type"] == "device_category_defaults"
    cats = {c["value"]: c for c in defaults["categories"]}
    assert cats["printer"]["v2"] and not cats["optical"]["v2"] and cats["optical"]["read_only"]
    assert cats["encrypted_removable_storage"] == {
        "value": "encrypted_removable_storage",
        "label": T.DEVICE_CATEGORY_LABEL["encrypted_removable_storage"],
        "v2": True,
        "read_only": True,
    }
    exceptions = fields[("device_control", "exceptions")]
    assert exceptions["type"] == "device_exceptions" and "encrypted_removable_storage" not in {
        c["value"] for c in exceptions["categories"]
    }
    assert fields[("device_control", "messages")]["languages"][0] == {"value": "pt-BR", "label": "Português"}
    fw_fields = {tuple(f["path"]): f for f in T.fields("firewall")}
    assert fw_fields[("firewall_rules", "rules")]["type"] == "firewall_rules_list"
    de_fields = {tuple(f["path"]): f for f in T.fields("disk_encryption")}
    assert de_fields[("disk_encryption", "os_volume", "protector")]["platforms"] == ["windows"]
    assert de_fields[("disk_encryption", "os_volume", "require")]["platforms"] == ["linux", "windows"]


def test_unknown_content_keys_and_invalid_chunks_are_refused():
    with pytest.raises(PolicyContentError, match="accepts only"):
        T.normalise_content("firewall", {"device_control": {}})
    with pytest.raises(PolicyContentError, match="firewall_rules"):
        T.normalise_content("firewall", {"firewall_rules": {"mode": "kill"}})


def test_changing_the_category_defaults_is_a_risky_change():
    old = T.recommended("device_control")
    new = copy.deepcopy(old)
    new["device_control"]["defaults"] = {"removable_storage": "block"}
    changes = T.risky_changes("device_control", old, new)
    assert [c["path"] for c in changes] == [["device_control", "defaults"]]
    assert T.risky_changes("device_control", old, copy.deepcopy(old)) == []


# ------------------------------------------------------------------------------ status (§3)


def _report(extra: str) -> dict[str, Any]:
    body = (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="t" softwareVersion="3.0.0"/>{extra}</cs:computerStatus>'
    )
    return parse_status(body.encode()).snapshot()


def test_status_elements_are_converted_by_the_single_rule():
    snap = _report(
        '<deviceControl rev="42" mode="enforce" running="true" enforceable="removable_storage,optical" blocked="2"'
        ' readOnly="1" errors="0" layer="pnp" policyVersion="2" updatedAt="1765000000"/>'
        '<firewallPolicy state="applied" mode="audit" rev="r7" applied="12" unsupported="1" overridden="0"'
        ' conflicts="0" reimposed="0" unsupportedRules="app" wouldBlock="43" updatedAt="1765000000">'
        '<hit rule="default:out" packets="40"/><hit rule="22" packets="3"/></firewallPolicy>'
        '<diskEncryption schema="1" rev="r3" mode="enforce" at="1765000000" tpm="ready" pinAllowed="unknown"'
        ' compliant="false" error="" state="pending" escrowVerify="ok">'
        '<volume id="{v1}" mount="C:" kind="os" protection="on" conversion="fully_encrypted" percent="100"'
        ' escrowed="true" recoveryKeyIds="{p1},{p2}" lastRotation="0"/></diskEncryption>'
    )
    dcs = snap["deviceControl"]
    assert dcs["rev"] == "42" and dcs["running"] is True and dcs["blocked"] == 2 and dcs["policyVersion"] == 2
    assert dcs["enforceable"] == "removable_storage,optical"
    fws = snap["firewallPolicy"]
    assert fws["applied"] == 12 and fws["conflicts"] == "0" and fws["wouldBlock"] == 43
    assert fws["hits"] == [{"rule": "default:out", "packets": 40}, {"rule": "22", "packets": 3}]
    des = snap["diskEncryption"]
    assert des["compliant"] is False and des["pinAllowed"] == "unknown" and des["error"] == ""
    assert des["volumes"] == [
        {
            "id": "{v1}",
            "mount": "C:",
            "kind": "os",
            "protection": "on",
            "conversion": "fully_encrypted",
            "percent": 100,
            "escrowed": True,
            "recoveryKeyIds": "{p1},{p2}",
            "lastRotation": 0,
        }
    ]


def test_status_children_are_bounded_and_long_key_lists_are_dropped_whole():
    hits = "".join(f'<hit rule="r{i}" packets="{i}"/>' for i in range(70))
    ids = ",".join("{" + "a" * 60 + "}" for _ in range(80))
    snap = _report(
        f'<firewallPolicy state="applied" mode="enforce">{hits}</firewallPolicy>'
        f'<diskEncryption mode="audit"><volume id="v" recoveryKeyIds="{ids}"/></diskEncryption>'
        '<deviceControl platform="linux" state="unavailable"/>'
    )
    assert len(snap["firewallPolicy"]["hits"]) == 64 and snap["firewallPolicy"]["hitsTruncated"] is True
    assert snap["diskEncryption"]["volumes"] == [{"id": "v"}]  # nunca uma lista cortada (substituiria senhas)
    assert snap["deviceControl"] == {"platform": "linux", "state": "unavailable"}


# ------------------------------------------------------------------------------ compilação e rebaixamento


@pytest.fixture
def org(api, gw) -> dict[str, Any]:
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    h = auth(admin)
    assert api.get("/api/policies", headers=h).status_code == 200  # políticas base
    new = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-new")
    old = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-old")
    none = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="pilot-none")
    report_status(gw, new, CONTROL_KINDS, extra=V2_EXTRA)
    report_status(gw, old, CONTROL_KINDS)
    report_status(gw, none, ALL_KINDS)
    return {"tenant": tenant, "h": h, "new": new, "old": old, "none": none}


def _publish(api, h: dict[str, str], policy_type: str, content: dict[str, Any]) -> dict[str, Any]:
    p = api.post("/api/policies", json={"name": f"pilot-{policy_type}", "type": policy_type}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "pilot"}]}, headers=h)
    assert r.status_code == 200, r.text
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": content, "note": "piloto"}, headers=h)
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h)
    assert r.status_code == 200, r.text
    return p


def test_base_policies_send_the_off_chunks_only_to_agents_that_announce_them(api, gw, org):
    assert _chunk(org["new"], "device_control") == dc.default()
    assert _chunk(org["new"], "firewall_rules") == fw.default()
    assert _chunk(org["new"], "disk_encryption") == de.default()
    assert _chunk(org["old"], "device_control") == {**dc.default(), "v": 1}
    assert _chunk(org["old"], "disk_encryption") == {**de.default(), "v": 1}
    for kind in ("device_control", "firewall_rules", "disk_encryption"):
        assert _chunk(org["none"], kind) is None


def _stored(kind: str, chunk: dict[str, Any]) -> dict[str, Any]:
    """O chunk que a versão guarda (o conteúdo sobre os valores recomendados)."""
    policy_type = {"device_control": "device_control", "disk_encryption": "disk_encryption"}[kind]
    return T.normalise_content(policy_type, {kind: chunk})[kind]


def test_agents_without_v2_receive_the_v1_and_the_console_counts_them(api, gw, org):
    h = org["h"]
    p = _publish(api, h, "device_control", {"device_control": DC_V2})
    q = _publish(api, h, "disk_encryption", {"disk_encryption": DE_V2})
    _publish(api, h, "firewall", {"firewall_rules": FW})
    assert _chunk(org["new"], "device_control") == _stored("device_control", DC_V2)
    assert _chunk(org["old"], "device_control") == dc.for_v1(_stored("device_control", DC_V2))[0]
    assert _chunk(org["new"], "disk_encryption") == _stored("disk_encryption", DE_V2)
    assert _chunk(org["old"], "disk_encryption") == de.for_v1(_stored("disk_encryption", DE_V2))[0]
    assert (
        _chunk(org["old"], "firewall_rules") == _chunk(org["new"], "firewall_rules") == normalise("firewall_rules", FW)
    )
    # a lista e o impacto: os alvos que recebem a versão reduzida (o que anuncia o chunk sem a v2)
    listed = {x["id"]: x for x in api.get("/api/policies", headers=h).json()["items"]}
    assert listed[p["id"]]["reduced_version_devices"] == 1 and listed[q["id"]]["reduced_version_devices"] == 1
    impact = api.post(f"/api/policies/{p['id']}/impact", json={"content": {"device_control": DC_V2}}, headers=h)
    assert impact.status_code == 200, impact.text
    devices = impact.json()["devices"]
    assert devices["total"] == 3 and devices["device_control_v1"] == 1 and devices["disk_encryption_v1"] == 0
    impact = api.post(f"/api/policies/{q['id']}/impact", json={"content": {"disk_encryption": DE_V2}}, headers=h)
    assert impact.json()["devices"]["disk_encryption_v1"] == 1
    # só o número da versão muda: nada reduzido
    impact = api.post(
        f"/api/policies/{p['id']}/impact", json={"content": {"device_control": {**DC_V1, "v": 2}}}, headers=h
    )
    assert impact.json()["devices"]["device_control_v1"] == 0
    # o agente antigo passa a ler a v2: recompilado no status seguinte
    report_status(gw, org["old"], CONTROL_KINDS, extra=V2_EXTRA)
    assert _chunk(org["old"], "device_control") == _stored("device_control", DC_V2)
    assert _chunk(org["old"], "disk_encryption") == _stored("disk_encryption", DE_V2)
    listed = {x["id"]: x for x in api.get("/api/policies", headers=h).json()["items"]}
    assert listed[p["id"]]["reduced_version_devices"] == 0


def test_an_invalid_version_is_never_stored(api, org):
    p = api.post("/api/policies", json={"name": "x", "type": "firewall"}, headers=org["h"]).json()
    bad = {"firewall_rules": _rule(local_ports=["22"])}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": bad, "note": "x"}, headers=org["h"])
    assert r.status_code == 400 and "firewall_rules" in r.text


@pytest.mark.parametrize(
    ("snapshot", "dc_versions", "de_versions"),
    [
        ({}, {1}, {1}),
        ({"capabilities": {"deviceControlPolicyVersions": "1,2"}}, {1, 2}, {1}),
        ({"policy": {"diskEncryptionPolicyVersions": " 1 , 2 "}}, {1}, {1, 2}),
        (
            {
                "capabilities": {"deviceControlPolicyVersions": "3"},
                "policy": {"diskEncryptionPolicyVersions": "x" * 65},
            },
            {1},
            {1},
        ),
        ({"capabilities": "garbage", "policy": None}, {1}, {1}),
    ],
)
def test_versions_announced(snapshot, dc_versions, de_versions):
    device = Device(status_snapshot=snapshot)
    assert device_control_versions_announced(device) == frozenset(dc_versions)
    assert disk_encryption_versions_announced(device) == frozenset(de_versions)


def test_the_status_reaches_the_snapshot_and_the_device_health(api, gw, org):
    extra = (
        '/><deviceControl rev="r9" mode="enforce" running="false" stale="true" tamper="service_not_running"'
        '/><firewallPolicy state="error" mode="enforce" rev="r7" conflicts="0" lastError="nft"'
        '/><diskEncryption platform="linux" rev="r3" mode="audit" compliant="false" policyError=""'
    )
    body = status_xml(org["old"], CONTROL_KINDS, extra=extra)
    r = gw.post(
        f"/devices/{org['old']['device_id']}/status",
        content=body,
        headers={"Authorization": f"Bearer {org['old']['session_bearer']}"},
    )
    assert r.status_code == 200, r.text
    with session_scope() as db:
        snap = db.get(Device, org["old"]["device_id"]).status_snapshot
    assert snap["deviceControl"]["stale"] is True and snap["diskEncryption"]["compliant"] is False
    health = api.get(f"/api/devices/{org['old']['device_id']}", headers=org["h"]).json()["health"]
    checks = {c["key"]: c for c in health["checks"]}
    assert checks["device_control"]["codes"] == ["device_control_stale", "device_control_tamper"]
    assert checks["firewall"]["codes"] == ["firewall_error"]
    assert checks["disk_encryption"]["state"] == "ok"
    assert json.dumps(snap)  # o snapshot continua JSON puro
