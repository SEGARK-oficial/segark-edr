"""Bloqueio de rede por IOC (contrato do agente ``docs/contratos/bloqueio-rede.md``): o espelho estrito do chunk
``network_block`` (os vetores de ``17_sensor_wire/network_block_tests.rs``), o tipo de política, o envio só a quem
anuncia o tipo, o ``<networkBlock>`` do status, a ação da console ``NetworkBlock`` e os alertas da resposta de rede."""

import copy
import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select

from openedr import actions
from openedr.alerts import FeedRow, candidates, response_outcome, response_report
from openedr.db import session_scope
from openedr.device_health import network_block_check
from openedr.gateway.status_xml import NETWORK_BLOCK_MAX_RECENT, parse_status
from openedr.http import ApiError
from openedr.models import Action, AuditEvent, Device
from openedr.policy import network_block as nb
from openedr.policy import types as T
from openedr.policy.compiler import SUPPORTED_KINDS
from openedr.policy.schemas import KIND_MAX_BYTES, PolicyContentError, normalise
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, report_status
from tests.test_ransomguard import _chunk

# ------------------------------------------------------------------------------ o chunk (paridade com o agente)

# network_block_tests.rs ``FULL``
FULL: dict[str, Any] = {
    "v": 1,
    "mode": "enforce",
    "entries": [
        {"id": "c2-1", "address": "203.0.113.7", "reason": "caso 4711"},
        {"id": "c2-net", "address": "198.51.100.0/24", "direction": "out", "expires_at": 2000000000},
        {"id": "v6", "address": "2001:db8:dead::/48", "direction": "in"},
        {"id": "dom", "domain": "evil.example", "include_subdomains": True},
        {"id": "dom-exato", "domain": "xn--bcher-kva.example", "expires_at": 1000},
    ],
    "never_block": ["10.0.0.0/8", "2001:db8:1::/48"],
    "dynamic": {
        "mode": "enforce",
        "default_ttl_secs": 600,
        "max_ttl_secs": 7200,
        "max_entries": 100,
        "max_per_minute": 10,
    },
}


def _audit(**extra: Any) -> dict[str, Any]:
    return {"v": 1, "mode": "audit", **extra}


def _entry(**entry: Any) -> dict[str, Any]:
    return _audit(entries=[{"id": "a", **entry}])


# network_block_tests.rs ``schema_is_strict``, um a um (e o teto de domínios)
AGENT_BAD: list[Any] = [
    {"v": 2, "mode": "audit"},
    {"v": 1},
    {"v": 1, "mode": "block"},
    _audit(x=1),
    _audit(entries=[{"id": "a"}]),
    _entry(address="1.2.3.4", domain="a.example"),
    _entry(address="1.2.3.4/8"),
    _entry(address="0.0.0.0/7"),
    _entry(address="2000::/15"),
    _entry(address="127.0.0.1"),
    _entry(address="127.0.0.0/8"),
    _entry(address="224.0.0.0/8"),
    _entry(address="169.254.0.0/16"),
    _entry(address="255.0.0.0/8"),
    _entry(address="0.0.0.0/8"),
    _entry(address="ff00::/16"),
    _entry(address="fe80::/16"),
    _entry(address="fe80::1"),
    _entry(address="1.2.3.4", include_subdomains=True),
    _entry(domain="EVIL.example"),
    _entry(domain="evil.example", direction="in"),
    _entry(domain="evil.example", direction="both"),
    _entry(address="1.2.3.4", direction="up"),
    _entry(address="1.2.3.4", expires_at=0),
    _entry(address="1.2.3.4", expires_at=1800000000000),
    _entry(address="1.2.3.4", reason="a\nb"),
    _audit(entries=[{"id": "a", "address": "1.2.3.4"}, {"id": "a", "address": "1.2.3.5"}]),
    _audit(entries=[{"id": "a b", "address": "1.2.3.4"}]),
    _entry(address="1.2.3.4", ttl=1),
    _audit(never_block=["x"]),
    _audit(dynamic={"mode": "enforce", "default_ttl_secs": 30}),
    _audit(dynamic={"mode": "enforce", "default_ttl_secs": 7200, "max_ttl_secs": 3600}),
    _audit(dynamic={"mode": "enforce", "max_ttl_secs": 2592001}),
    _audit(dynamic={"mode": "enforce", "max_entries": 0}),
    _audit(dynamic={"mode": "enforce", "max_entries": 4097}),
    _audit(dynamic={"mode": "enforce", "max_per_minute": 601}),
    _audit(dynamic={"mode": "enforce", "burst": 1}),
    [],
    _audit(entries=[{"id": f"d{i}", "domain": f"d{i}.example"} for i in range(nb.MAX_DOMAIN_ENTRIES + 1)]),
]
# O que o serde do agente também recusa (tipo errado), além dos vetores do agente.
TYPE_BAD: list[Any] = [
    {"v": True, "mode": "audit"},
    {"v": 1.0, "mode": "audit"},
    {"v": "1", "mode": "audit"},
    _entry(address="1.2.3.4", expires_at="2000000000"),
    _entry(address="1.2.3.4", expires_at=True),
    _entry(address="1.2.3.4", expires_at=-5),
    _entry(domain="evil.example", include_subdomains="true"),
    _entry(address=7),
    _entry(address="1.2.3.4", reason=""),
    _entry(address="1.2.3.4", reason="x" * 129),
    _audit(entries=[{"id": "x" * 65, "address": "1.2.3.4"}]),
    _audit(entries=None),
    _audit(dynamic={"mode": "enforce", "max_entries": 10.0}),
    _audit(never_block=["10.0.0.1/8"]),
    _audit(never_block=[f"10.{i // 256}.{i % 256}.0/24" for i in range(nb.MAX_NEVER_BLOCK + 1)]),
    _entry(address=" 1.2.3.4"),
    _entry(address="fe80::1%eth0"),
    _entry(address="::ffff:127.0.0.1"),
    _entry(address="::ffff:10.0.0.0/100"),
    _entry(domain="evil.example."),
    _entry(domain="1.2.3.4"),
    _entry(domain="example"),
    _entry(domain="a_b.example"),
    _entry(domain="é.example"),
    _entry(domain=f"{'a' * 64}.example"),
    _entry(domain="-a.example"),
    _entry(domain="a..example"),
]


def test_the_agents_full_policy_is_kept_and_round_trips():
    out = normalise("network_block", FULL)
    assert out == FULL
    assert normalise("network_block", out) == out
    assert normalise("network_block", {"v": 1, "mode": "audit"}) == {
        "v": 1,
        "mode": "audit",
        "entries": [],
        "never_block": [],
    }
    # dynamic com só o modo: os padrões do agente ficam explícitos
    assert normalise("network_block", _audit(dynamic={"mode": "audit"}))["dynamic"] == {
        **nb.default_dynamic(),
        "mode": "audit",
    }


@pytest.mark.parametrize("chunk", AGENT_BAD, ids=lambda c: json.dumps(c)[:80])
def test_the_agents_bad_vectors_are_refused(chunk):
    with pytest.raises(PolicyContentError):
        normalise("network_block", chunk)


@pytest.mark.parametrize("chunk", TYPE_BAD, ids=lambda c: json.dumps(c, ensure_ascii=False)[:80])
def test_wrong_types_and_edge_values_are_refused(chunk):
    with pytest.raises(PolicyContentError):
        normalise("network_block", chunk)


@pytest.mark.parametrize(
    "entry",
    [
        {"address": "203.0.113.7"},
        {"address": "1.0.0.0/8"},
        {"address": "2001::/16"},
        {"address": "::ffff:198.51.100.0/120"},  # IPv4 mapeado: vira 198.51.100.0/24
        {"address": "203.0.113.7", "direction": "both"},
        {"domain": "a-b.c.example"},
        {"domain": "x1.io", "direction": "out", "include_subdomains": False},
        {"domain": "xn--bcher-kva.example", "expires_at": nb.MAX_EPOCH_SECS},
        {"address": "203.0.113.7", "reason": "x" * 128},
    ],
)
def test_good_entries(entry):
    assert normalise("network_block", _entry(**entry))["entries"] == [{"id": "a", **entry}]


def test_limits_size_and_position_in_the_signing_order():
    # só o controle de aplicativos (fase 3A, tests/test_ai_governance_delivery.py) vem depois
    assert SUPPORTED_KINDS[-2:] == ("network_block", "app_control")
    assert KIND_MAX_BYTES["network_block"] == 512 * 1024
    many = _audit(entries=[{"id": f"e{i}", "address": f"10.{i // 256}.{i % 256}.1"} for i in range(4096)])
    assert len(normalise("network_block", many)["entries"]) == 4096
    too_many = copy.deepcopy(many)
    too_many["entries"].append({"id": "x", "address": "11.0.0.1"})
    with pytest.raises(PolicyContentError, match="até 4096 endereços"):
        normalise("network_block", too_many)
    padded = _audit(entries=[{"id": f"e{i}", "address": "203.0.113.7", "reason": "r" * 128} for i in range(3000)])
    with pytest.raises(PolicyContentError, match="bytes"):
        normalise("network_block", padded)


def test_helpers_mirror_the_agent():
    # o agente aceita o prefixo com zero à esquerda (até 3 dígitos), como o Python
    assert nb.parse_net("1.2.3.0/024") == nb.parse_net("1.2.3.0/24")
    assert nb.parse_net("1.2.3.0/0024") is None
    assert nb.parse_net("::ffff:198.51.100.0/120") == nb.parse_net("198.51.100.0/24")
    assert nb.parse_net("::ffff:203.0.113.7") == nb.parse_net("203.0.113.7")
    never = ("0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "169.254.1.1", "::", "::1", "ff02::1")  # noqa: S104
    # 0.0.0.0/8 e 240.0.0.0/4 inteiras (agente b3d3f12, o vetor do teste dele), também como IPv4 mapeado
    never += ("0.1.2.3", "240.0.0.1", "250.1.2.3", "::ffff:0.1.2.3", "::ffff:240.0.0.1")
    for addr in never:
        assert nb.never_blockable(nb.parse_net(addr)), addr
    for addr in ("203.0.113.7", "10.1.2.3", "2001:db8::1", "1.0.0.0", "223.255.255.255", "::ffff:203.0.113.1"):
        assert not nb.never_blockable(nb.parse_net(addr)), addr
    assert nb.touches_reserved(nb.parse_net("0.0.0.0/4")) and not nb.touches_reserved(nb.parse_net("10.0.0.0/8"))
    assert nb.valid_id("ioc:c2.1_a-b") and not nb.valid_id("a/b")


def test_the_public_doh_list_is_valid_unique_and_outbound_only():
    entries = nb.public_doh_entries()
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)) and all(e["direction"] == "out" for e in entries)
    addresses = {e["address"] for e in entries}
    for expected in ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "8.8.8.8", "2001:4860:4860::8888", "9.9.9.9"):
        assert expected in addresses
    assert "149.112.112.112" in addresses and "94.140.14.14" in addresses and "208.67.222.222" in addresses
    chunk = normalise("network_block", _audit(entries=entries))
    assert chunk["entries"] == entries
    assert all(nb.parse_net(a).prefixlen == nb.parse_net(a).max_prefixlen for a in addresses)


# ------------------------------------------------------------------------------ o tipo de política


def test_the_type_is_off_by_default_and_describes_its_fields():
    rec = T.recommended("network_block")
    assert rec == {"network_block": nb.default()}
    assert rec["network_block"]["mode"] == "off" and rec["network_block"]["dynamic"]["mode"] == "off"
    assert T.normalise_content("network_block", {}) == rec
    assert T.chunks_for("network_block", rec) == rec
    assert T.TYPE_ORDER[-1] == "network_block" and T.TYPE_DEVICE_TYPES["network_block"] == T.DEVICE_TYPES
    fields = {tuple(f["path"]): f for f in T.fields("network_block")}
    entries = fields[("network_block", "entries")]
    assert entries["type"] == "network_block_entries" and entries["risky"]
    assert (entries["max_address_entries"], entries["max_domain_entries"], entries["max_reason"]) == (4096, 1024, 128)
    [preset] = entries["presets"]
    assert preset["id"] == "public_doh" and preset["entries"] == nb.public_doh_entries() and preset["warning"]
    assert fields[("network_block", "never_block")]["type"] == "ip_list"
    assert fields[("network_block", "never_block")]["max_items"] == 256
    assert fields[("network_block", "dynamic", "max_ttl_secs")]["max"] == 2_592_000
    with pytest.raises(PolicyContentError, match="network_block"):
        T.normalise_content("network_block", {"network_block": {"mode": "kill"}})


def test_adding_an_entry_or_a_protected_network_is_a_risky_change():
    old = T.recommended("network_block")
    new = copy.deepcopy(old)
    new["network_block"]["entries"] = [{"id": "c2", "address": "203.0.113.7"}]
    new["network_block"]["never_block"] = ["10.0.0.0/8"]
    changes = T.risky_changes("network_block", old, new)
    assert [c["path"] for c in changes] == [["network_block", "entries"], ["network_block", "never_block"]]
    assert T.risky_changes("network_block", old, copy.deepcopy(old)) == []


# ------------------------------------------------------------------------------ envio só a quem anuncia o tipo

NB_KINDS = f"{ALL_KINDS},firewall_rules,disk_encryption,network_block"
OLD_KINDS = f"{ALL_KINDS},firewall_rules,disk_encryption"


@pytest.fixture
def org(api, gw) -> dict[str, Any]:
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    h = auth(admin)
    assert api.get("/api/policies", headers=h).status_code == 200  # políticas base
    new = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="nb-new")
    old = enroll(gw, make_enrollment_token(tenant, group_name="pilot"), hostname="nb-old")
    report_status(gw, new, NB_KINDS)
    report_status(gw, old, OLD_KINDS)
    return {"tenant": tenant, "h": h, "new": new, "old": old}


def test_only_agents_that_announce_the_kind_ever_receive_it(api, gw, org):
    # a política base (desligada) chega a quem anuncia, explícita (mode=off), e nunca ao agente antigo
    assert _chunk(org["new"], "network_block") == nb.default()
    assert _chunk(org["old"], "network_block") is None
    assert _chunk(org["old"], "firewall_rules") is not None  # o resto do manifesto do antigo segue
    h = org["h"]
    p = api.post("/api/policies", json={"name": "pilot-nb", "type": "network_block"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "pilot"}]}, headers=h)
    assert r.status_code == 200, r.text
    content = {"network_block": FULL}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": content, "note": "piloto"}, headers=h)
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h)
    assert r.status_code == 200, r.text
    assert _chunk(org["new"], "network_block") == FULL
    assert _chunk(org["old"], "network_block") is None
    # o agente antigo atualizado passa a anunciar: recompilado no status seguinte
    report_status(gw, org["old"], NB_KINDS)
    assert _chunk(org["old"], "network_block") == FULL
    # e volta a não receber se deixar de anunciar (rollback do agente)
    report_status(gw, org["old"], OLD_KINDS)
    assert _chunk(org["old"], "network_block") is None


def test_an_invalid_version_is_never_stored(api, org):
    p = api.post("/api/policies", json={"name": "x-nb", "type": "network_block"}, headers=org["h"]).json()
    bad = {"network_block": _entry(address="127.0.0.0/8")}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": bad, "note": "x"}, headers=org["h"])
    assert r.status_code == 400 and "network_block" in r.text and "não bloqueável" in r.text


def test_the_policy_types_api_lists_the_new_type(api, org):
    types = api.get("/api/policy-types", headers=org["h"]).json()["types"]
    nb_type = next(t for t in types if t["type"] == "network_block")
    assert nb_type["label"] == "Bloqueio de rede" and nb_type["chunks"] == ["network_block"]
    assert nb_type["recommended"] == T.recommended("network_block")


# ------------------------------------------------------------------------------ <networkBlock> do status

LINUX = (
    '<networkBlock state="applied" mode="enforce" dynamicMode="audit" rev="r9" addresses="5" domains="1" expired="1"'
    ' overridden="1" dynamic="3" resolved="2" reimposed="0" overriddenEntries="gestao" blockedPolicy="18"'
    ' blockedDynamic="4" blockedDomain="0" refused="protected:2,rate_limited:1" countersSince="1765000000"'
    ' updatedAt="1765000100" consoleActions="block,unblock">'
    '<recent ip="203.0.113.66" origin="dynamic" source="behavior:OEDR-BHV-0104" expiresAt="1765003700"'
    ' detection="det-1"/><recent ip="2001:db8::66" origin="console" source="console:a1" expiresAt="1765090000"/>'
    "</networkBlock>"
)


def _snap(extra: str) -> dict[str, Any]:
    body = (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="t" softwareVersion="3.0.0"/>{extra}</cs:computerStatus>'
    )
    return parse_status(body.encode()).snapshot()


def test_the_linux_status_is_parsed():
    assert _snap(LINUX)["networkBlock"] == {
        "state": "applied",
        "mode": "enforce",
        "dynamicMode": "audit",
        "rev": "r9",
        "addresses": 5,
        "domains": 1,
        "expired": 1,
        "overridden": 1,
        "dynamic": 3,
        "resolved": 2,
        "reimposed": 0,
        "blockedPolicy": 18,
        "blockedDynamic": 4,
        "blockedDomain": 0,
        "countersSince": 1765000000,
        "updatedAt": 1765000100,
        "overriddenEntries": ["gestao"],
        "refused": {"protected": 2, "rate_limited": 1},
        "consoleActions": ["block", "unblock"],
        "recent": [
            {
                "ip": "203.0.113.66",
                "origin": "dynamic",
                "source": "behavior:OEDR-BHV-0104",
                "expiresAt": 1765003700,
                "detection": "det-1",
            },
            {"ip": "2001:db8::66", "origin": "console", "source": "console:a1", "expiresAt": 1765090000},
        ],
    }


def test_the_windows_status_and_the_audit_counters():
    snap = _snap(
        '<networkBlock state="applied" mode="audit" dynamicMode="off" addresses="2" domains="0" expired="0"'
        ' overridden="0" dynamic="0" resolved="0" reimposed="0" filters="4" audited="2" wouldBlockPolicy="7"'
        ' updatedAt="1765000100"/>'
    )["networkBlock"]
    assert snap["filters"] == 4 and snap["audited"] == 2 and snap["wouldBlockPolicy"] == 7
    assert "blockedPolicy" not in snap and "recent" not in snap and "consoleActions" not in snap
    assert _snap('<networkBlock state="unavailable"/>')["networkBlock"] == {"state": "unavailable"}
    assert _snap('<networkBlock state="pending" mode="off" dynamicMode="off"/>')["networkBlock"]["state"] == "pending"
    assert "networkBlock" not in _snap("")


def test_a_hostile_or_malformed_status_is_bounded_and_cleaned():
    recent = "".join(
        f'<recent ip="203.0.113.{i}" origin="dynamic" source="rule:r{i}" expiresAt="{i}"/>' for i in range(40)
    )
    snap = _snap(
        '<networkBlock state="exploded" mode="block" dynamicMode="enforce" rev="r 9" addresses="-1" domains="1e3"'
        ' expired="99999999999999999999" overriddenEntries="ok,a b,&lt;x&gt;,ok" refused="protected:x,ok:3,BAD:1"'
        ' consoleActions="block,drop,unblock,block" lastError="' + "e" * 600 + '" evil="1" foo="bar">'
        '<recent ip="not-an-ip" origin="dynamic" source="rule:x" expiresAt="1"/>'
        '<recent ip="fe80::1%eth0" origin="dynamic" source="rule:x" expiresAt="1"/>'
        '<recent ip="198.51.100.9" origin="weird" source="a&#10;b" expiresAt="soon" detection="d"/>'
        f"{recent}<other/></networkBlock>"
    )["networkBlock"]
    assert snap["state"] == "unknown" and snap["dynamicMode"] == "enforce"
    assert "mode" not in snap and "rev" not in snap and "addresses" not in snap and "domains" not in snap
    assert "expired" not in snap and "evil" not in snap and "foo" not in snap
    assert snap["overriddenEntries"] == ["ok"]
    assert snap["refused"] == {"ok": 3}
    assert snap["consoleActions"] == ["block", "unblock"]
    assert snap["lastError"] == "e" * 512
    assert len(snap["recent"]) == NETWORK_BLOCK_MAX_RECENT and snap["recentTruncated"] is True
    assert snap["recent"][0] == {"ip": "198.51.100.9", "origin": "other", "detection": "d"}
    assert json.dumps(snap)


def test_the_status_reaches_the_snapshot_and_the_health(api, gw, org):
    report_status(gw, org["new"], NB_KINDS, extra=' /><networkBlock state="error" mode="enforce" lastError="esquema"')
    with session_scope() as db:
        snap = db.get(Device, org["new"]["device_id"]).status_snapshot
    assert snap["networkBlock"] == {"state": "error", "mode": "enforce", "lastError": "esquema"}
    health = api.get(f"/api/devices/{org['new']['device_id']}", headers=org["h"]).json()["health"]
    checks = {c["key"]: c for c in health["checks"]}
    assert checks["network_block"]["codes"] == ["network_block_error"]


def test_the_health_check_reads_the_snapshot():
    now = utc_now()
    check = network_block_check(Device(last_status_at=now, status_snapshot={}))
    assert (check.state, check.codes) == ("off", ["network_block_unreported"])
    check = network_block_check(
        Device(last_status_at=now, status_snapshot={"networkBlock": {"state": "applied", "mode": "audit"}})
    )
    assert check.codes == ["network_block_applied"] and check.metrics["networkBlockMode"] == "audit"


# ------------------------------------------------------------------------------ ação da console NetworkBlock

READY = (
    ' /><networkBlock state="applied" mode="enforce" dynamicMode="off" addresses="0" domains="0" expired="0"'
    ' overridden="0" dynamic="0" resolved="0" reimposed="0" updatedAt="1765000100" consoleActions="block,unblock"'
)


@pytest.fixture
def ctx(api, gw) -> dict[str, Any]:
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="nb-host")
    report_status(gw, device, NB_KINDS, extra=READY)
    return {
        "tenant": tenant,
        "device": device,
        "responder": login(api, make_user(tenant, "responder")[1]),
        "analyst": login(api, make_user(tenant, "analyst")[1]),
    }


def _create(api, ctx, payload: dict[str, Any], token: str | None = None, reason: str = "IR-77: C2 do caso"):
    body = {"app_id": "ISOLATION", "kind": "NetworkBlock", "payload": payload, "reason": reason}
    return api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=body, headers=auth(token or ctx["responder"])
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"op": "block", "ips": ["203.0.113.7"]},
        {"op": "block", "ips": ["203.0.113.7", "2001:db8::7"], "ttlSecs": 60},
        {"op": "block", "ips": [f"203.0.113.{i}" for i in range(32)], "ttlSecs": 2_592_000},
        {"op": "unblock", "ips": ["203.0.113.7"]},
        {"op": "unblock", "ips": ["127.0.0.1"], "reason": "limpeza"},  # desbloquear nunca é perigoso
        {"op": "unblock", "ips": ["240.0.0.1", "0.1.2.3"]},
        {"op": "block", "ips": ["223.255.255.255", "1.0.0.0"]},
    ],
)
def test_good_payloads(payload):
    parsed, role, approval = actions.validate_payload("ISOLATION", "NetworkBlock", payload)
    assert parsed == payload and (role, approval) == ("responder", False)


@pytest.mark.parametrize(
    "payload",
    [
        {"op": "drop", "ips": ["203.0.113.7"]},
        {"ips": ["203.0.113.7"]},
        {"op": "block", "ips": []},
        {"op": "block", "ips": [f"203.0.113.{i}" for i in range(33)]},
        {"op": "block", "ips": ["203.0.113.0/24"]},
        {"op": "block", "ips": ["evil.example"]},
        {"op": "block", "ips": ["fe80::1%eth0"]},
        {"op": "block", "ips": ["127.0.0.1"]},
        {"op": "block", "ips": ["::ffff:127.0.0.1"]},
        {"op": "block", "ips": ["224.0.0.1"]},
        # 0.0.0.0/8 e 240.0.0.0/4: never_blockable do agente desde b3d3f12
        {"op": "block", "ips": ["0.1.2.3"]},
        {"op": "block", "ips": ["240.0.0.1"]},
        {"op": "block", "ips": ["::ffff:250.1.2.3"]},
        {"op": "block", "ips": ["203.0.113.7", "203.0.113.7"]},
        {"op": "block", "ips": ["203.0.113.7", "::ffff:203.0.113.7"]},
        {"op": "block", "ips": [7]},
        {"op": "block", "ips": ["203.0.113.7"], "ttlSecs": 59},
        {"op": "block", "ips": ["203.0.113.7"], "ttlSecs": 2_592_001},
        {"op": "block", "ips": ["203.0.113.7"], "ttlSecs": "3600"},
        {"op": "block", "ips": ["203.0.113.7"], "ttlSecs": True},
        {"op": "unblock", "ips": ["203.0.113.7"], "ttlSecs": 3600},
        {"op": "block", "ips": ["203.0.113.7"], "reason": ""},
        {"op": "block", "ips": ["203.0.113.7"], "reason": "x" * 129},
        {"op": "block", "ips": ["203.0.113.7"], "reason": "a\nb"},
        {"op": "block", "ips": ["203.0.113.7"], "extra": 1},
        {"op": "block", "ips": ["203.0.113.7"], "ttl_secs": 3600},
    ],
)
def test_bad_payloads(payload):
    with pytest.raises(ApiError) as e:
        actions.validate_payload("ISOLATION", "NetworkBlock", payload)
    assert e.value.code == "invalid_payload"


def test_readiness_follows_the_agents_announcement_and_the_policy():
    ready = {"networkBlock": {"state": "applied", "mode": "audit", "consoleActions": ["block", "unblock"]}}
    assert actions.network_block_ready(ready, "block") is None
    assert actions.network_block_ready(ready, "unblock") is None
    assert "does not report" in actions.network_block_ready({}, "block")
    only_unblock = copy.deepcopy(ready)
    only_unblock["networkBlock"]["consoleActions"] = ["unblock"]
    assert "does not run block" in actions.network_block_ready(only_unblock, "block")
    for state, mode in (("applied", "off"), ("off", "enforce"), ("unavailable", "enforce"), ("applied", None)):
        snap = {"networkBlock": {"state": state, "mode": mode, "consoleActions": ["block"]}}
        assert "policy is off" in actions.network_block_ready(snap, "block")
    assert actions.network_block_reason("IR-77:\n\tC2  do caso ") == "IR-77: C2 do caso"
    assert len(actions.network_block_reason("x" * 500)) == 128
    assert actions.network_block_reason("\n\n") is None
    assert actions.supported_on("windows", "ISOLATION", "NetworkBlock")
    assert actions.supported_on("linux", "ISOLATION", "NetworkBlock")


def test_the_action_is_created_for_a_responder_with_the_reason_and_audited(api, ctx):
    assert _create(api, ctx, {"op": "block", "ips": ["203.0.113.7"]}, ctx["analyst"]).status_code == 403
    r = _create(api, ctx, {"op": "block", "ips": ["203.0.113.7"], "ttlSecs": 3600}, reason="IR-77:\nC2 do caso")
    assert r.status_code == 201, r.text
    action = r.json()
    assert action["payload"] == {"op": "block", "ips": ["203.0.113.7"], "ttlSecs": 3600, "reason": "IR-77: C2 do caso"}
    assert action["state"] == "queued"
    with session_scope() as db:
        row = db.get(Action, uuid.UUID(action["id"]))
        assert row is not None and row.payload["reason"] == "IR-77: C2 do caso"
        audit = db.execute(
            select(AuditEvent).where(AuditEvent.action == "action.create", AuditEvent.target_id == action["id"])
        ).scalar_one()
        assert audit.detail["kind"] == "ISOLATION/NetworkBlock"
        assert audit.detail["op"] == "block" and audit.detail["ips"] == ["203.0.113.7"]
    r = _create(api, ctx, {"op": "unblock", "ips": ["203.0.113.7"], "reason": "falso positivo"})
    assert r.status_code == 201 and r.json()["payload"]["reason"] == "falso positivo"


def test_the_action_is_refused_where_the_agent_cannot_run_it(api, gw, ctx):
    # o agente não anuncia a operação (versão anterior)
    report_status(gw, ctx["device"], NB_KINDS, extra=READY.replace(' consoleActions="block,unblock"', ""))
    r = _create(api, ctx, {"op": "block", "ips": ["203.0.113.7"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "network_block_unavailable"
    # anuncia só o desbloqueio
    report_status(gw, ctx["device"], NB_KINDS, extra=READY.replace("block,unblock", "unblock"))
    assert _create(api, ctx, {"op": "block", "ips": ["203.0.113.7"]}).status_code == 409
    assert _create(api, ctx, {"op": "unblock", "ips": ["203.0.113.7"]}).status_code == 201
    # a política desligada no host
    report_status(
        gw, ctx["device"], NB_KINDS, extra=READY.replace('state="applied" mode="enforce"', 'state="off" mode="off"')
    )
    r = _create(api, ctx, {"op": "block", "ips": ["203.0.113.7"]})
    assert r.status_code == 409 and "policy is off" in r.json()["error"]["message"]
    # um payload inválido é recusado antes de olhar o host
    assert _create(api, ctx, {"op": "block", "ips": ["10.0.0.0/8"]}).status_code == 400


def test_the_catalog_offers_it_with_the_isolation_role():
    assert actions.CATALOG[("ISOLATION", "NetworkBlock")][1:] == actions.CATALOG[("ISOLATION", "Isolation")][1:]
    view = {(e["app_id"], e["kind"]): e for e in actions.catalog_view()}
    assert view[("ISOLATION", "NetworkBlock")]["platforms"] == ["linux", "windows"]


# ------------------------------------------------------------------------------ alertas da resposta de rede


def _response(details: str, rule: str = "OEDR-LNX-0105") -> dict[str, Any]:
    row = FeedRow(
        "detections",
        {
            "alert_id": f"r-{uuid.uuid4().hex[:8]}",
            "policy_id": f"RESPONSE:{rule}",
            "name": f"Resposta ativa (enforce): {rule}",
            "severity": "high",
            "pid": "812",
            "exe": "/usr/bin/curl",
            "details": details,
        },
        "e-1",
        datetime.fromtimestamp(1_765_000_000, UTC),
    )
    [alert] = candidates([row])
    return alert


def test_network_responses_are_never_read_as_failed_kills():
    ok = _response(
        "acao=block-remote-ip modo=enforce mortos=[] auditados=[] recusados=[] truncado=false cap_kill=false "
        "ip_remoto=203.0.113.66"
    )
    assert ok["title"] == "Resposta de rede: IP remoto 203.0.113.66 bloqueado (OEDR-LNX-0105)"
    assert ok["summary"]["response_outcome"] == "applied" and ok["summary"]["remote_ip"] == "203.0.113.66"
    assert ok["summary"]["response"]["action"] == "block-remote-ip" and ok["severity"] == "high"
    audit = _response("acao=block-remote-ip modo=audit mortos=[] auditados=[] recusados=[] ip_remoto=2001:db8::66")
    assert audit["title"] == "Resposta de rede em auditoria: bloquearia o IP remoto 2001:db8::66 (OEDR-LNX-0105)"
    assert audit["summary"]["response_outcome"] == "audit"
    refused = _response("acao=block-remote-ip modo=enforce mortos=[] recusados=[812:protected] ip_remoto=10.0.0.1")
    assert refused["summary"]["response_outcome"] == "refused"
    assert "não aplicada" in refused["title"] and "protegido" in refused["title"]
    no_target = _response("acao=block-remote-ip modo=enforce mortos=[] recusados=[812:no_target]")
    assert "não tinha IP remoto" in no_target["title"]
    host = _response("acao=isolate-host modo=enforce mortos=[] recusados=[812:already_isolated]")
    assert host["title"].startswith("Resposta de rede não aplicada: host — o host já estava isolado")
    isolated = _response("acao=isolate-host modo=enforce mortos=[] recusados=[]")
    assert isolated["title"] == "Resposta de rede: host isolado (OEDR-LNX-0105)"
    proc = _response(
        "acao=isolate-process-network modo=enforce mortos=[] recusados=[] cgroup=/system.slice/nginx.service"
    )
    assert proc["title"] == "Resposta de rede: rede do processo (/system.slice/nginx.service) isolada (OEDR-LNX-0105)"
    assert proc["summary"]["response"]["cgroup"] == "/system.slice/nginx.service"


def test_the_response_report_parses_the_network_fields_defensively():
    rep = response_report("acao=block-remote-ip modo=enforce ip_remoto=999.1.1.1 cgroup=relative/path")
    assert rep["remote_ip"] == "" and rep["cgroup"] == ""
    rep = response_report("acao=block-remote-ip modo=enforce ip_remoto=::ffff:203.0.113.7 origem=rule")
    assert rep["remote_ip"] == "203.0.113.7", "IPv4 mapeado vira IPv4, igual em qualquer versão do Python"
    assert response_report("acao=block-remote-ip modo=enforce ip_remoto=2001:db8::66")["remote_ip"] == "2001:db8::66"
    assert response_outcome(response_report("acao=isolate-host modo=off")) == "off"
    assert response_outcome(response_report("acao=kill modo=enforce mortos=[] recusados=[]")) == "failed"
    unknown = _response("acao=isolate-process-network modo=enforce mortos=[] recusados=[1:other]")
    assert unknown["summary"]["response_outcome"] == "refused" and "other" in unknown["title"]


# ------------------------------------------------------------------------------ flags da resposta de rede das regras

NETWORK_FLAGS = (
    "response.network_block_enabled",
    "response.network_block_enforce",
    "response.process_isolation_enabled",
    "response.process_isolation_enforce",
)


def test_the_network_response_flags_follow_the_container_isolation_ones():
    from openedr import prevention
    from openedr.policy.schemas import KNOWN_FLAGS

    assert T.NETWORK_RESPONSE_LATER_FLAGS == NETWORK_FLAGS
    rec = T.recommended("threat_protection")["flags"]
    for flag in NETWORK_FLAGS:
        assert flag in KNOWN_FLAGS and flag in T.TYPE_FLAGS["threat_protection"]
        assert rec[flag] is False  # desligadas por padrão
    # só as de imposição exigem o aceite de prevenção; as _enabled sozinhas são a auditoria
    assert "response.network_block_enforce" in prevention.PREVENTION_FLAGS
    assert "response.process_isolation_enforce" in prevention.PREVENTION_FLAGS
    assert "response.network_block_enabled" not in prevention.PREVENTION_FLAGS
    assert "response.process_isolation_enabled" not in prevention.PREVENTION_FLAGS
    assert prevention.decide(None, opt_in=False, policy_flags={"response.network_block_enforce": True}) == (
        prevention.REQUESTED_WITHOUT_OPT_IN
    )
    assert prevention.decide(None, opt_in=False, policy_flags={"response.network_block_enabled": True}) == (
        prevention.DETECT_ONLY
    )
    fields = {tuple(f["path"]): f for f in T.fields("threat_protection")}
    for kind in ("network_block", "process_isolation"):
        enabled = fields[("flags", f"response.{kind}_enabled")]
        enforce = fields[("flags", f"response.{kind}_enforce")]
        assert enabled["type"] == enforce["type"] == "bool" and enabled["risky"] and enforce["risky"]
        assert enforce["depends_on"] == {"path": ["flags", f"response.{kind}_enabled"], "value": True}
        assert "aceite de prevenção" in enforce["label"]
        assert "Nenhuma regra do catálogo" in enabled["help"]
        assert enabled["platforms"] == ["linux"]
    # uma versão guardada antes delas continua sem elas (o mesmo chunk)
    legacy = T.recommended("threat_protection")
    for flag in NETWORK_FLAGS:
        legacy["flags"].pop(flag)
    assert all(f not in T.normalise_content("threat_protection", legacy)["flags"] for f in NETWORK_FLAGS)
    on = T.recommended("threat_protection")
    on["flags"]["response.network_block_enabled"] = True
    assert T.normalise_content("threat_protection", on)["flags"]["response.network_block_enabled"] is True
    changes = T.risky_changes("threat_protection", T.recommended("threat_protection"), on)
    assert [c["path"] for c in changes] == [["flags", "response.network_block_enabled"]]
