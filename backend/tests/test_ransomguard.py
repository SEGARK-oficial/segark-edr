"""RansomGuard on the platform (agent contract docs/contratos/ransomguard.md): the ``ransomguard`` policy chunk (v1
schema, ranges, strictness, compiled only for agents that announce it), the alerts of the ``ransomware_*`` events
(one per detection, updated by the later events, idempotent) and the two signed AV actions."""

import copy
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import select

from openedr.alerts import FeedRow, candidates, ransom_steps
from openedr.db import session_scope
from openedr.models import Action, AlertHistory, AuditEvent, Device, DevicePolicy, Policy, PolicyChunk, PolicyVersion
from openedr.policy import compiler, ransomguard
from openedr.policy import types as T
from openedr.policy.compiler import SUPPORTED_KINDS
from openedr.policy.schemas import PolicyContentError, normalise
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_policies import ALL_KINDS, report_status

# ------------------------------------------------------------------------------ chunk schema (contract §1)

FULL = {
    "v": 1,
    "mode": "audit",
    "rollback": True,
    "windows": {"short_files": 5, "short_secs": 90, "long_files": 50, "long_hours": 24},
    "backup": {
        "max_file_mb": 512,
        "ttl_min": 30,
        "quota_permille": 50,
        "quota_max_gb": 20,
        "memory_mb": 256,
        "preventive_snapshot": False,
    },
    "exclusions": {"path_prefixes": ["/srv/backup/"], "allow_thumbprints": ["a" * 64]},
    "canary_dirs": ["/srv/compartilhado"],
    "remote": {
        "enabled": True,
        "block_ip": True,
        "drop_session": True,
        "block_ttl_min": 1440,
        "never_block": ["10.0.0.0/8"],
    },
}


def _with(path: tuple[str, ...], value: Any, base: dict[str, Any] | None = None) -> dict[str, Any]:
    out = copy.deepcopy(base or FULL)
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return out


def test_the_contract_example_is_valid_and_defaults_are_explicit():
    assert normalise("ransomguard", FULL) == FULL
    minimal = normalise("ransomguard", {"v": 1, "mode": "block"})
    assert minimal == {**_with(("mode",), "block"), "exclusions": {"path_prefixes": [], "allow_thumbprints": []}} | {
        "canary_dirs": [],
        "remote": {**FULL["remote"], "never_block": []},
    }
    assert ransomguard.default()["mode"] == "off"
    # Only Linux agents apply this chunk: a Linux path is accepted (a drive letter is refused, see the cases below)
    assert normalise("ransomguard", _with(("canary_dirs",), ["/srv/dados/compartilhado"]))["canary_dirs"]


RANGES = [
    (("windows", "short_files"), 0, 1001),
    (("windows", "short_secs"), 0, 3601),
    (("windows", "long_files"), 4, 100_001),  # below short_files (5)
    (("windows", "long_hours"), 0, 169),
    (("backup", "max_file_mb"), 0, 16385),
    (("backup", "ttl_min"), 0, 1441),
    (("backup", "quota_permille"), 0, 501),
    (("backup", "quota_max_gb"), 0, 4097),
    (("backup", "memory_mb"), 15, 4097),
    (("remote", "block_ttl_min"), 0, 43201),
]


@pytest.mark.parametrize(("path", "low", "high"), RANGES, ids=[".".join(p) for p, *_ in RANGES])
def test_every_range_is_enforced_at_both_ends(path, low, high):
    for bad in (low, high):
        with pytest.raises(PolicyContentError, match=path[-1]):
            normalise("ransomguard", _with(path, bad))
    # the edges themselves are accepted
    edge = {"short_files": 1, "short_secs": 1, "long_files": 5, "long_hours": 1, "memory_mb": 16}.get(path[-1], 1)
    normalise("ransomguard", _with(path, edge))


@pytest.mark.parametrize(
    "content",
    [
        {**FULL, "extra": 1},
        _with(("windows", "medium_files"), 3),
        _with(("backup", "encrypt_at_rest"), True),
        _with(("exclusions", "header_allowlist"), []),
        _with(("remote", "kill"), True),
    ],
    ids=["top", "windows", "backup", "exclusions", "remote"],
)
def test_an_unknown_field_refuses_the_chunk(content):
    with pytest.raises(PolicyContentError, match="Extra inputs are not permitted"):
        normalise("ransomguard", content)


@pytest.mark.parametrize(
    ("content", "why"),
    [
        ({"mode": "audit"}, "v"),
        ({"v": 1}, "mode"),
        ({"v": 2, "mode": "audit"}, "v"),
        ({"v": True, "mode": "audit"}, "must be an integer"),
        (_with(("mode",), "detect"), "mode"),
        (_with(("rollback",), "true"), "must be true or false"),
        (_with(("windows", "short_files"), 5.0), "must be an integer"),
        (_with(("windows", "short_files"), "5"), "must be an integer"),
        (_with(("windows", "long_hours"), 1, _with(("windows", "short_secs"), 3601)), "short_secs"),
        (_with(("windows", "long_files"), 4), "long_files must be at least short_files"),
        (_with(("exclusions", "path_prefixes"), ["/"]), "root"),
        (_with(("exclusions", "path_prefixes"), ["C:\\"]), "Linux path"),
        (_with(("exclusions", "path_prefixes"), ["C:\\Backup"]), "Linux path"),
        (_with(("canary_dirs",), ["D:/canario"]), "Linux path"),
        (_with(("exclusions", "path_prefixes"), ["srv/backup"]), "absolute"),
        (_with(("exclusions", "path_prefixes"), ["/srv/../etc"]), "'..'"),
        (_with(("exclusions", "path_prefixes"), ["/" + "a" * 1024]), "1024"),
        (_with(("exclusions", "path_prefixes"), ["/srv/a\nb"]), "control"),
        (_with(("exclusions", "path_prefixes"), [f"/p{i}" for i in range(257)]), "at most 256"),
        (_with(("exclusions", "allow_thumbprints"), ["A" * 64]), "lowercase hex"),
        (_with(("exclusions", "allow_thumbprints"), ["a" * 63]), "lowercase hex"),
        (_with(("exclusions", "allow_thumbprints"), ["a" * 64, "a" * 64]), "repeat"),
        (_with(("canary_dirs",), [f"/c{i}" for i in range(65)]), "at most 64"),
        (_with(("canary_dirs",), ["relative"]), "absolute"),
        (_with(("remote", "never_block"), ["10.0.0.0/33"]), "prefix"),
        (_with(("remote", "never_block"), ["fe80::1%eth0"]), "zone"),
        (_with(("remote", "never_block"), ["intranet"]), "not an IP"),
        (_with(("remote", "never_block"), ["10.0.0.1/+8"]), "prefix"),
        (_with(("remote", "never_block"), [f"10.0.{i // 256}.{i % 256}" for i in range(257)]), "at most 256"),
    ],
)
def test_invalid_values_have_clear_reasons(content, why):
    with pytest.raises(PolicyContentError, match=why):
        normalise("ransomguard", content)


def test_the_chunk_is_at_most_64_kib():
    # 1024 thumbprints are allowed by count but not by the agent's 64 KiB cap
    many = [f"{i:064x}" for i in range(ransomguard.MAX_THUMBPRINTS)]
    with pytest.raises(PolicyContentError, match="the agent accepts at most 65536"):
        normalise("ransomguard", _with(("exclusions", "allow_thumbprints"), many))
    normalise("ransomguard", _with(("exclusions", "allow_thumbprints"), many[:900]))


# ------------------------------------------------------------------------------ the threat protection policy


def test_the_migration_freezes_the_same_off_chunk():
    import importlib.util
    from pathlib import Path

    path = Path(__file__).parents[1] / "migrations" / "versions" / "0036_ransomguard_policy.py"
    spec = importlib.util.spec_from_file_location("mig0036", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert ransomguard.default() == module.RANSOMGUARD_OFF


def test_threat_protection_carries_the_section_on_in_block_by_default():
    rec = T.recommended("threat_protection")
    # secure default (migration 0042): block with rollback
    assert rec["ransomguard"] == {**ransomguard.default(), "mode": "block", "rollback": True}
    assert T.chunks_for("threat_protection", rec)["ransomguard"]["mode"] == "block"
    # a version stored before the section existed compiles to the off chunk
    legacy = T.normalise_content("threat_protection", {})
    del legacy["ransomguard"]
    assert T.chunks_for("threat_protection", legacy)["ransomguard"] == ransomguard.default()
    # partial content merges over the defaults; a bad range names the section
    content = T.normalise_content("threat_protection", {"ransomguard": {"mode": "audit", "canary_dirs": ["/srv"]}})
    assert content["ransomguard"] == {**ransomguard.default(), "mode": "audit", "canary_dirs": ["/srv"]}
    with pytest.raises(PolicyContentError, match="ransomguard: windows"):
        T.normalise_content("threat_protection", {"ransomguard": {"mode": "audit", "windows": {"long_files": 1}}})
    with pytest.raises(PolicyContentError, match="ransomguard"):
        T.normalise_content("threat_protection", {"ransomguard": {"mode": "audit", "extra": True}})


def test_mode_rollback_and_new_exclusions_need_a_second_administrator():
    base = T.recommended("threat_protection")
    after = copy.deepcopy(base)
    after["ransomguard"].update(mode="audit", rollback=False)
    after["ransomguard"]["exclusions"]["allow_thumbprints"] = ["b" * 64]
    after["ransomguard"]["remote"]["never_block"] = ["192.168.0.0/16"]
    after["ransomguard"]["canary_dirs"] = ["/srv"]  # not a blind spot
    changed = {tuple(c["path"]) for c in T.risky_changes("threat_protection", base, after)}
    assert changed == {
        ("ransomguard", "mode"),
        ("ransomguard", "rollback"),
        ("ransomguard", "exclusions", "allow_thumbprints"),
        ("ransomguard", "remote", "never_block"),
    }


def test_the_console_form_describes_the_section():
    meta = next(t for t in T.type_metadata()["types"] if t["type"] == "threat_protection")
    assert "ransomguard" in meta["chunks"]
    section = next(s for s in meta["sections"] if s["id"] == "ransomguard")
    fields = {tuple(f["path"]): f for f in section["fields"]}
    mode = fields[("ransomguard", "mode")]
    assert mode["type"] == "enum" and [o["value"] for o in mode["options"]] == ["off", "audit", "block"]
    assert "recomendado: bloquear" in mode["help"].lower()
    assert mode["recommended"] == "block" and mode["advisory"] is True
    assert fields[("ransomguard", "remote", "never_block")]["type"] == "ip_list"
    assert fields[("ransomguard", "exclusions", "allow_thumbprints")]["type"] == "sha256_list"
    for path, low, high in RANGES:
        f = fields[("ransomguard", *path)]
        assert (f["min"], f["max"]) == (low + 1 if path[-1] not in ("long_files",) else 1, high - 1), path


# ------------------------------------------------------------------------------ compilation (announced kinds)


def _chunk(device: dict[str, Any], kind: str = "ransomguard") -> dict[str, Any] | None:
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == kind), None)
        return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content)


def test_ransomguard_comes_between_fim_and_behavior():
    # ...seguido do motor comportamental e das políticas de controle (test_behavior.py)
    i = SUPPORTED_KINDS.index("ransomguard")
    assert SUPPORTED_KINDS[i - 1] == "fim" and SUPPORTED_KINDS[i + 1] == "behavior"


def test_only_agents_that_announce_the_kind_get_the_chunk(api, gw):
    tenant = make_tenant()
    admins = [login(api, make_user(tenant, "admin")[1]) for _ in range(2)]
    # the base policies are created (published) on the tenant's first policy request
    assert api.get("/api/policies", headers=auth(admins[0])).status_code == 200
    knows = enroll(gw, make_enrollment_token(tenant, group_name="files"), hostname="files-1")
    older = enroll(gw, make_enrollment_token(tenant, group_name="files"), hostname="files-2")
    report_status(gw, knows, f"{ALL_KINDS},ransomguard", extra=SAFE_ATTR)
    report_status(gw, older, ALL_KINDS)
    base_chunk = {**ransomguard.default(), "mode": "block"}
    assert _chunk(knows) == base_chunk, "the base policy: block with rollback, every field explicit"
    assert _chunk(older) is None, "an agent that does not know the kind would refuse the whole policy"

    # a group policy moves it to audit: a risky change, published by one administrator (audited)
    h = auth(admins[0])
    p = api.post("/api/policies", json={"name": "files", "type": "threat_protection"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "group", "value": "files"}]}, headers=h)
    assert r.status_code == 200, r.text
    content = {"ransomguard": {"mode": "audit", "canary_dirs": ["/srv/compartilhado"]}}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": content, "note": "rg audit"}, headers=h)
    assert r.status_code == 201, r.text
    assert [c["path"] for c in r.json()["risky_changes"]] == [["ransomguard", "mode"]]
    r = api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h)
    assert r.status_code == 200 and r.json()["state"] == "published", r.text
    chunk = _chunk(knows)
    assert chunk == {**ransomguard.default(), "mode": "audit", "canary_dirs": ["/srv/compartilhado"]}
    assert _chunk(older) is None
    # an invalid version never gets stored
    bad = {"ransomguard": {"mode": "audit", "remote": {"never_block": ["10.0.0.0/40"]}}}
    r = api.post(f"/api/policies/{p['id']}/versions", json={"content": bad, "note": "x"}, headers=h)
    assert r.status_code == 400 and "never_block" in r.text
    # the agent learns the kind: recompiled on its next status
    report_status(gw, older, f"{ALL_KINDS},ransomguard")
    assert _chunk(older)["mode"] == "audit"


# ------------------------------------------------------------------------------ block only to the safe engine (§1.1)

# What a Linux agent with the safe engine adds to its <policy> (contract ransomguard.md §1.1).
SAFE_ATTR = ' ransomguardSafe="2"'


def _device(device: dict[str, Any]) -> Device:
    with session_scope() as db:
        d = db.get(Device, uuid.UUID(device["device_id"]))
        db.expunge(d)
        return d


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        (None, 0),
        ("", 0),
        ("2", 2),
        (" 2 ", 2),
        ("3", 3),
        ("02", 2),
        ("1", 1),
        ("yes", 0),
        ("2.0", 0),
        ("-2", 0),
        ("²", 0),  # a Unicode digit is not a number for the agent contract
        ("1000", 0),
    ],
)
def test_the_safe_engine_attribute_is_read_tolerantly(raw, safe):
    policy = {} if raw is None else {"ransomguardSafe": raw}
    device = Device(os="linux", status_snapshot={"policy": policy})
    assert compiler.ransomguard_safe(device) == safe
    assert compiler.ransomguard_gated(device) is (safe < 2)
    # the Windows agent has its own engine: never gated by the Linux contract
    assert compiler.ransomguard_gated(Device(os="windows", status_snapshot={"policy": policy})) is False
    assert compiler.ransomguard_safe(Device(os="linux", status_snapshot=None)) == 0


def test_the_status_parser_keeps_the_attribute_for_the_compiler(gw):
    tenant = make_tenant()
    d = enroll(gw, make_enrollment_token(tenant), hostname="rg-parse")
    report_status(gw, d, f"{ALL_KINDS},ransomguard", extra=SAFE_ATTR)
    device = _device(d)
    assert device.status_snapshot["policy"]["ransomguardSafe"] == "2"
    assert compiler.ransomguard_safe(device) == 2 and not compiler.ransomguard_gated(device)


def test_gate_turns_block_into_audit_without_rollback_and_leaves_the_rest():
    block = {**ransomguard.default(), "mode": "block", "canary_dirs": ["/srv"]}
    gated, downgraded = compiler.gate_ransomguard(block)
    assert downgraded and gated == {**block, "mode": "audit", "rollback": False}
    assert normalise("ransomguard", gated) == gated  # still the agent's chunk, contract unchanged
    for mode in ("off", "audit"):
        chunk = {**ransomguard.default(), "mode": mode}
        assert compiler.gate_ransomguard(chunk) == (chunk, False)


def test_an_old_linux_agent_gets_audit_until_it_announces_the_safe_engine(api, gw):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    h = auth(admin)
    assert api.get("/api/policies", headers=h).status_code == 200  # base policies: block with rollback (0042)
    old = enroll(gw, make_enrollment_token(tenant), hostname="lab-dev316")
    new = enroll(gw, make_enrollment_token(tenant), hostname="lab-new")
    report_status(gw, old, f"{ALL_KINDS},ransomguard")  # e.g. 3.1.0-dev.316: no ransomguardSafe
    report_status(gw, new, f"{ALL_KINDS},ransomguard", extra=SAFE_ATTR)
    block = {**ransomguard.default(), "mode": "block"}
    assert _chunk(new) == block
    assert _chunk(old) == {**block, "mode": "audit", "rollback": False}
    # the stored policy is untouched: the downgrade is per device, at compile time
    with session_scope() as db:
        base = db.execute(
            select(Policy).where(
                Policy.tenant_id == tenant,
                Policy.is_base.is_(True),
                Policy.type == "threat_protection",
                Policy.device_type == "server",
            )
        ).scalar_one()
        version = db.execute(
            select(PolicyVersion).where(
                PolicyVersion.policy_id == base.id, PolicyVersion.version == base.published_version
            )
        ).scalar_one()
        assert version.content["ransomguard"]["mode"] == "block"
        base_id = str(base.id)

    # the device page says why, and the policy page counts the hosts
    eff = api.get(f"/api/devices/{old['device_id']}/effective-policies", headers=h).json()
    assert eff["ransomguard"] == {"safe_engine": 0, "downgraded": True}
    eff = api.get(f"/api/devices/{new['device_id']}/effective-policies", headers=h).json()
    assert eff["ransomguard"] == {"safe_engine": 2, "downgraded": False}
    view = api.get(f"/api/policies/{base_id}", headers=h).json()
    assert view["ransomguard_downgraded"] == 1 and view["devices"] == {"total": 2, "linux": 2, "windows": 0}

    # a policy in audit is sent as it is to both (nothing to downgrade, nothing to warn about)
    p = api.post("/api/policies", json={"name": "audit", "type": "threat_protection"}, headers=h).json()
    r = api.put(f"/api/policies/{p['id']}/targets", json={"targets": [{"type": "all", "value": ""}]}, headers=h)
    assert r.status_code == 200, r.text
    r = api.post(
        f"/api/policies/{p['id']}/versions",
        json={"content": {"ransomguard": {"mode": "audit"}}, "note": "a"},
        headers=h,
    )
    assert r.status_code == 201, r.text
    assert api.post(f"/api/policies/{p['id']}/versions/2/publish", headers=h).status_code == 200
    assert _chunk(old) == _chunk(new) == {**ransomguard.default(), "mode": "audit"}
    assert (
        api.get(f"/api/devices/{old['device_id']}/effective-policies", headers=h).json()["ransomguard"]["downgraded"]
        is False
    )
    assert api.get(f"/api/policies/{p['id']}", headers=h).json()["ransomguard_downgraded"] == 0
    r = api.post(f"/api/policies/{p['id']}/archive", headers=h)
    assert r.status_code == 200, r.text

    # the old agent is updated and announces the safe engine: block on its next status (recompiled)
    assert _chunk(old)["mode"] == "audit"
    report_status(gw, old, f"{ALL_KINDS},ransomguard", extra=SAFE_ATTR)
    assert _chunk(old) == block
    assert api.get(f"/api/policies/{base_id}", headers=h).json()["ransomguard_downgraded"] == 0


# ------------------------------------------------------------------------------ ransomware_* alerts (contract §2, §4)

LINEAGE = json.dumps(
    [
        {"guid": "1a2b3c4d:700:7000", "pid": 700, "ppid": 650, "exe": "/tmp/.x/locker", "cmdline": "locker -e"},
        {"guid": "1a2b3c4d:650:6000", "pid": 650, "ppid": 1, "exe": "/usr/bin/bash", "user": "ana"},
    ]
)


def rg_event(event_id: str, kind: str, detection_id: str = "4", ts: int | None = None, **extra: str) -> dict[str, Any]:
    """An ``av_events`` row as 14_agent_daemon/sensor_alerts.rs writes a ransomware_* event."""
    t = ts or int(time.time())
    result = {
        "ransomware_suspect": "suspect",
        "ransomware_detected": "contain",
        "ransomware_extended": "contain",
        "ransomware_suppressed": "suppressed",
        "ransomware_cleared": "cleared",
        "ransomware_response": "done",
    }[kind]
    columns = {
        "event_id": event_id,
        "schema": "1",
        "kind": kind,
        "correlation_id": "",
        "quarantine_id": "",
        "threat_name": "OpenEDR.Ransom.Randomized",
        "threat_type": "ransomware",
        "path": "/home/ana/a.docx",
        "sha256": "",
        "succeeded": "true",
        "result": result,
        "trigger": "ransomguard",
        "event_ts": str(t),
        "received_ts": str(t),
        "sensor_boot_id": "b-1",
        "sensor_seq": event_id,
        "rg_detection_id": detection_id,
        "rg_group": "00000000000002bc",
        "rg_mode": "block",
        "rg_algorithms": "randomized,note",
        "rg_processes": "700:7000:/tmp/.x/locker\n701:7001:/tmp/.x/locker:helper",
        "rg_files": "/home/ana/a.docx\n/home/ana/b.xlsx",
        "rg_files_total": "9",
        "rg_remote_clients": "",
        "rg_reason": "5 arquivos em 90 s",
        "process_guid": "1a2b3c4d:700:7000",
        "parent_guid": "1a2b3c4d:650:6000",
        "euser": "ana",
        "login_user": "ana",
        "lineage": LINEAGE,
        "target_kind": "file",
        "target_path": "/home/ana/a.docx",
        "context_source": "engine",
    }
    if kind != "ransomware_response":
        columns.update(pid="700", pid_start_ticks="7000", findings="", severity="high")
    columns.update(extra)
    return {"query": "av_events", "timestamp": t, "columns": columns}


RESPONSE = {
    "rg_rollback": "yes",
    "rg_killed": "1",
    "rg_kill_failed": "701:vivo",
    "rg_restored": "2",
    "rg_removed": "1",
    "rg_conflicts": "0",
    "rg_unrecoverable": "1",
    "rg_restore_failed": "0",
    "rg_rollback_steps": "restore\t/home/ana/a.docx\tdone\ndelete_created\t/home/ana/LEIA.txt\tdone",
    "rg_warnings": "b.xlsx sem cópia (maior que o teto)",
    "rg_blocked_ips": "",
    "rg_block_failed": "",
    "rg_sessions_dropped": "0",
}


def _rows(items: list[dict[str, Any]]) -> list[FeedRow]:
    return [
        FeedRow("av_events", i["columns"], i["columns"]["event_id"], datetime.fromtimestamp(i["timestamp"], UTC))
        for i in items
    ]


def test_only_a_detection_becomes_an_alert_and_its_fields_are_parsed():
    out = candidates(_rows([rg_event(f"e-{k}", k) for k in ("ransomware_suspect", "ransomware_detected")]))
    [alert] = out
    assert (alert["source"], alert["external_id"], alert["severity"], alert["mitre"]) == (
        "av",
        "ransomware:4",
        "high",
        ["T1486"],
    )
    assert (
        alert["title"] == "Ransomware detectado: bloqueio pedido, contenção não confirmada: OpenEDR.Ransom.Randomized"
    )
    rg = alert["summary"]["ransomware"]
    assert rg["processes"] == [
        {"pid": 700, "start": 7000, "image": "/tmp/.x/locker"},
        {"pid": 701, "start": 7001, "image": "/tmp/.x/locker:helper"},  # an image may contain ':'
    ]
    assert rg["files"] == ["/home/ana/a.docx", "/home/ana/b.xlsx"] and rg["files_total"] == 9
    assert rg["algorithms"] == ["randomized", "note"] and rg["state"] == "detected", "contain is the intent"
    s = alert["summary"]
    assert (s["rg_detection_id"], s["process_guid"], s["euser"], s["context_source"]) == (
        "4",
        "1a2b3c4d:700:7000",
        "ana",
        "engine",
    )
    assert [n["exe"] for n in s["context"]["lineage"]] == ["/tmp/.x/locker", "/usr/bin/bash"]
    audit_only = candidates(_rows([rg_event("e-a", "ransomware_detected", result="audit")]))[0]
    assert audit_only["title"].startswith("Ransomware detectado (só auditoria)")
    assert audit_only["summary"]["ransomware"]["state"] == "audit"
    # no (valid) detection id: no alert
    for bad in ("", "0", "x", "18446744073709551616"):
        assert candidates(_rows([rg_event("e-b", "ransomware_detected", detection_id=bad)])) == []


def test_hostile_values_are_bounded():
    many = "\n".join(f"/f/{i}" for i in range(40))
    long_step = "restore\t/" + "a" * 5000 + "\tdone"
    item = rg_event("e-h", "ransomware_detected", rg_files=many, rg_algorithms="randomized,<script>,x" * 10)
    rg = candidates(_rows([item]))[0]["summary"]["ransomware"]
    assert len(rg["files"]) == 16 and rg["files_total"] == 16
    assert "<script>" not in rg["algorithms"] and len(rg["algorithms"]) <= 12
    [step] = ransom_steps(long_step)
    assert step["step"] == "restore" and len(step["path"]) == 1024 and step["result"] == "done"


def _send(gw, device: dict[str, Any], items: list[dict[str, Any]], batch_id: int) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _history(alert_id: str) -> list[dict[str, Any]]:
    with session_scope() as db:
        rows = db.execute(
            select(AlertHistory).where(AlertHistory.alert_id == uuid.UUID(alert_id)).order_by(AlertHistory.id)
        ).scalars()
        return [h.change for h in rows]


@pytest.fixture
def rg_org(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="files-1")
    return {
        "tenant": tenant,
        "device": device,
        "analyst": login(api, make_user(tenant, "analyst")[1]),
        "responder": login(api, make_user(tenant, "responder")[1]),
        "admin": login(api, make_user(tenant, "admin")[1]),
    }


def test_later_events_update_the_same_alert_and_redelivery_changes_nothing(api, gw, rg_org):
    device, h = rg_org["device"], auth(rg_org["analyst"])
    now = int(time.time()) - 600

    def ransom_alerts() -> list[dict[str, Any]]:
        items = api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
        return [a for a in items if a["policy_id"] == "openedr.ransomguard"]

    # an update before its detection is never an alert by itself
    _send(gw, device, [rg_event("r-0", "ransomware_response", detection_id="9", ts=now, **RESPONSE)], 1)
    _send(gw, device, [rg_event("s-1", "ransomware_suspect", ts=now)], 2)
    assert ransom_alerts() == []

    # detection + extension in one batch: one alert, the extension applied after it
    extended = rg_event("x-1", "ransomware_extended", ts=now + 5, rg_files="/home/ana/c.pdf", rg_files_total="12")
    _send(gw, device, [extended, rg_event("d-1", "ransomware_detected", ts=now)], 3)
    [alert] = ransom_alerts()
    assert "ransomware" not in alert["summary"] and "context" not in alert["summary"], "detail only"
    url = f"/api/alerts/{alert['id']}"
    detail = api.get(url, headers=h).json()
    rg = detail["ransomware"]
    assert rg["files"] == ["/home/ana/a.docx", "/home/ana/b.xlsx", "/home/ana/c.pdf"] and rg["files_total"] == 12
    assert detail["context"]["process"]["guid"] == "1a2b3c4d:700:7000"
    assert detail["summary"]["rg_files_total"] == "12"

    # the analyst closes it; the response arrives (rollback done), then the batch is delivered again
    r = api.patch(url, json={"status": "resolved", "resolution": "contido"}, headers=h)
    assert r.status_code == 200, r.text
    response = rg_event("p-1", "ransomware_response", ts=now + 30, **RESPONSE)
    _send(gw, device, [response], 4)
    _send(gw, device, [response], 4)
    _send(gw, device, [rg_event("d-1", "ransomware_detected", ts=now)], 5)  # the detection again
    [same] = ransom_alerts()
    assert same["id"] == alert["id"] and same["status"] == "resolved", "a response does not reopen"
    detail = api.get(url, headers=h).json()
    rg = detail["ransomware"]
    # 701 still alive after the response, 1 file without a copy: partial containment, critical (never "rolled back")
    assert rg["state"] == "containment_partial" and rg["recovery"] == "partial" and len(rg["responses"]) == 1
    assert detail["severity"] == "critical" and detail["title"].startswith("Ransomware: contenção parcial")
    resp = rg["response"]
    assert (resp["result"], resp["rollback"], resp["restored"], resp["removed"], resp["unrecoverable"]) == (
        "done",
        True,
        2,
        1,
        1,
    )
    assert resp["steps"] == [
        {"step": "restore", "path": "/home/ana/a.docx", "result": "done"},
        {"step": "delete_created", "path": "/home/ana/LEIA.txt", "result": "done"},
    ]
    assert resp["kill_failed"] == ["701:vivo"] and resp["warnings"] == ["b.xlsx sem cópia (maior que o teto)"]
    changes = [c for c in _history(alert["id"]) if "ransomware" in c]
    assert [{k: v for k, v in c.items() if k != "why"} for c in changes] == [
        {"ransomware": "extended", "files_total": 12},
        {
            "ransomware": "response",
            "result": "done",
            "rollback": True,
            "state": ["detected", "containment_partial"],
            "severity": ["high", "critical"],
        },
    ]

    # more files after the analyst closed it: the attack goes on, the alert opens again (audited)
    _send(gw, device, [rg_event("x-2", "ransomware_extended", ts=now + 60, rg_files="/home/ana/d.odt")], 6)
    [again] = ransom_alerts()
    assert again["status"] == "new"
    with session_scope() as db:
        reopen = db.execute(select(AuditEvent).where(AuditEvent.action == "alert.reopen")).scalars().all()
        assert alert["id"] in [e.target_id for e in reopen]

    # suppressed / cleared only change the state
    _send(gw, device, [rg_event("c-1", "ransomware_cleared", ts=now + 90)], 7)
    rg = api.get(url, headers=h).json()["ransomware"]
    # the group acted after the kill (x-2): failed; ``cleared`` is the agent's lifecycle, not a containment
    assert (rg["state"], rg["lifecycle"]) == ("containment_failed", "cleared")
    assert len(ransom_alerts()) == 1

    # another detection is another alert
    _send(gw, device, [rg_event("d-2", "ransomware_detected", detection_id="5", ts=now + 100)], 8)
    assert len(ransom_alerts()) == 2


def test_an_attack_that_goes_on_after_its_alert_was_deleted_opens_a_new_alert(api, gw, rg_org):
    """Lab, 2026-12-04: the analyst deleted the alert of the Gunra's first run; the second run encrypted the host
    and every ``ransomware_extended`` of the same detection fell on the deleted alert (data lake only)."""
    device, h = rg_org["device"], auth(rg_org["analyst"])
    admin = auth(rg_org["admin"])
    now = int(time.time()) - 600

    def ransom_alerts() -> list[dict[str, Any]]:
        items = api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
        return [a for a in items if a["policy_id"] == "openedr.ransomguard"]

    _send(gw, device, [rg_event("d-7", "ransomware_detected", detection_id="7", ts=now)], 1)
    [first] = ransom_alerts()
    r = api.post(f"/api/alerts/{first['id']}/delete", headers=admin, json={"reason": "teste de laboratório"})
    assert r.status_code == 200, r.text
    assert ransom_alerts() == []

    # a response / cleared of the deleted detection stays in the data lake
    _send(gw, device, [rg_event("p-7", "ransomware_response", detection_id="7", ts=now + 10, **RESPONSE)], 2)
    assert ransom_alerts() == []

    # the attack goes on (a new process of the group, files): a new, visible alert of the same detection
    late = rg_event(
        "x-7",
        "ransomware_extended",
        detection_id="7",
        ts=now + 60,
        rg_processes="7470:74700:/opt/lab/gunra",
        rg_files="/home/ana/e.pdf\n/usr/lib/x86_64-linux-gnu/libc.so.6",
        rg_files_total="2",
        rg_reason="depois da confirmação: 1 arquivo(s) novo(s); 1 processo(s) novo(s) do grupo contido(s)",
    )
    _send(gw, device, [late], 3)
    _send(gw, device, [late], 3)  # redelivered: still one
    [second] = ransom_alerts()
    assert second["id"] != first["id"] and second["severity"] == "high" and second["status"] == "new"
    assert second["title"] == "Ransomware: o ataque continua na detecção 7 (o alerta anterior foi excluído)"
    detail = api.get(f"/api/alerts/{second['id']}", headers=h).json()
    assert detail["summary"]["rg_continues"] == "after_delete"
    rg = detail["ransomware"]
    assert rg["processes"] == [{"pid": 7470, "start": 74700, "image": "/opt/lab/gunra"}]
    assert len(rg["events"]) == 1 and rg["state"] == "detected"

    # later updates of the detection follow the new alert
    more = rg_event("x-8", "ransomware_extended", detection_id="7", ts=now + 70, rg_files="/home/ana/f.pdf")
    _send(gw, device, [more, rg_event("p-8", "ransomware_response", detection_id="7", ts=now + 80, **RESPONSE)], 4)
    [same] = ransom_alerts()
    assert same["id"] == second["id"]
    rg = api.get(f"/api/alerts/{second['id']}", headers=h).json()["ransomware"]
    assert "/home/ana/f.pdf" in rg["files"] and rg["state"] == "containment_partial"

    # an extension of a detection whose ``detected`` row never arrived is an alert too (its own id)
    _send(gw, device, [rg_event("x-9", "ransomware_extended", detection_id="9", ts=now + 90)], 5)
    lone = [a for a in ransom_alerts() if a["id"] != second["id"]]
    assert [a["title"] for a in lone] == ["Ransomware: o ataque continua na detecção 9 (sem o alerta da detecção)"]
    # and its late ``detected`` row does not duplicate it
    _send(gw, device, [rg_event("d-9", "ransomware_detected", detection_id="9", ts=now + 1)], 6)
    assert len(ransom_alerts()) == 2


def test_an_exec_of_a_blocked_ransomware_binary_has_its_own_title():
    item = rg_event("eb-1", "ransomware_detected")
    c = dict(item["columns"])
    c.update(
        kind="process_anomaly",
        threat_name="OpenEDR.Ransom.ExecBlocked",
        result="blocked",
        succeeded="true",
        trigger="process_inspection",
        findings="ransomguard_exec_blocked,detection:4",
        path="/opt/lab/gunra",
    )
    [alert] = candidates(_rows([{"timestamp": item["timestamp"], "columns": c}]))
    assert (alert["title"], alert["severity"]) == ("Execução de ransomware bloqueada", "high")


def _kill_report(alert_id: str, ts: int, details: str, pid: int = 700) -> dict[str, Any]:
    """The sensor's kill report as agentd journals it (sensor_ingest.rs response_alert)."""
    row = ar.detection(alert_id, pid, "high", name="Resposta ativa (enforce): OpenEDR.Ransom.Randomized", ts=ts)
    row["columns"].update(policy_id="RESPONSE:openedr.ransomguard", details=details, exe="/tmp/.x/locker")
    return row


def test_a_kill_report_in_another_batch_decides_the_containment(api, gw, rg_org):
    """Lab 2026-12-09: the kill report (feed ``detections``) said ``mortos=[]``, every target gone, and the console
    still said "contido". The report and the detection travel in different batches, in any order."""
    device, h = rg_org["device"], auth(rg_org["analyst"])
    now = int(time.time()) - 600
    failed = "acao=kill-group modo=enforce mortos=[] auditados=[] recusados=[700:gone,701:gone] truncado=false"
    _send(gw, device, [_kill_report("k-1", now + 1, failed)], 1)  # before its detection
    _send(gw, device, [rg_event("d-1", "ransomware_detected", ts=now)], 2)
    items = api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
    [ransom] = [a for a in items if a["policy_id"] == "openedr.ransomguard"]
    [kill] = [a for a in items if a["policy_id"] == "RESPONSE:openedr.ransomguard"]
    assert kill["severity"] == "critical" and kill["title"].startswith("Resposta ativa falhou: nenhum processo")
    assert (ransom["severity"], ransom["title"]) == (
        "critical",
        "Ransomware: contenção falhou: OpenEDR.Ransom.Randomized",
    )
    detail = api.get(f"/api/alerts/{ransom['id']}", headers=h).json()
    rg = detail["ransomware"]
    assert (rg["state"], rg["containment"], rg["gone"]) == ("containment_failed", "failed", 2)
    assert rg["why"][0] == "Nenhum processo do ataque foi encerrado."
    assert detail["summary"]["contained"] == "false"
    assert api.get(f"/api/alerts/{kill['id']}", headers=h).json()["summary"]["ransomware_alert_id"] == ransom["id"]
    # redelivering the report changes nothing; a kill of the real actor afterwards, with no activity, contains it
    _send(gw, device, [_kill_report("k-1", now + 1, failed)], 1)
    ok = "acao=kill-group modo=enforce mortos=[7470] auditados=[] recusados=[] truncado=false"
    late = rg_event("x-1", "ransomware_extended", ts=now + 2, rg_processes="7470:74700:/opt/lab/locker")
    _send(gw, device, [late], 3)
    _send(gw, device, [_kill_report("k-2", now + 3, ok, pid=7470)], 4)
    rg = api.get(f"/api/alerts/{ransom['id']}", headers=h).json()["ransomware"]
    assert rg["state"] == "contained" and rg["killed_pids"] == [7470] and len(rg["kills"]) == 2
    # the severity never goes back down by itself
    assert api.get(f"/api/alerts/{ransom['id']}", headers=h).json()["severity"] == "critical"


def _sensor_status(device: dict[str, Any], state: str, services: str = "") -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?><cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        '<meta timestamp="t" softwareVersion="3.3.0"/>'
        f"<deviceId>{device['device_id']}</deviceId><tenantId>{device['tenant_id']}</tenantId>"
        f'<sensorHealth state="{state}" programsLoaded="12" programsAttached="12" bootId="b-1"/>{services}'
        f'<policy revApplied="" revAvailable="" lastCheck="0" hasError="false" chunksDownloaded="0" bytesSaved="0" '
        f'rollbacks="0" chunkKinds="{ALL_KINDS}"/></cs:computerStatus>'
    )


def _post_status(gw, device: dict[str, Any], xml: str) -> None:
    r = gw.post(
        f"/devices/{device['device_id']}/status",
        content=xml,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )
    assert r.status_code == 200, r.text


def test_the_sensor_out_during_an_open_incident_is_a_critical_alert_at_once(api, gw, rg_org):
    device, h = rg_org["device"], auth(rg_org["analyst"])
    now = int(time.time()) - 60

    def platform_alerts() -> list[dict[str, Any]]:
        items = api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
        return [a for a in items if a["policy_id"] == "SENSOR-OUT-DURING-INCIDENT"]

    # no incident: a disconnected sensor is device health only
    _post_status(gw, device, _sensor_status(device, "disconnected"))
    assert platform_alerts() == []
    _post_status(gw, device, _sensor_status(device, "connected"))

    _send(gw, device, [rg_event("d-1", "ransomware_detected", ts=now)], 1)
    _post_status(gw, device, _sensor_status(device, "disconnected"))
    _post_status(gw, device, _sensor_status(device, "disconnected"))  # the next status: still one alert
    [out] = platform_alerts()
    assert out["severity"] == "critical" and out["title"].startswith(
        "Sensor fora durante incidente aberto (ransomware)"
    )
    incident = next(
        a
        for a in api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
        if a["policy_id"] == "openedr.ransomguard"
    )
    detail = api.get(f"/api/alerts/{incident['id']}", headers=h).json()
    assert detail["summary"]["sensor_out_alert_id"] == out["id"]
    assert any(e["change"].get("sensor") == "out" for e in detail["history"])

    # the agent's own SENSOR-DOWN during the incident: critical, said so
    down = ar.detection("sd-1", 812, "high", name="SENSOR-DOWN", mitre="T1562.001", exe="/x", ts=now + 30)
    down["columns"].update(policy_id="SENSOR-DOWN", details="motivo=failed unit=sensor-ebpf.service calado_s=301")
    _send(gw, device, [down], 2)
    items = api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
    [sd] = [a for a in items if a["policy_id"] == "SENSOR-DOWN"]
    assert sd["severity"] == "critical" and sd["title"].endswith("— durante incidente aberto")

    # and the planned restart that did not come back (agent PR A)
    failed = ar.detection("rf-1", 812, "critical", name="SENSOR-RESTART-FAILED", mitre="T1562.001", exe="/x", ts=now)
    failed["columns"].update(
        policy_id="SENSOR-RESTART-FAILED", details="componente=sensor-ebpf motivo=re-exec_falhou_ENOENT"
    )
    _send(gw, device, [failed], 3)
    items = api.get("/api/alerts", params={"status": ""}, headers=h).json()["items"]
    [rf] = [a for a in items if a["policy_id"] == "SENSOR-RESTART-FAILED"]
    assert rf["severity"] == "critical"
    assert rf["title"].startswith("Sensor não voltou do reinício planejado (sensor-ebpf)")


# ------------------------------------------------------------------------------ actions (contract §3)


def _act(api, token: str, device: dict[str, Any], kind: str, payload: Any) -> Any:
    body = {"app_id": "AV", "kind": kind, "payload": payload, "reason": "falso positivo confirmado"}
    return api.post(f"/api/devices/{device['device_id']}/actions", json=body, headers=auth(token))


@pytest.mark.usefixtures("second_approval_on")
def test_rollback_and_release_are_signed_av_actions_with_a_strict_payload(api, gw, rg_org):
    device = rg_org["device"]
    _send(gw, device, [rg_event("d-7", "ransomware_detected", detection_id="7")], 1)
    for kind in ("RansomwareRollback", "RansomwareRelease"):
        r = _act(api, rg_org["analyst"], device, kind, {"detectionId": 7})
        assert r.status_code == 403, "responder role"
        r = _act(api, rg_org["responder"], device, kind, {"detectionId": 7})
        assert r.status_code == 201, r.text
        action = r.json()
        assert (action["app_id"], action["kind"], action["state"], action["payload"]) == (
            "AV",
            kind,
            # releasing cannot be undone (A2): a second operator approves it; redoing the rollback does not wait
            "requested" if kind == "RansomwareRelease" else "queued",
            {"detectionId": 7},
        )
        with session_scope() as db:
            stored = db.get(Action, uuid.UUID(action["id"]))
            assert stored.payload == {"detectionId": 7}
            audit = db.execute(
                select(AuditEvent).where(AuditEvent.action == "action.create", AuditEvent.target_id == action["id"])
            ).scalar_one()
            assert audit.detail["kind"] == f"AV/{kind}"
        for bad in ({"detectionId": "7"}, {"detectionId": 0}, {"detectionId": 7.0}, {"detectionId": True}, {}):
            r = _act(api, rg_org["responder"], device, kind, bad)
            assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_payload", bad
        r = _act(api, rg_org["responder"], device, kind, {"detectionId": 7, "ip": "10.0.0.1"})
        assert r.status_code == 400
        # an id this device never reported is refused
        r = _act(api, rg_org["responder"], device, kind, {"detectionId": 8})
        assert r.status_code == 404 and r.json()["error"]["code"] == "detection_not_found"


@pytest.mark.usefixtures("second_approval_on")
def test_release_needs_a_second_operator(api, gw, rg_org):
    """A2 (security review 05/11/2026): RansomwareRelease frees the copies and the IP for good; another operator
    approves it before the signer ever signs it, as the quarantine actions."""
    device = rg_org["device"]
    _send(gw, device, [rg_event("d-9", "ransomware_detected", detection_id="9")], 1)
    created = _act(api, rg_org["responder"], device, "RansomwareRelease", {"detectionId": 9}).json()
    assert created["state"] == "requested" and not created.get("approved_by")
    r = api.post(f"/api/actions/{created['id']}/approve", headers=auth(rg_org["responder"]))
    assert r.status_code == 403, "responder role cannot approve"
    r = api.post(f"/api/actions/{created['id']}/approve", headers=auth(rg_org["admin"]))
    assert r.status_code == 200 and r.json()["state"] == "queued" and r.json()["approved_by"], r.text


def test_the_detection_must_belong_to_that_device_and_tenant(api, gw, rg_org):
    _send(gw, rg_org["device"], [rg_event("d-3", "ransomware_detected", detection_id="3")], 1)
    other = enroll(gw, make_enrollment_token(rg_org["tenant"]), hostname="files-2")
    r = _act(api, rg_org["responder"], other, "RansomwareRelease", {"detectionId": 3})
    assert r.status_code == 404
    windows = enroll(gw, make_enrollment_token(rg_org["tenant"]), hostname="win-1", os="windows")
    r = _act(api, rg_org["responder"], windows, "RansomwareRollback", {"detectionId": 3})
    assert r.status_code == 400 and r.json()["error"]["code"] == "unsupported_on_windows"
