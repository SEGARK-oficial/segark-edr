"""Windows Server File Integrity Monitoring on the platform: the ``file_integrity`` policy type and its ``fim``
chunk (Python mirror of the agent grammar, normalisation fixed point, server-only compilation), the ``fim_events``
feed (typed table, per-device view, RBAC and tenant scope) and the agent's ``<fim>`` status (health and its SQL
twin)."""

import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text

from openedr import clickhouse, device_health
from openedr.db import session_scope
from openedr.gateway.feeds import decode_batch, event_id
from openedr.gateway.status_xml import parse_fim, parse_status
from openedr.models import Device, DevicePolicy, PolicyChunk
from openedr.policy import fim
from openedr.policy import types as T
from openedr.policy.compiler import announced_kinds
from openedr.policy.schemas import PolicyContentError, normalise
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

# The grammar vectors shared with the signer. The signer's copy (signer/tests/data/fim_cases.json) is the source;
# this one keeps the backend tests whole in the public source tree, which has no signer/.
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "fim_cases.json"
SIGNER_CASES = Path(__file__).resolve().parents[2] / "signer" / "tests" / "data" / "fim_cases.json"
CASES = json.loads(FIXTURE.read_text("utf-8"))


@pytest.mark.skipif(not SIGNER_CASES.is_file(), reason="signer source not in this tree (public source)")
def test_fim_vectors_match_the_signer() -> None:
    assert json.loads(SIGNER_CASES.read_text("utf-8")) == CASES, "copy signer/tests/data/fim_cases.json to fixtures/"


# ------------------------------------------------------------------------------ grammar (mirror of sensor_wire::fim)


@pytest.mark.parametrize("case", CASES["valid"], ids=lambda c: json.dumps(c)[:80])
def test_the_mirror_accepts_what_the_agent_accepts(case):
    out = fim.normalise(case)
    assert fim.normalise(out) == out, "normalisation is a fixed point"
    assert set(out) == set(fim.POLICY_KEYS) and all(
        set(r) == set(fim.RULE_KEYS) for r in out["include"] + out["exclude"]
    )


@pytest.mark.parametrize("case", CASES["refused"], ids=lambda c: json.dumps(c)[:80])
def test_the_mirror_refuses_what_the_agent_refuses(case):
    with pytest.raises(fim.FimError):
        fim.normalise(case)
    with pytest.raises(PolicyContentError):
        normalise("fim", case)


def test_rule_counts_and_chunk_size_are_capped():
    rule = {"kind": "file", "path": "C:\\d"}
    with pytest.raises(fim.FimError, match="more than 1024"):
        fim.normalise({"v": 1, "enabled": True, "include": [rule] * (fim.MAX_INCLUDE + 1)})
    with pytest.raises(fim.FimError, match="more than 256"):
        fim.normalise({"v": 1, "enabled": True, "exclude": [rule] * (fim.MAX_EXCLUDE + 1)})
    fim.normalise({"v": 1, "enabled": True, "include": [rule] * fim.MAX_INCLUDE})
    long = {"kind": "file", "path": "C:\\" + "\\".join(["a" * 7] * 60)}
    with pytest.raises(fim.FimError, match="the agent accepts at most"):
        fim.normalise({"v": 1, "enabled": True, "include": [long] * fim.MAX_INCLUDE})


def test_policy_content_is_explicit_and_a_fixed_point():
    content = T.normalise_content(
        "file_integrity",
        {"fim": {"enabled": True, "include": [{"kind": "registry", "path": "HKLM\\SOFTWARE\\Vendor"}]}},
    )
    assert content == {
        "fim": {
            "v": 1,
            "enabled": True,
            "default_rules": True,
            "include": [
                {
                    "kind": "registry",
                    "path": "HKLM\\SOFTWARE\\Vendor",
                    "recursive": True,
                    "extensions": [],
                    "value": None,
                    "values": True,
                    "alert": False,
                }
            ],
            "exclude": [],
            "limits": {"max_events_per_sec": 100, "hash_max_bytes": 33554432, "store_max_records": 100000},
        }
    }
    assert T.normalise_content("file_integrity", content) == content
    assert T.normalise_content("file_integrity", {}) == T.recommended("file_integrity")
    # secure default (migration 0042): on with the agent's default rules; only Windows servers receive it
    assert T.recommended("file_integrity")["fim"]["enabled"] is True
    assert T.chunks_for("file_integrity", content) == {"fim": content["fim"]}
    with pytest.raises(PolicyContentError, match="fim"):
        T.normalise_content("file_integrity", {"fim": {"include": [{"kind": "file", "path": "C:/x"}]}})
    with pytest.raises(PolicyContentError):
        T.normalise_content("file_integrity", {"flags": {}})


def test_no_fim_change_needs_a_second_admin():
    # Product decision: no four-eyes for FIM; exclusions publish with one admin.
    base = T.recommended("file_integrity")
    after = T.normalise_content("file_integrity", {"fim": {"exclude": [{"kind": "file", "path": "C:\\inetpub"}]}})
    assert T.risky_changes("file_integrity", base, after) == []
    after = T.normalise_content("file_integrity", {"fim": {"default_rules": False}})
    assert T.risky_changes("file_integrity", base, after) == []
    assert T.fields("file_integrity") and all(not f["risky"] for f in T.fields("file_integrity"))
    after = T.normalise_content(
        "file_integrity", {"fim": {"enabled": True, "include": [{"kind": "file", "path": "D:\\"}]}}
    )
    assert T.risky_changes("file_integrity", base, after) == []


# ------------------------------------------------------------------------------ server-only compilation


def _device(os: str, is_server: bool | None, kinds: str = "fim,windows_scan_exclusions"):
    return SimpleNamespace(
        os=os, is_server=is_server, status_snapshot={"policy": {"chunkKinds": kinds}, "sensorHealth": {"x": 1}}
    )


def test_only_windows_servers_that_announce_it_get_the_chunk():
    assert "fim" in announced_kinds(_device("windows", True))
    assert "fim" not in announced_kinds(_device("windows", False)), "a workstation never gets FIM"
    assert "fim" not in announced_kinds(_device("windows", None)), "a device that never reported isServer"
    assert "fim" not in announced_kinds(_device("linux", True))
    assert "fim" not in announced_kinds(_device("windows", True, "windows_scan_exclusions"))


def _status(gw, device, *, server: bool, kinds: str, extra: str = "") -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")}" softwareVersion="1.0.0"/>'
        f"<computerName>WIN-FIM</computerName><isServer>{'true' if server else 'false'}</isServer>"
        f"<operatingSystem>Windows Server 2022 Standard</operatingSystem>"
        f'<policy revApplied="" chunkKinds="{kinds}" enforcedKinds="fim"/>{extra}'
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


def _fim_chunk(device) -> dict | None:
    with session_scope() as db:
        manifest = db.get(DevicePolicy, uuid.UUID(device["device_id"]))
        ref = next((c for c in (manifest.chunks if manifest else []) if c["kind"] == "fim"), None)
        return None if ref is None else json.loads(db.get(PolicyChunk, ref["sha256"]).content)


def test_a_published_policy_reaches_servers_only_and_follows_is_server(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    server = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="srv")
    workstation = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="ws")
    bases = [p for p in api.get("/api/policies", headers=auth(token)).json()["items"] if p["is_base"]]
    base = next(p for p in bases if p["type"] == "file_integrity")
    content = {
        "fim": {
            "enabled": True,
            "include": [{"kind": "file", "path": "C:\\inetpub\\wwwroot", "extensions": ["config"], "alert": True}],
        }
    }
    r = api.post(f"/api/policies/{base['id']}/versions", json={"content": content, "note": "fim"}, headers=auth(token))
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{base['id']}/versions/{r.json()['version']}/publish", headers=auth(token))
    assert r.status_code == 200, r.text
    kinds = "isolation_exceptions,allowlists,feature_flags,windows_scan_exclusions,fim"
    _status(gw, server, server=True, kinds=kinds)
    _status(gw, workstation, server=False, kinds=kinds)
    chunk = _fim_chunk(server)
    assert chunk is not None and chunk["enabled"] is True and chunk["include"][0]["alert"] is True
    assert chunk == fim.normalise(chunk), "the chunk is the stored canonical content"
    assert _fim_chunk(workstation) is None
    effective = api.get(f"/api/devices/{workstation['device_id']}/effective-policies", headers=auth(token)).json()
    assert "fim" not in effective["not_announced"], "server-only: not 'missing' on a workstation"
    # the workstation is promoted (isServer flips, same chunkKinds): recompiled on that status
    _status(gw, workstation, server=True, kinds=kinds)
    assert _fim_chunk(workstation) is not None
    _status(gw, server, server=False, kinds=kinds)
    assert _fim_chunk(server) is None


# ------------------------------------------------------------------------------ <fim> status and health


FIM_ELEMENT = (
    '<fim schema="1" state="{state}" applicable="true" enabled="true" sources="usn,registry" volumes="2" '
    'fileRules="40" registryRules="60" registryWatches="31" recorded="12" uploaded="10" pending="{pending}" '
    'suppressed="0" dropped="0" rescans="1" lastEventAt="1800000000" lastError="{error}"/>'
)


def test_the_status_element_keeps_tokens_and_numbers_only():
    rep = parse_fim(
        {
            "schema": "1",
            "state": "degraded",
            "sources": "registry,usn",
            "recorded": "5",
            "pending": "x",
            "lastError": "usn_open_failed",
            "applicable": "true",
            "enabled": "maybe",
            "lastEventAt": "0",
        }
    )
    assert rep.snapshot() == {
        "state": "degraded",
        "applicable": "true",
        "sources": "usn,registry",
        "recorded": "5",
        "lastError": "usn_open_failed",
    }
    assert parse_fim({"state": "bogus", "sources": "usn,disk", "lastError": "Bad Error!"}).snapshot() == {}
    assert parse_fim({"schema": "2", "state": "active"}).snapshot() == {}
    assert parse_fim({"state": "active", "lastError": ""}).snapshot() == {"state": "active"}
    # robustness counters of the agent review round: bounded numbers, absent = not reported
    rep = parse_fim(
        {
            "state": "degraded",
            "deadWatches": "2",
            "pendingWatches": "1",
            "journalErrors": "3",
            "unresolved": "40",
            "hashSkipped": "9",
            "parseErrors": "1",
            "truncatedWatches": "-1",
            "uploadPaused": "12",
            "truncatedRoots": "1",
            "lastError": "upload_paused",
        }
    )
    assert rep.counters == {
        "dead_watches": 2,
        "pending_watches": 1,
        "journal_errors": 3,
        "unresolved": 40,
        "hash_skipped": 9,
        "parse_errors": 1,
        "upload_paused": 12,
        "truncated_roots": 1,
    }
    assert rep.last_error == "upload_paused" and rep.snapshot()["uploadPaused"] == "12"
    assert rep.snapshot()["deadWatches"] == "2" and "truncatedWatches" not in rep.snapshot()


@pytest.mark.parametrize(
    ("state", "pending", "error", "overall", "check_state", "code"),
    [
        ("active", "3", "", "good", "ok", "fim_active"),
        ("starting", "0", "", "good", "ok", "fim_starting"),
        ("active", str(device_health.FIM_PENDING_WARN), "", "warning", "warning", "fim_upload_backlog"),
        ("degraded", "0", "registry_watch_failed", "warning", "warning", "fim_degraded"),
        ("error", "0", "store_failed", "bad", "bad", "fim_error"),
        ("error", "0", "product_type_unknown", "bad", "bad", "fim_product_type_unknown"),
        ("disabled", "0", "", "good", "off", "fim_disabled"),
        ("not_applicable", "0", "", "good", "off", "fim_not_applicable"),
    ],
)
def test_device_health_judges_fim_and_its_sql_twin_agrees(gw, state, pending, error, overall, check_state, code):
    tenant = make_tenant()
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    now_s = int(utc_now().timestamp())
    health = f'<health schema="1" coverage="runtime" state="good" at="{now_s}"/>'
    element = FIM_ELEMENT.format(state=state, pending=pending, error=error)
    _status(gw, win, server=state != "not_applicable", kinds="fim", extra=health + element)
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(win["device_id"]))
        assert device.status_snapshot["fim"]["state"] == state
        h = device_health.evaluate(device, now, timeout)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device.id)
        ).scalar_one()
    check = next(c for c in h.checks if c.key == "fim")
    assert (check.state, check.codes) == (check_state, [code])
    assert h.state == overall and sql_state == overall, h.reasons
    assert check.metrics["fimRecorded"] == 12


def test_linux_and_silent_agents_have_no_fim_degradation():
    parsed = parse_status(
        b'<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        b'<meta timestamp="2026-10-31T00:00:00Z"/><fim schema="1" state="error" lastError="x"/></cs:computerStatus>'
    )
    assert parsed.snapshot()["fim"] == {"state": "error", "lastError": "x"}
    device = SimpleNamespace(os="linux", last_status_at=utc_now(), status_snapshot=parsed.snapshot())
    assert device_health.fim_check(device).codes == ["fim_unreported"]  # type: ignore[arg-type]


# ------------------------------------------------------------------------------ fim_events feed and console view


def _row(change: str, path: str, ts: int, **columns: str) -> dict:
    base = {
        "record_id": f"r-{uuid.uuid4().hex[:8]}",
        "change": change,
        "target_kind": "registry_value" if change.startswith("reg_value") else "file",
        "path": path,
        "source": "usn",
        "attribution": "none",
        "attribution_note": "usn_has_no_process",
        "alert": "false",
        "observed_ns": str(ts * 1_000_000_000),
    }
    base.update(columns)
    return {"query": "fim_events", "timestamp": ts, "columns": base}


def test_fim_rows_land_in_the_typed_table_and_the_device_view_filters_them(api, gw):
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    _, viewer = make_user(tenant, "viewer")
    token, viewer_token = login(api, analyst), login(api, viewer)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    other = enroll(gw, make_enrollment_token(make_tenant()), os="windows")
    now = int(utc_now().timestamp())
    items = [
        _row(
            "file_modify",
            "C:\\inetpub\\wwwroot\\web.config",
            now - 30,
            size="2048",
            sha256="AB" * 32,
            hash_state="computed",
            alert="true",
            rule="C:\\inetpub\\wwwroot",
        ),
        _row(
            "file_rename",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            now - 20,
            old_path="C:\\Windows\\System32\\drivers\\etc\\hosts.tmp",
            security_changed="true",
        ),
        _row(
            "reg_value_set",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            now - 10,
            value_name="Updater",
            value_type="REG_SZ",
            value_size="40",
            value_redacted="false",
            source="registry_notify",
            attribution="kernel",
            attribution_note="",
            pid="4242",
            process="C:\\Temp\\evil.exe",
            user="CORP\\bob",
            user_sid="S-1-5-21-1-2-3-1105",
        ),
    ]
    body, headers = feed_request(win, items, batch_id=5)
    r = gw.post(f"/devices/{win['device_id']}/feeds/fim_events", content=body, headers=headers)
    assert r.status_code == 202 and r.json()["accepted"] == 3, r.text
    url = f"/api/devices/{win['device_id']}/fim"
    page = api.get(url, headers=auth(token)).json()
    assert [i["change"] for i in page["items"]] == ["reg_value_set", "file_rename", "file_modify"]
    reg = page["items"][0]
    assert reg["pid"] == 4242 and reg["process"] == "C:\\Temp\\evil.exe" and reg["attribution"] == "kernel"
    assert reg["value_name"] == "Updater" and reg["value_redacted"] is False
    modify = page["items"][2]
    assert modify["sha256"] == "ab" * 32 and modify["size"] == 2048 and modify["alert"] is True
    assert modify["pid"] == 0 and modify["attribution"] == "none", "no attribution is invented"
    assert page["items"][1]["security_changed"] is True and page["items"][1]["old_path"].endswith("hosts.tmp")
    # filters: path substring (case-insensitive, old path too), change types, alerts
    assert [i["change"] for i in api.get(url, params={"path": "HOSTS.TMP"}, headers=auth(token)).json()["items"]] == [
        "file_rename"
    ]
    got = api.get(url, params={"change": "file_modify,reg_value_set"}, headers=auth(token)).json()["items"]
    assert sorted(i["change"] for i in got) == ["file_modify", "reg_value_set"]
    assert [i["change"] for i in api.get(url, params={"alerts": "true"}, headers=auth(token)).json()["items"]] == [
        "file_modify"
    ]
    assert api.get(url, params={"change": "file_explode"}, headers=auth(token)).status_code == 400
    # time range and keyset paging
    old = api.get(url, params={"to": utc_now().replace(microsecond=0).isoformat()}, headers=auth(token)).json()
    assert len(old["items"]) == 3
    first = api.get(url, params={"limit": 2}, headers=auth(token)).json()
    assert len(first["items"]) == 2 and first["next_cursor"]
    second = api.get(url, params={"limit": 2, "cursor": first["next_cursor"]}, headers=auth(token)).json()
    assert [i["change"] for i in second["items"]] == ["file_modify"] and second["next_cursor"] is None
    # RBAC like the other investigation views; tenant scope
    assert api.get(url, headers=auth(viewer_token)).status_code == 403
    assert api.get(f"/api/devices/{other['device_id']}/fim", headers=auth(token)).status_code == 404
    # the generic search knows the typed feed
    schema = api.get("/api/search/schema", headers=auth(token)).json()
    assert "fim_events" in schema["feeds"]


# --------------------------------------------------------------- review round: mismatch, idempotency, index


def _publish_fim(api, token, enabled: bool) -> None:
    bases = [p for p in api.get("/api/policies", headers=auth(token)).json()["items"] if p["is_base"]]
    base = next(p for p in bases if p["type"] == "file_integrity")
    r = api.post(
        f"/api/policies/{base['id']}/versions",
        json={"content": {"fim": {"enabled": enabled}}, "note": "fim"},
        headers=auth(token),
    )
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{base['id']}/versions/{r.json()['version']}/publish", headers=auth(token))
    assert r.status_code == 200, r.text


def _fim_health(device_id: str):
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        device = db.get(Device, uuid.UUID(device_id))
        expected = device.id in device_health.fim_expected_ids(db, [device.id])
        h = device_health.evaluate(device, now, timeout, fim_expected=expected)
        sql_state = db.execute(
            select(device_health.state_expr(now, timeout)).where(Device.id == device.id)
        ).scalar_one()
    return next(c for c in h.checks if c.key == "fim"), h.state, sql_state


@pytest.mark.parametrize("reported", ["not_applicable", "disabled", None])
def test_a_server_with_fim_enabled_by_policy_that_does_not_run_it_is_a_warning(api, gw, reported):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    srv = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="srv")
    now_s = int(utc_now().timestamp())
    health = f'<health schema="1" coverage="runtime" state="good" at="{now_s}"/>'
    element = "" if reported is None else FIM_ELEMENT.format(state=reported, pending="0", error="")
    kinds = "windows_scan_exclusions,fim"
    # no FIM policy yet: not running FIM is just "off"
    _status(gw, srv, server=True, kinds=kinds, extra=health + element)
    check, overall, sql_state = _fim_health(srv["device_id"])
    assert check.state == "off" and overall == sql_state == "good", check.codes
    # the platform enables FIM for this server: the agent saying not_applicable/disabled/nothing is a mismatch
    _publish_fim(api, token, enabled=True)
    _status(gw, srv, server=True, kinds=kinds, extra=health + element)
    assert _fim_chunk(srv)["enabled"] is True
    check, overall, sql_state = _fim_health(srv["device_id"])
    assert (check.state, check.codes) == ("warning", ["fim_policy_not_applied"])
    assert overall == sql_state == "warning"
    # policy back to disabled: the agent reporting disabled agrees again
    _publish_fim(api, token, enabled=False)
    _status(gw, srv, server=True, kinds=kinds, extra=health + element)
    check, overall, sql_state = _fim_health(srv["device_id"])
    assert check.state == "off" and overall == sql_state == "good"


def test_a_workstation_never_mismatches():
    device = SimpleNamespace(
        os="windows", is_server=False, last_status_at=utc_now(), status_snapshot={"fim": {"state": "not_applicable"}}
    )
    assert device_health.fim_check(device, expected=True).codes == ["fim_not_applicable"]  # type: ignore[arg-type]


def _batch(batch_id: int, rows: list[dict]) -> bytes:
    return json.dumps({"batchId": batch_id, "items": rows}).encode()


def test_a_resent_fim_row_has_the_same_event_id_and_collapses(api, gw):
    row = _row("file_modify", "C:\\inetpub\\wwwroot\\a.config", int(utc_now().timestamp()) - 5, record_id="77")
    first = decode_batch(_batch(1, [row]), None, 10)
    second = decode_batch(_batch(2, [_row("file_create", "C:\\x", 1), row]), None, 10)
    assert event_id("dev", first, 0, first.items[0]) == event_id("dev", second, 1, second.items[1])
    other = dict(row, columns=dict(row["columns"], observed_ns=str(int(row["columns"]["observed_ns"]) + 1)))
    third = decode_batch(_batch(3, [other]), None, 10)
    assert event_id("dev", third, 0, third.items[0]) != event_id("dev", first, 0, first.items[0])
    # end to end: two batches carrying the same row are one row in ev_fim and in the console
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    token = login(api, analyst)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    for batch_id in (11, 12):
        body, headers = feed_request(win, [row], batch_id=batch_id)
        r = gw.post(f"/devices/{win['device_id']}/feeds/fim_events", content=body, headers=headers)
        assert r.status_code == 202, r.text
    db = clickhouse.client()
    distinct = db.query(
        "SELECT uniqExact(event_id) FROM ev_fim WHERE device_id = {d:String}", parameters={"d": win["device_id"]}
    ).result_rows[0][0]
    assert distinct == 1
    items = api.get(f"/api/devices/{win['device_id']}/fim", headers=auth(token)).json()["items"]
    assert len(items) == 1 and items[0]["record_id"] == "77"
    db.command("OPTIMIZE TABLE ev_fim FINAL")
    rows = db.query(
        "SELECT count() FROM ev_fim WHERE device_id = {d:String}", parameters={"d": win["device_id"]}
    ).result_rows[0][0]
    assert rows == 1, "ReplacingMergeTree collapses the re-delivered row"


def test_the_console_query_skips_granules_with_the_path_index_and_keeps_new_columns(api, gw, monkeypatch):
    from openedr import search

    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    token = login(api, analyst)
    win = enroll(gw, make_enrollment_token(tenant), os="windows")
    now = int(utc_now().timestamp())
    rows = [
        _row("file_modify", "C:\\Data\\Ünïcode_50%.TXT", now - 3, hash_state="skipped", hash_skip_reason="backlog"),
        _row("reg_value_set", "HKLM\\SOFTWARE\\X", now - 2, value_existed="false", value_type="REG_SZ"),
    ]
    body, headers = feed_request(win, rows, batch_id=21)
    assert gw.post(f"/devices/{win['device_id']}/feeds/fim_events", content=body, headers=headers).status_code == 202
    url = f"/api/devices/{win['device_id']}/fim"
    got = api.get(url, params={"path": "ünïcode_50%"}, headers=auth(token)).json()["items"]
    assert [i["change"] for i in got] == ["file_modify"], "UTF-8 case folding and LIKE metacharacters escaped"
    assert got[0]["hash_state"] == "skipped" and got[0]["hash_skip_reason"] == "backlog"
    assert api.get(url, params={"path": "c_de"}, headers=auth(token)).json()["items"] == [], "_ is literal"
    assert api.get(url, params={"path": "data%"}, headers=auth(token)).json()["items"] == [], "% is literal"
    reg = api.get(url, params={"change": "reg_value_set"}, headers=auth(token)).json()["items"][0]
    assert reg["value_existed"] == "false" and "value_sha256" not in reg
    # the generated SQL uses no FINAL and the index expression; EXPLAIN shows the ngram index in use
    seen: list[str] = []
    real = clickhouse.tenant_query

    def spy(tenant_id, sql, params=None):
        seen.append(sql)
        return real(tenant_id, sql, params)

    monkeypatch.setattr(clickhouse, "tenant_query", spy)
    search.fim_events(
        str(tenant), win["device_id"], utc_now().replace(year=2020), utc_now().replace(year=2100), path="data"
    )
    sql = seen[-1]
    assert " FINAL " not in sql and "LIMIT 1 BY event_id" in sql and "lowerUTF8(path) LIKE" in sql
    plan = "\n".join(
        r[0]
        for r in clickhouse.client()
        .query(
            "EXPLAIN indexes = 1 SELECT event_id FROM ev_fim WHERE lowerUTF8(path) LIKE '%data%' "
            "ORDER BY observed_at DESC LIMIT 1 BY event_id LIMIT 10"
        )
        .result_rows
    )
    assert "idx_path" in plan, plan


# --------------------------------------------------------------- second review round


def _plant_raw_chunk(device_id: str, kind: str, content: bytes) -> None:
    """A chunk whose content is NOT JSON (e.g. sensor rules in YAML), referenced by the device's manifest."""
    import hashlib

    digest = hashlib.sha256(content).hexdigest()
    with session_scope() as db:
        if db.get(PolicyChunk, digest) is None:
            db.add(PolicyChunk(sha256=digest, kind=kind, size=len(content), content=content))
        manifest = db.get(DevicePolicy, uuid.UUID(device_id))
        ref = {"name": f"{kind}.bin", "sha256": digest, "size": len(content), "kind": kind}
        if manifest is None:
            device = db.get(Device, uuid.UUID(device_id))
            db.add(
                DevicePolicy(
                    device_id=device.id,
                    tenant_id=device.tenant_id,
                    status="pending",
                    chunks=[ref],
                    desired_hash="0" * 64,
                )
            )
        else:
            manifest.chunks = [*manifest.chunks, ref]
        db.commit()


def test_fim_expectation_survives_non_json_chunks_and_joins_on_the_chunk_primary_key(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    srv = enroll(gw, make_enrollment_token(tenant), os="windows", hostname="srv-raw")
    other = enroll(gw, make_enrollment_token(tenant), os="linux", hostname="lnx-raw")
    now_s = int(utc_now().timestamp())
    health = f'<health schema="1" coverage="runtime" state="good" at="{now_s}"/>'
    element = FIM_ELEMENT.format(state="not_applicable", pending="0", error="")
    _status(gw, srv, server=True, kinds="windows_scan_exclusions,fim", extra=health + element)
    _publish_fim(api, token, enabled=True)
    _status(gw, srv, server=True, kinds="windows_scan_exclusions,fim", extra=health + element)
    assert _fim_chunk(srv)["enabled"] is True
    # non-JSON content for another kind, on the FIM server's manifest and on another device's
    _plant_raw_chunk(srv["device_id"], "sensor_rules", b"rules:\n  - id: x\n    match: '{not json'\n")
    _plant_raw_chunk(other["device_id"], "sensor_rules", b"\xff\xfe not even utf-8 {")
    now = utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        ids = [uuid.UUID(srv["device_id"]), uuid.UUID(other["device_id"])]
        # the whole device list (SQL state of every device) still evaluates
        states = dict(
            db.execute(select(Device.id, device_health.state_expr(now, timeout)).where(Device.id.in_(ids))).all()
        )
        assert states[ids[0]] == "warning" and ids[1] in states
        assert device_health.fim_expected_ids(db, ids) == {ids[0]}
        # the chunk lookup is an equality on policy_chunk.sha256 (its primary key)
        db.execute(text("SET LOCAL enable_seqscan = off"))
        stmt = select(Device.id).where(Device.id.in_(ids), device_health.fim_expected_expr())
        compiled = stmt.compile(dialect=db.bind.dialect, compile_kwargs={"literal_binds": True})
        plan = "\n".join(r[0] for r in db.execute(text(f"EXPLAIN {compiled}")))
        assert "policy_chunk_pkey" in plan, plan
    check, overall, sql_state = _fim_health(srv["device_id"])
    assert (check.codes, overall, sql_state) == (["fim_policy_not_applied"], "warning", "warning")


def test_file_integrity_publications_are_audited_with_the_diff_and_need_no_second_admin(api):
    from openedr.models import AuditEvent

    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    token = login(api, admin)
    bases = [p for p in api.get("/api/policies", headers=auth(token)).json()["items"] if p["is_base"]]
    base = next(p for p in bases if p["type"] == "file_integrity")
    exclusion = {
        "kind": "file",
        "path": "C:\\Backups",
        "recursive": True,
        "extensions": [],
        "value": None,
        "values": True,
        "alert": False,
    }
    r = api.post(
        f"/api/policies/{base['id']}/versions",
        json={"content": {"fim": {"enabled": False, "default_rules": False, "exclude": [exclusion]}}, "note": "fim"},
        headers=auth(token),
    )
    assert r.status_code == 201, r.text
    r = api.post(f"/api/policies/{base['id']}/versions/{r.json()['version']}/publish", headers=auth(token))
    assert r.status_code == 200 and r.json()["approval_required"] is False, r.text
    with session_scope() as db:
        event = (
            db.execute(
                select(AuditEvent)
                .where(AuditEvent.tenant_id == tenant, AuditEvent.action == "policy.publish")
                .order_by(AuditEvent.id.desc())
            )
            .scalars()
            .first()
        )
        assert event is not None and event.detail["type"] == "file_integrity"
        diff = {d["path"]: d for d in event.detail["diff"]}
    assert diff["fim.enabled"]["before"] is True and diff["fim.enabled"]["after"] is False
    assert diff["fim.default_rules"]["after"] is False
    assert diff["fim.exclude"]["added_count"] == 1 and diff["fim.exclude"]["added"][0]["path"] == "C:\\Backups"
