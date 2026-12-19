"""Alerts from the agent's detections/av_events rows, and their triage."""

import time
import uuid

import pytest

from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user


def _post(gw, device, items, batch_id):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text
    return r.json()


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, analyst = make_user(tenant, "analyst")
    _, viewer = make_user(tenant, "viewer")
    device = enroll(gw, make_enrollment_token(tenant))
    return {"tenant": tenant, "device": device, "analyst": login(api, analyst), "viewer": login(api, viewer)}


def _alerts(api, token, **params):
    r = api.get("/api/alerts", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def test_detection_becomes_one_alert_even_when_redelivered(api, gw, org):
    row = ar.detection("18df7e55-7", 4242, "critical", mitre="T1059,T1071", sha256="ab" * 32)
    _post(gw, org["device"], [row], 1)
    _post(gw, org["device"], [row], 1)  # same batch again (agent retry)
    _post(gw, org["device"], [row], 2)  # same agent alert in a later batch
    items = _alerts(api, org["analyst"])["items"]
    assert len(items) == 1
    a = items[0]
    assert a["severity"] == "critical" and a["status"] == "new" and a["source"] == "detection"
    assert a["mitre"] == ["T1059", "T1071"] and a["summary"]["pid"] == "4242" and a["summary"]["sha256"] == "ab" * 32
    assert a["external_id"] == "18df7e55-7" and a["hostname"]
    detail = api.get(f"/api/alerts/{a['id']}", headers=auth(org["analyst"])).json()
    assert detail["raw"]["alert_id"] == "18df7e55-7" and detail["notes"] == []


def test_alerts_carry_the_device_platform(api, gw, org):
    """The console shows only the context of the device's system (``device_os``), in the list and the detail."""
    win = enroll(gw, make_enrollment_token(org["tenant"]), os="windows")
    _post(gw, org["device"], [ar.detection("os-linux-1", 4242, "high")], 1)
    _post(gw, win, [ar.detection("os-windows-1", 4243, "high")], 1)
    items = {a["external_id"]: a for a in _alerts(api, org["analyst"])["items"]}
    assert items["os-linux-1"]["device_os"] == "linux"
    assert items["os-windows-1"]["device_os"] == "windows"
    for external_id, platform in (("os-linux-1", "linux"), ("os-windows-1", "windows")):
        detail = api.get(f"/api/alerts/{items[external_id]['id']}", headers=auth(org["analyst"])).json()
        assert detail["device_os"] == platform


def test_av_events_map_to_alerts_by_kind(api, gw, org):
    _post(
        gw,
        org["device"],
        [
            ar.av_event("av-1", "clean", succeeded="true"),
            ar.av_event("av-2", "clean", succeeded="false", threat="Linux.Miner"),
            ar.av_event("av-3", "restore"),
            ar.av_event("av-4", "process_anomaly", severity="medium"),
        ],
        1,
    )
    items = {a["external_id"]: a for a in _alerts(api, org["analyst"])["items"]}
    assert set(items) == {"av-1", "av-2", "av-4"}  # a restore is an operator action, not a threat
    assert items["av-1"]["severity"] == "high" and items["av-2"]["severity"] == "critical"
    assert "não removido" in items["av-2"]["title"] and items["av-4"]["severity"] == "medium"


def test_amsi_detections_are_script_alerts_and_never_quarantine_entries(api, gw, org):
    _post(
        gw,
        org["device"],
        [
            ar.amsi_event("win-amsi-1-1", blocked=True),
            ar.amsi_event("win-amsi-1-2", blocked=False, threat="Test/AMSI-Report"),
            ar.amsi_event("win-amsi-1-3", blocked=False, threat="Test/AMSI-Late", result="detected_not_delivered"),
            ar.amsi_summary("win-amsi-1-summary-1"),  # periodic counters: telemetry only
        ],
        1,
    )
    # AMSI alerts are keyed by (kind, image path, threat) per window, not by the agent's event id, so look
    # them up by threat; the three distinct threats are three distinct alerts.
    items = {a["summary"]["threat_name"]: a for a in _alerts(api, org["analyst"])["items"]}
    assert set(items) == {"Test/AMSI-Script", "Test/AMSI-Report", "Test/AMSI-Late"}
    assert all(a["external_id"].startswith("amsi:") for a in items.values())
    late = items["Test/AMSI-Late"]
    assert late["severity"] == "critical"
    assert late["title"] == "Script malicioso executado (AMSI, veredito não entregue): Test/AMSI-Late"
    blocked, reported = items["Test/AMSI-Script"], items["Test/AMSI-Report"]
    assert blocked["severity"] == "high" and blocked["title"] == "Script malicioso bloqueado (AMSI): Test/AMSI-Script"
    assert reported["severity"] == "critical"
    assert reported["title"] == "Script malicioso executado (AMSI, só reportado): Test/AMSI-Report"
    assert blocked["summary"]["trigger"] == "amsi" and blocked["summary"]["result"] == "blocked"
    assert blocked["summary"]["scan_type"] == "amsi" and blocked["summary"]["pid"] == "4321"
    detail = api.get(f"/api/alerts/{blocked['id']}", headers=auth(org["analyst"])).json()
    assert detail["raw"]["script_kind"] == "powershell" and detail["raw"]["process_path"].endswith("powershell.exe")
    inv = api.get(f"/api/devices/{org['device']['device_id']}/quarantine", headers=auth(org["analyst"]))
    assert inv.status_code == 200, inv.text
    assert inv.json()["items"] == []  # an AMSI block carries no quarantine id: not a vault entry


def test_filters_and_cursor_pagination(api, gw, org):
    now = int(time.time())
    rows = [
        ar.detection(f"b-{i}", 100 + i, sev, name=f"Rule {i}", ts=now - 10 * i)
        for i, sev in enumerate(["high", "low", "high", "medium"])
    ]
    _post(gw, org["device"], rows, 1)
    highs = _alerts(api, org["analyst"], severity="high")["items"]
    assert {a["external_id"] for a in highs} == {"b-0", "b-2"}
    assert [a["external_id"] for a in _alerts(api, org["analyst"], q="rule 3")["items"]] == ["b-3"]
    assert len(_alerts(api, org["analyst"], mitre="T1059")["items"]) == 4
    page1 = _alerts(api, org["analyst"], limit=3)
    page2 = _alerts(api, org["analyst"], limit=3, cursor=page1["next_cursor"])
    assert len(page1["items"]) == 3 and len(page2["items"]) == 1 and page2["next_cursor"] is None
    seen = [a["external_id"] for a in page1["items"] + page2["items"]]
    assert seen == ["b-0", "b-1", "b-2", "b-3"]  # newest first, no gaps, no repeats
    assert api.get("/api/alerts", params={"severity": "bogus"}, headers=auth(org["analyst"])).status_code == 400
    assert api.get("/api/alerts", params={"cursor": "%%%"}, headers=auth(org["analyst"])).status_code == 400


def test_triage_rules(api, gw, org):
    _post(gw, org["device"], [ar.detection("t-1", 7)], 1)
    alert = _alerts(api, org["analyst"])["items"][0]
    url = f"/api/alerts/{alert['id']}"
    assert api.patch(url, json={"status": "in_progress"}, headers=auth(org["viewer"])).status_code == 403
    assert api.patch(url, json={"status": "resolved"}, headers=auth(org["analyst"])).status_code == 400
    outsider = make_user(make_tenant(), "analyst")[0]
    assert api.patch(url, json={"assignee_id": str(outsider)}, headers=auth(org["analyst"])).status_code == 400
    r = api.patch(url, json={"status": "resolved", "resolution": "lab test"}, headers=auth(org["analyst"]))
    assert r.status_code == 200 and r.json()["status"] == "resolved" and r.json()["closed_at"]
    note = api.post(f"{url}/notes", json={"body": "checked with the owner"}, headers=auth(org["analyst"]))
    assert note.status_code == 201
    reopened = api.patch(url, json={"status": "in_progress"}, headers=auth(org["analyst"])).json()
    assert reopened["closed_at"] is None
    detail = api.get(url, headers=auth(org["analyst"])).json()
    assert [h["change"]["status"] for h in detail["history"]] == [["new", "resolved"], ["resolved", "in_progress"]]
    assert detail["notes"][0]["body"] == "checked with the owner"


def test_bulk_update_and_stats(api, gw, org):
    _post(
        gw,
        org["device"],
        [ar.detection(f"s-{i}", i, sev, ppid=str(100 + i)) for i, sev in enumerate(["high", "high", "low"])],
        1,
    )
    ids = [a["id"] for a in _alerts(api, org["analyst"], severity="high")["items"]]
    r = api.post(
        "/api/alerts/bulk",
        json={"ids": ids, "status": "false_positive", "resolution": "benign tool"},
        headers=auth(org["analyst"]),
    )
    assert r.status_code == 200 and r.json()["updated"] == 2
    stats = api.get("/api/alerts/stats", headers=auth(org["analyst"])).json()
    assert stats["by_status"]["false_positive"] == 2 and stats["open_total"] == 1 and stats["by_severity"]["low"] == 1
    missing = api.post(
        "/api/alerts/bulk",
        json={"ids": [str(uuid.uuid4())], "status": "resolved", "resolution": "x"},
        headers=auth(org["analyst"]),
    )
    assert missing.status_code == 404


def test_bulk_assign_and_unassign(api, gw, org):
    _post(gw, org["device"], [ar.detection(f"ba-{i}", i, "high", ppid=str(100 + i)) for i in range(3)], 1)
    ids = [a["id"] for a in _alerts(api, org["analyst"])["items"]]
    headers = auth(org["analyst"])
    colleague = make_user(org["tenant"], "responder")[0]
    second = make_user(org["tenant"], "analyst")[0]
    outsider = make_user(make_tenant(), "analyst")[0]

    def bulk(**body):
        return api.post("/api/alerts/bulk", json={"ids": ids, **body}, headers=headers)

    # A change is required, the two assignee forms exclude each other, and a resolution needs a status
    # (alone it would overwrite the resolution of every selected alert).
    assert bulk().status_code == 400
    assert bulk(assignee_id=str(colleague), unassign=True).status_code == 400
    assert bulk(resolution="x").status_code == 400
    assert bulk(assignee_id=str(outsider)).status_code == 400
    as_viewer = api.post("/api/alerts/bulk", json={"ids": ids, "unassign": True}, headers=auth(org["viewer"]))
    assert as_viewer.status_code == 403
    assert all(a["assignee_id"] is None for a in _alerts(api, org["analyst"])["items"])

    assigned = bulk(assignee_id=str(colleague))
    assert assigned.status_code == 200 and assigned.json() == {"updated": 3}
    assert {a["assignee_id"] for a in _alerts(api, org["analyst"])["items"]} == {str(colleague)}
    assert {a["status"] for a in _alerts(api, org["analyst"])["items"]} == {"new"}
    # Idempotent: nothing left to change, nothing counted.
    assert bulk(assignee_id=str(colleague)).json() == {"updated": 0}
    history = api.get(f"/api/alerts/{ids[0]}", headers=headers).json()["history"]
    assert [h["change"] for h in history] == [{"assignee_id": [None, str(colleague)]}]

    # A status and an assignee in the same request; then the assignee is removed from all.
    both = bulk(status="in_progress", assignee_id=str(second))
    assert both.status_code == 200 and both.json() == {"updated": 3}
    items = _alerts(api, org["analyst"])["items"]
    assert {(a["status"], a["assignee_id"]) for a in items} == {("in_progress", str(second))}
    assert bulk(unassign=True).json() == {"updated": 3}
    assert all(a["assignee_id"] is None for a in _alerts(api, org["analyst"])["items"])


def test_alerts_are_tenant_scoped(api, gw, org):
    _post(gw, org["device"], [ar.detection("iso-1", 9)], 1)
    alert = _alerts(api, org["analyst"])["items"][0]
    other = login(api, make_user(make_tenant(), "admin")[1])
    assert _alerts(api, other)["items"] == []
    assert api.get(f"/api/alerts/{alert['id']}", headers=auth(other)).status_code == 404
    assert (
        api.patch(f"/api/alerts/{alert['id']}", json={"status": "in_progress"}, headers=auth(other)).status_code == 404
    )


def test_a_batch_with_thousands_of_alerts_is_accepted(api, gw, org):
    """R3-02: the agent may send up to 5 000 items per batch; one INSERT for all of them would exceed
    PostgreSQL's 65 535 parameters and every retry of that batch would fail."""
    rows = [ar.detection(f"bulk-{i}", 1000 + i, "low", ppid=str(10_000 + i)) for i in range(3300)]
    _post(gw, org["device"], rows, 1)
    stats = api.get("/api/alerts/stats", headers=auth(org["analyst"])).json()
    assert stats["by_status"]["new"] == 3300


@pytest.mark.parametrize(
    ("details", "severity", "title"),
    [
        ("detectionName=Linux.Miner avSeverity=3 bloqueado=true sha256=- id=1", "medium", "Malware: Linux.Miner"),
        (
            "detectionName=EICAR avSeverity=5 bloqueado=false sha256=- id=2",
            "critical",
            "Malware: EICAR (não bloqueado)",
        ),
        ("detectionName=X avSeverity=? bloqueado=true sha256=- id=3", "high", "Malware: X"),
        ("Suspicious shell spawned", "informational", "AV Alert Forwarding"),
    ],
)
def test_av_forwarded_detection_uses_the_engine_severity(details, severity, title):
    """R3-04: the forwarding policy says `info`; the AV verdict in `details` decides."""
    from openedr.alerts import FeedRow, _from_detection
    from openedr.timeutil import utc_now

    row = FeedRow(feed="detections", columns={}, event_id="e" * 64, observed_at=utc_now())
    out = _from_detection(
        {
            "policy_id": "PROD-AV Alert Forwarding",
            "name": "AV Alert Forwarding",
            "severity": "informational",
            "details": details,
        },
        row,
    )
    assert (out["severity"], out["title"]) == (severity, title)


def _av_row(columns):
    from openedr.alerts import FeedRow
    from openedr.timeutil import utc_now

    return FeedRow(feed="av_events", columns=columns, event_id="e" * 64, observed_at=utc_now())


def test_amsi_titles_never_carry_host_supplied_text_or_control_characters():
    """Threat names, findings, paths and app names come from the endpoint (the script host for AMSI): a title
    never contains newlines/bidi controls, and path/app_name never reach it."""
    from openedr.alerts import _from_av

    columns = {
        "event_id": "win-amsi-x",
        "kind": "clean",
        "trigger": "amsi",
        "result": "blocked",
        "succeeded": "true",
        "threat_name": "Evil\n\u202eScript\x1b[31m",
        "path": "C:\\x\\INJECTED-PATH.ps1",
        "app_name": "INJECTED-APP",
    }
    out = _from_av(columns, _av_row(columns))
    assert out["title"] == "Script malicioso bloqueado (AMSI): Evil Script [31m"
    assert "INJECTED" not in out["title"] and out["severity"] == "high"
    # "blocked" without the delivery flag is not a block claim.
    out = _from_av(columns | {"succeeded": "false"}, _av_row(columns))
    assert out["severity"] == "critical" and "bloqueado" not in out["title"]


def test_amsi_abuse_signals_are_sanitised_process_anomalies():
    from openedr.alerts import _from_av

    for findings, expected in [
        ("AMSI: 25 varreduras recusadas por taxa em 60 s", "AMSI: 25 varreduras recusadas por taxa em 60 s"),
        (
            "AMSI: nome do pipe ocupado\r\npor outro processo\u0000 (possível squatting)",
            "AMSI: nome do pipe ocupado por outro processo (possível squatting)",
        ),
    ]:
        columns = {
            "event_id": "win-amsi-a",
            "kind": "process_anomaly",
            "trigger": "amsi",
            "severity": "medium",
            "findings": findings,
        }
        out = _from_av(columns, _av_row(columns))
        assert out["severity"] == "medium"
        assert out["title"] == f"Anomalia de processo: {expected}"


def _amsi_feedrow(event_id, *, threat="Test/AMSI", ts=1_800_000_000, pid="1", sha="ab" * 32, kind="clean", path=None):
    from datetime import UTC, datetime

    from openedr.alerts import FeedRow

    columns = {
        "event_id": event_id,
        "kind": kind,
        "trigger": "amsi",
        "result": "blocked",
        "succeeded": "true",
        "threat_name": threat,
        "sha256": sha,
        "pid": pid,
        "process_path": path or "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "severity": "medium",
        "findings": threat,
    }
    return FeedRow(feed="av_events", columns=columns, event_id=event_id, observed_at=datetime.fromtimestamp(ts, UTC))


def test_repeated_amsi_detections_collapse_to_one_alert_per_image_threat_and_window():
    """A forged/compromised agent cannot multiply alerts by varying the event id, PID or buffer hash: the same
    (kind, image path, threat) within the window is one alert. A different threat or image is its own."""
    from openedr.alerts import candidates

    same = [_amsi_feedrow(f"ev-{i}", pid=str(i), sha=f"{i:02x}" * 32) for i in range(50)]
    out = candidates(same)
    amsi = [a for a in out if a["source"] == "av"]
    assert len(amsi) == 1, f"expected 1 collapsed alert, got {len(amsi)}"
    distinct = candidates(
        [
            _amsi_feedrow("a", threat="T1"),
            _amsi_feedrow("b", threat="T2"),
            _amsi_feedrow("c", path="C:\\x\\wscript.exe"),
        ]
    )
    assert len({a["external_id"] for a in distinct}) == 3


def test_amsi_alerts_are_capped_per_device_and_minute_but_others_are_not():
    """A burst of DISTINCT AMSI detections in one minute is capped; non-AMSI detections are untouched."""
    from openedr.alerts import AMSI_ALERTS_PER_MINUTE, candidates

    burst = [_amsi_feedrow(f"ev-{i}", threat=f"Threat/{i}") for i in range(AMSI_ALERTS_PER_MINUTE + 25)]
    amsi = [a for a in candidates(burst) if a["source"] == "av"]
    assert len(amsi) == AMSI_ALERTS_PER_MINUTE, f"expected cap {AMSI_ALERTS_PER_MINUTE}, got {len(amsi)}"
    # The same burst spread across two minutes gets a fresh budget each minute.
    spread = [_amsi_feedrow(f"m0-{i}", threat=f"A/{i}", ts=1_800_000_000) for i in range(AMSI_ALERTS_PER_MINUTE + 5)]
    spread += [_amsi_feedrow(f"m1-{i}", threat=f"B/{i}", ts=1_800_000_060) for i in range(AMSI_ALERTS_PER_MINUTE + 5)]
    assert len([a for a in candidates(spread) if a["source"] == "av"]) == 2 * AMSI_ALERTS_PER_MINUTE


def test_non_amsi_detections_bypass_the_amsi_cap():
    from openedr.alerts import AMSI_ALERTS_PER_MINUTE, FeedRow, candidates
    from openedr.timeutil import utc_now

    rows = [
        FeedRow(
            feed="detections",
            columns={"alert_id": f"det-{i}", "severity": "high", "title": f"T{i}"},
            event_id=f"det-{i}",
            observed_at=utc_now(),
        )
        for i in range(AMSI_ALERTS_PER_MINUTE + 30)
    ]
    assert len(candidates(rows)) == AMSI_ALERTS_PER_MINUTE + 30
