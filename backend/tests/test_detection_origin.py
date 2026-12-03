"""Detection origin (agent contract §7.6, W3.7): alert summary, silent detections, ClickHouse columns
(datalake 0006), Data Lake search, the alert facet and the alert detail's reputation block."""

import time

import pytest

from openedr import clickhouse
from openedr.settings import get_settings
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

H1, H2 = "a1" * 32, "b2" * 32
ORIGIN = (
    "threat_source",
    "threat_type",
    "rule_id",
    "reputation_score",
    "reputation_origin",
    "engine_generation",
    "scan_type",
)


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    _, analyst = make_user(tenant, "analyst")
    device = enroll(gw, make_enrollment_token(tenant))
    return {"tenant": tenant, "device": device, "admin": login(api, admin), "analyst": login(api, analyst)}


def _post(gw, device, items, batch_id=1):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/x", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _av_detection(alert_id, sha, ts, **origin):
    """An on-access detection as the W3.7 sensor forwards it (verdict in `details`, origin in columns)."""
    row = ar.detection(alert_id, 0, "informational", name="AV Alert Forwarding", exe="/tmp/x", ts=ts)
    row["columns"].update(
        details=f"detectionName=Linux/Mirai-R avFileType=0 avScanEventType=1 avSeverity=4 bloqueado=true "
        f"sha256={sha} id=oa-{alert_id}",
        sha256="",
        **origin,
    )
    return row


def _alerts(api, token, **params):
    r = api.get("/api/alerts", params={"status": "", **params}, headers=auth(token))
    assert r.status_code == 200, r.text
    return {a["external_id"]: a for a in r.json()["items"]}


def test_origin_columns_reach_the_alert_summary(api, gw, org):
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            _av_detection(
                "o-1",
                H1,
                now - 5,
                threat_source="signature",  # the engine wire's name: stored as rules (DESIGN item 4)
                threat_type="trojan",
                rule_id="vdl:Linux.Mirai.A",
                reputation_score="-1",
                reputation_origin="none",
                engine_generation="2026.10.21-3",
                scan_type="on_access_exec",
            ),
            ar.detection("o-2", 42, ts=now - 4),  # a sensor rule detection: no origin, all ""
        ],
    )
    items = _alerts(api, org["analyst"])
    s = items["o-1"]["summary"]
    assert {k: s[k] for k in ORIGIN} == {
        "threat_source": "rules",
        "threat_type": "trojan",
        "rule_id": "vdl:Linux.Mirai.A",
        "reputation_score": "-1",
        "reputation_origin": "none",
        "engine_generation": "2026.10.21-3",
        "scan_type": "on_access_exec",
    }
    assert s["sha256"] == H1 and items["o-1"]["title"] == "Malware: Linux/Mirai-R"
    assert {k: items["o-2"]["summary"][k] for k in ORIGIN} == dict.fromkeys(ORIGIN, "")
    row = (
        clickhouse.client()
        .query(
            "SELECT threat_source, threat_type, rule_id, reputation_score, reputation_origin, engine_generation, "
            "scan_type FROM ev_detection FINAL WHERE alert_id = 'o-1'"
        )
        .result_rows
    )
    assert row == [("rules", "trojan", "vdl:Linux.Mirai.A", "-1", "none", "2026.10.21-3", "on_access_exec")]


def test_silent_detections_are_kept_as_data_but_never_alert(api, gw, org):
    """DESIGN item 5: rep >= 70 silences the engine; the platform stores the row, opens no alert."""
    now = int(time.time())
    silent_action = ar.detection("s-1", 1, "high", sha256=H1, ts=now - 9)
    silent_action["columns"]["actions"] = "alert,silent"
    silent_column = ar.detection("s-2", 2, "high", sha256=H1, ts=now - 8)
    silent_column["columns"]["action"] = "silent"
    silent_score = _av_detection(
        "s-3", H1, now - 7, threat_source="vdl", reputation_score="75", reputation_origin="cloud"
    )
    silent_av = ar.av_event("s-4", "silent_detection", sha256=H1, ts=now - 6)
    silent_av["columns"].update(threat_source="rules", reputation_score="80", reputation_origin="cloud")
    # not silent: the block list and the cloud's own verdicts are never silenced, low scores alert
    blocklist = _av_detection("n-1", H2, now - 5, threat_source="blocklist", reputation_score="95")
    cloud = _av_detection("n-2", H2, now - 4, threat_source="reputation", reputation_score="5")
    low = _av_detection("n-3", H2, now - 3, threat_source="vdl", reputation_score="40")
    _post(gw, org["device"], [silent_action, silent_column, silent_score, silent_av, blocklist, cloud, low])
    assert set(_alerts(api, org["analyst"])) == {"n-1", "n-2", "n-3"}
    kept = clickhouse.client().query(
        "SELECT count() FROM ev_detection FINAL WHERE device_id = {d:String} AND alert_id IN ('s-1','s-2','s-3')",
        parameters={"d": org["device"]["device_id"]},
    )
    assert kept.result_rows[0][0] == 3
    av = clickhouse.client().query(
        "SELECT kind, threat_source, reputation_score, reputation_origin FROM ev_av FINAL "
        "WHERE device_id = {d:String} AND agent_event_id = 's-4'",
        parameters={"d": org["device"]["device_id"]},
    )
    assert av.result_rows == [("silent_detection", "rules", "80", "cloud")]


def test_threat_source_facet_and_filter(api, gw, org):
    now = int(time.time())
    _post(
        gw,
        org["device"],
        [
            _av_detection("f-1", H1, now - 3, threat_source="blocklist", reputation_score="0"),
            _av_detection("f-2", H2, now - 2, threat_source="vdl"),
            ar.detection("f-3", 3, ts=now - 1),
        ],
    )
    facets = api.get("/api/alerts/facets", params={"status": ""}, headers=auth(org["analyst"])).json()
    assert sorted((f["value"], f["count"]) for f in facets["facets"]["threat_source"]) == [("blocklist", 1), ("vdl", 1)]
    assert set(_alerts(api, org["analyst"], threat_source="blocklist")) == {"f-1"}
    assert set(_alerts(api, org["analyst"], threat_source="blocklist,vdl")) == {"f-1", "f-2"}
    r = api.get("/api/alerts", params={"threat_source": "magic"}, headers=auth(org["analyst"]))
    assert r.status_code == 400
    hits = api.post(
        "/api/search/events",
        json={"feed": "detections", "filters": [{"field": "threat_source", "op": "eq", "value": "blocklist"}]},
        headers=auth(org["analyst"]),
    ).json()["items"]
    assert [h["columns"]["alert_id"] for h in hits] == ["f-1"]
    schema = api.get("/api/search/schema", headers=auth(org["analyst"])).json()["feeds"]
    assert {"threat_source", "reputation_score", "scan_type"} <= {f["name"] for f in schema["detections"]["fields"]}
    assert {"threat_source", "rule_id"} <= {f["name"] for f in schema["av_events"]["fields"]}


def test_alert_detail_has_the_origin_and_the_current_verdict(api, gw, org, monkeypatch):
    now = int(time.time())
    _post(gw, org["device"], [_av_detection("r-1", H1, now - 2, threat_source="vdl", scan_type="on_access")])
    _post(gw, org["device"], [ar.detection("r-2", 5, ts=now - 1)], batch_id=2)
    items = _alerts(api, org["analyst"])
    detail = api.get(f"/api/alerts/{items['r-1']['id']}", headers=auth(org["analyst"])).json()
    rep = detail["reputation"]
    assert rep["sha256"] == H1 and rep["silent"] is False and rep["entry"] is None
    assert rep["origin"]["threat_source"] == "vdl" and rep["origin"]["scan_type"] == "on_access"
    # the engine found it on one device only: not a fleet verdict yet (OPENEDR_REPUTATION_FLEET_MIN_DEVICES=2)
    assert rep["current"]["source"] == "none" and rep["current"]["status"] == "unknown"
    # with a threshold of one device the cloud already answers it as a fleet verdict
    monkeypatch.setattr(get_settings(), "reputation_fleet_min_devices", 1)
    rep = api.get(f"/api/alerts/{items['r-1']['id']}", headers=auth(org["analyst"])).json()["reputation"]
    assert rep["current"]["source"] == "fleet" and rep["current"]["score"] == 5 and rep["current"]["band"] == "malware"
    r = api.post(
        "/api/reputation/hashes",
        json={"sha256": H1, "list": "block", "comment": f"Alerta {items['r-1']['id'][:8]}"},
        headers=auth(org["admin"]),
    )
    assert r.status_code == 201
    rep = api.get(f"/api/alerts/{items['r-1']['id']}", headers=auth(org["analyst"])).json()["reputation"]
    assert rep["current"]["source"] == "hash_list" and rep["entry"]["list"] == "block"
    history = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["analyst"])).json()
    assert history["alert_total"] == 1 and history["alerts"][0]["id"] == items["r-1"]["id"]
    assert history["alerts"][0]["threat_source"] == "vdl" and history["alerts"][0]["hostname"]
    plain = api.get(f"/api/alerts/{items['r-2']['id']}", headers=auth(org["analyst"])).json()["reputation"]
    assert plain["sha256"] is None and plain["current"] is None


# ------------------------------------------------------------------------------ W3.7 review (agent 37b99eb)


def _circuit(event_id, ts, sha=H1):
    row = ar.av_event(event_id, "reputation_circuit_open", threat="Linux/Cloud-B", sha256=sha, ts=ts)
    row["columns"].update(
        quarantine_id="",
        correlation_id="",
        result="circuit_open",
        trigger="on_access",
        threat_source="reputation",
        reputation_score="5",
        reputation_origin="cloud",
        scan_type="on_access",
    )
    return row


def test_an_open_reputation_breaker_is_one_medium_alert_per_device_and_window(api, gw, org):
    """`reputation_circuit_open` (at most one per 60 s window on the agent): cloud-only remediations
    passed the per-minute cap. Possible outbreak, or a compromised agentd feeding bad scores."""
    base = (int(time.time()) - 600) // 60 * 60
    first, same_window, later = _circuit("c-1", base + 5), _circuit("c-2", base + 40), _circuit("c-3", base + 185)
    _post(gw, org["device"], [first, same_window])
    _post(gw, org["device"], [first, later], batch_id=2)  # a redelivery of c-1 and a later window
    other = enroll(gw, make_enrollment_token(org["tenant"]), hostname="host-2")
    _post(gw, other, [_circuit("c-1", base + 5)])  # the same minute on another device is its own alert
    r = api.get("/api/alerts", params={"status": ""}, headers=auth(org["analyst"]))
    items = [a for a in r.json()["items"] if a["summary"].get("kind") == "reputation_circuit_open"]
    assert len(items) == 3, items
    mine = sorted((a for a in items if a["device_id"] == org["device"]["device_id"]), key=lambda a: a["observed_at"])
    assert len(mine) == 2
    a = mine[0]
    assert (a["severity"], a["title"], a["source"], a["group_key"]) == (
        "medium",
        "Disjuntor de reputação aberto",
        "av",
        "reputation_circuit_open",
    )
    s = a["summary"]
    assert (s["result"], s["trigger"], s["sha256"], s["threat_name"]) == (
        "circuit_open",
        "on_access",
        H1,
        "Linux/Cloud-B",
    )
    assert (s["threat_source"], s["reputation_origin"], s["reputation_score"]) == ("reputation", "cloud", "5")
    detail = api.get(f"/api/alerts/{a['id']}", headers=auth(org["analyst"])).json()
    assert detail["reputation"]["circuit_open"] is True and detail["reputation"]["detect_only"] is None
    # Not an engine verdict: it never feeds the fleet verdicts of the lookup.
    v = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["analyst"])).json()
    assert v["verdict"]["source"] == "none"


def _detect_only(alert_id, exe, ts):
    row = _av_detection(alert_id, H2, ts, threat_source="reputation", reputation_score="5", reputation_origin="cloud")
    row["columns"]["exe"] = row["columns"]["subject"] = exe
    row["columns"]["details"] = (
        f"detectionName=Linux/Cloud-FP avFileType=0 avScanEventType=1 avSeverity=4 bloqueado=false "
        f"sha256={H2} id=oa-{alert_id} detectOnly=true"
    )
    return row


def test_detect_only_detections_say_so_and_claim_no_remediation(api, gw, org):
    now = int(time.time())
    _post(gw, org["device"], [_detect_only("d-1", "/usr/lib/x86_64-linux-gnu/libfoo.so.1", now - 9)])
    _post(gw, org["device"], [_detect_only("d-2", "/home/user/tool", now - 8)], batch_id=2)
    items = _alerts(api, org["analyst"])
    for alert_id, reason in (("d-1", "system_path"), ("d-2", "circuit_open")):
        a = items[alert_id]
        assert a["title"] == "Malware: Linux/Cloud-FP (somente detecção)", a["title"]
        s = a["summary"]
        assert (s["detect_only"], s["detect_only_reason"], s["blocked"]) == ("true", reason, "false")
        detail = api.get(f"/api/alerts/{a['id']}", headers=auth(org["analyst"])).json()
        assert detail["reputation"]["detect_only"] == reason and detail["reputation"]["circuit_open"] is False
    # an ordinary engine detection is not detect-only
    _post(gw, org["device"], [_av_detection("d-3", H1, now - 7, threat_source="vdl")], batch_id=3)
    plain = _alerts(api, org["analyst"])["d-3"]
    assert "detect_only" not in plain["summary"] and plain["title"] == "Malware: Linux/Mirai-R"


def _blinded(event_id, sha, result, score, ts, device=None):
    row = ar.av_event(event_id, "silent_detection", threat="Linux/Mirai-R", sha256=sha, ts=ts)
    row["columns"].update(
        quarantine_id="",
        correlation_id="",
        result=result,
        trigger="scan",
        threat_source="vdl",
        rule_id="vdl:Linux.Mirai.A",
        reputation_score=str(score),
        reputation_origin="cloud",
        scan_type="scheduled",
    )
    return row


def test_silenced_and_voided_detections_are_shown_per_hash_and_counted(api, gw, org):
    now = int(time.time())
    other = enroll(gw, make_enrollment_token(org["tenant"]), hostname="host-2")
    _post(
        gw,
        org["device"],
        [
            _blinded("b-1", H1, "silent", 75, now - 30),
            _blinded("b-2", H1, "silent", 80, now - 20),
            _blinded("b-3", H1, "voided", 95, now - 10),
            _blinded("b-4", H2, "voided", 99, now - 5),
        ],
    )
    _post(gw, other, [_blinded("b-1", H1, "voided", 92, now - 2)])
    _post(gw, org["device"], [_blinded("b-1", H1, "silent", 75, now - 30)], batch_id=2)  # redelivered: once
    assert not [a for a in _alerts(api, org["analyst"]).values() if a["source"] == "av"]  # never alerts
    v = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["analyst"])).json()
    blinded = v["silenced"]
    assert blinded["available"] is True and (blinded["silent"], blinded["voided"]) == (2, 2), blinded
    first = blinded["items"][0]
    assert (first["result"], first["reputation_score"], first["hostname"]) == ("voided", 92, "host-2")
    assert [i["result"] for i in blinded["items"]] == ["voided", "voided", "silent", "silent"]
    assert {i["threat_source"] for i in blinded["items"]} == {"vdl"} and blinded["items"][1]["rule_id"]
    assert all(i["threat_name"] == "Linux/Mirai-R" and i["trigger"] == "scan" for i in blinded["items"])
    page = api.get("/api/reputation/silenced", headers=auth(org["analyst"])).json()
    assert page == {"available": True, "days": 7, "silent": 2, "voided": 3, "files": 2, "devices": 2}
    # another tenant sees nothing of it
    t2 = make_tenant()
    _, analyst2 = make_user(t2, "analyst")
    page2 = api.get("/api/reputation/silenced", headers=auth(login(api, analyst2))).json()
    assert (page2["silent"], page2["voided"], page2["files"]) == (0, 0, 0)


def test_a_data_lake_outage_leaves_the_verdict_up_without_the_blinded_detections(api, gw, org, monkeypatch):
    from openedr.http import ApiError

    def down(*_a, **_k):
        raise ApiError(503, "datalake_unavailable", "the data lake is unavailable, retry later")

    monkeypatch.setattr(clickhouse, "tenant_query", down)
    v = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["analyst"]))
    assert v.status_code == 200 and v.json()["silenced"] == {
        "available": False,
        "silent": None,
        "voided": None,
        "items": [],
    }
    page = api.get("/api/reputation/silenced", headers=auth(org["analyst"]))
    assert page.status_code == 200 and page.json()["available"] is False
