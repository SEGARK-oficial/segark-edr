"""Detections facets (the facet panel) and the dashboard widgets, including R4-07."""

import time
from datetime import timedelta

import pytest

from openedr import clickhouse
from openedr.timeutil import iso, utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user


def _post(gw, device, items, batch_id=1):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


@pytest.fixture
def soc(api, gw):
    """Tenant A: two hosts, six alerts (five detections, one AV); tenant B: one alert that must never show."""
    tenant, other = make_tenant(), make_tenant()
    web = enroll(gw, make_enrollment_token(tenant), hostname="web-01")
    db = enroll(gw, make_enrollment_token(tenant), hostname="db-01")
    foreign = enroll(gw, make_enrollment_token(other), hostname="other-01")
    now = int(time.time())
    _post(
        gw,
        web,
        [
            ar.detection("w-1", 11, "critical", name="Reverse shell", mitre="T1059,T1071", ts=now - 60),
            ar.detection("w-2", 12, "high", name="Reverse shell", mitre="T1059", ts=now - 50, ppid="2"),
            ar.detection("w-3", 13, "low", name="Cron persistence", mitre="T1053", ts=now - 40),
            ar.av_event("w-av", "clean", succeeded="true"),
        ],
    )
    _post(gw, db, [ar.detection("d-1", 21, "high", name="Cron persistence", mitre="T1053", ts=now - 30)])
    _post(gw, db, [ar.detection("d-2", 22, "medium", name="Sudo abuse", mitre="T1548", ts=now - 20)], batch_id=2)
    _post(gw, foreign, [ar.detection("f-1", 31, "critical", name="Foreign", mitre="T9999", ts=now)])
    users = {role: login(api, make_user(tenant, role)[1]) for role in ("viewer", "analyst")}
    return {"web": web, "db": db, "foreign": foreign, "other": other, **users}


def _facets(api, token, **params):
    r = api.get("/api/alerts/facets", params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def _counts(facet):
    return {f["value"]: f["count"] for f in facet}


def test_facets_count_every_dimension_and_only_this_tenant(api, soc):
    body = _facets(api, soc["viewer"], status="")
    f = body["facets"]
    assert body["total"] == 6
    assert _counts(f["severity"]) == {
        "critical": 1,
        "high": 3,  # w-2, d-1 and the cleaned AV threat
        "medium": 1,
        "low": 1,
        "informational": 0,
        "unknown": 0,
    }
    assert _counts(f["status"]) == {"new": 6, "in_progress": 0, "resolved": 0, "false_positive": 0}
    assert _counts(f["source"]) == {"detection": 5, "av": 1, "platform": 0, "policy": 0}
    assert _counts(f["mitre"]) == {"T1059": 2, "T1071": 1, "T1053": 2, "T1548": 1}  # T9999 belongs to tenant B
    assert {d["label"]: d["count"] for d in f["device"]} == {"web-01": 4, "db-01": 2}
    assert _counts(f["policy"]) == {"PROD-Reverse shell": 2, "PROD-Cron persistence": 2, "PROD-Sudo abuse": 1}
    histogram = body["histogram"]
    assert histogram["bucket"] == "day" and sum(sum(i["counts"].values()) for i in histogram["items"]) == 6


def test_facets_are_disjunctive_and_follow_the_list_filters(api, soc):
    body = _facets(api, soc["viewer"], status="", severity="high")
    # Severity keeps every value (it is the filtered dimension); the others are narrowed to "high".
    assert _counts(body["facets"]["severity"])["critical"] == 1 and body["total"] == 3
    assert _counts(body["facets"]["source"]) == {"detection": 2, "av": 1, "platform": 0, "policy": 0}
    assert _counts(body["facets"]["mitre"]) == {"T1059": 1, "T1053": 1}

    device = soc["db"]["device_id"]
    by_device = _facets(api, soc["viewer"], status="", device_id=device, mitre="T1053")
    assert by_device["total"] == 1
    assert _counts(by_device["facets"]["mitre"]) == {"T1053": 1, "T1548": 1}  # mitre facet ignores its own filter
    assert {d["label"] for d in by_device["facets"]["device"]} == {"web-01", "db-01"}

    listed = api.get(
        "/api/alerts", params={"status": "", "policy_id": "PROD-Cron persistence"}, headers=auth(soc["viewer"])
    ).json()["items"]
    assert {a["external_id"] for a in listed} == {"w-3", "d-1"}
    by_policy = _facets(api, soc["viewer"], status="", policy_id="PROD-Cron persistence", q="db-01")
    assert by_policy["total"] == 1 and _counts(by_policy["facets"]["policy"])["PROD-Sudo abuse"] == 1
    sources = api.get("/api/alerts", params={"status": "", "source": "av,detection"}, headers=auth(soc["viewer"]))
    assert len(sources.json()["items"]) == 6


def test_facets_time_range_and_histogram_buckets(api, soc):
    now = utc_now()
    body = _facets(api, soc["viewer"], status="", **{"from": iso(now - timedelta(hours=6)), "to": iso(now)})
    histogram = body["histogram"]
    assert histogram["bucket"] == "hour" and 6 <= len(histogram["items"]) <= 7
    assert sum(sum(i["counts"].values()) for i in histogram["items"]) == body["total"] == 6
    future = _facets(api, soc["viewer"], status="", **{"from": iso(now + timedelta(hours=1))})
    assert future["total"] == 0 and all(f["count"] == 0 for f in future["facets"]["severity"])


@pytest.mark.parametrize(
    "params",
    [
        {"severity": "huge"},
        {"status": "open"},
        {"source": "edr"},
        {"from": "yesterday"},
        {"device_id": "not-a-uuid"},
        {"policy_id": "x" * 200},
    ],
)
def test_facets_reject_bad_filters(api, soc, params):
    assert api.get("/api/alerts/facets", params=params, headers=auth(soc["viewer"])).status_code == 400


def test_facets_need_a_session_and_hide_other_tenants(api, soc):
    assert api.get("/api/alerts/facets").status_code == 401
    other = login(api, make_user(soc["other"], "viewer")[1])
    body = _facets(api, other, status="", device_id=soc["web"]["device_id"])
    # Tenant A's device id matches nothing here; the device facet (which ignores its own filter)
    # lists only tenant B's host.
    assert body["total"] == 0 and {d["label"] for d in body["facets"]["device"]} == {"other-01"}
    assert _counts(_facets(api, other, status="")["facets"]["mitre"]) == {"T9999": 1}


# ------------------------------------------------------------------------------ dashboard


def test_dashboard_widgets(api, soc):
    r = api.get("/api/dashboard", params={"days": 7}, headers=auth(soc["viewer"]))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["devices"]["total"] == 2 and set(d["devices"]["health"]) == {"good", "warning", "bad", "unknown"}
    assert sum(d["devices"]["health"].values()) == 2
    alerts = d["alerts"]
    assert alerts["open_total"] == 6 and alerts["open_by_severity"]["high"] == 3
    assert alerts["top_mitre"][:2] == [{"technique": "T1053", "count": 2}, {"technique": "T1059", "count": 2}]
    assert alerts["top_devices"][0]["hostname"] == "web-01" and alerts["top_devices"][0]["max_severity"] == "critical"
    assert len(alerts["recent"]) == 6 and {a["hostname"] for a in alerts["recent"]} == {"web-01", "db-01"}
    assert {a["device_os"] for a in alerts["recent"]} == {"linux"}  # the console shows that system's context only
    assert sum(sum(i["counts"].values()) for i in alerts["trend"]["items"]) == 6
    assert "T9999" not in {m["technique"] for m in alerts["top_mitre"]}
    assert api.get("/api/dashboard", params={"days": 3}, headers=auth(soc["viewer"])).status_code == 400


def test_dashboard_degrades_when_the_data_lake_is_down(api, soc, monkeypatch):
    """R4-07: with ClickHouse down the PostgreSQL widgets still load; only the ingest is missing."""
    from clickhouse_connect.driver.exceptions import OperationalError

    def down(*_a, **_k):
        raise OperationalError("connection refused")

    monkeypatch.setattr(type(clickhouse.client()), "query", down)  # clients are per thread: patch the class
    r = api.get("/api/dashboard", headers=auth(soc["viewer"]))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["ingest_24h"] == [] and d["ingest_error"] == "datalake_unavailable"
    assert d["devices"]["total"] == 2 and d["alerts"]["open_total"] == 6
    # The search itself still answers a retryable 503 (R3-07 is kept).
    assert api.post("/api/search/events", json={}, headers=auth(soc["analyst"])).status_code == 503
