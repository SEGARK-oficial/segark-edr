"""POST /devices/{device_id}/reputation/lookup, the agent contract §7.3 case by case."""

import json
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError, ProgrammingError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from openedr.db import session_scope
from openedr.gateway.app import app as gateway_app
from openedr.metrics import REGISTRY
from openedr.models import Alert, AuditEvent, Device, HashListEntry
from openedr.settings import get_settings
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

H1, H2, H3, H4, H5 = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32, "e5" * 32


@pytest.fixture
def org(api, gw):
    tenant = make_tenant()
    _, a1 = make_user(tenant, "admin")
    _, a2 = make_user(tenant, "admin")
    device = enroll(gw, make_enrollment_token(tenant))
    other = enroll(gw, make_enrollment_token(tenant), hostname="host-2")
    return {"tenant": tenant, "a1": login(api, a1), "a2": login(api, a2), "device": device, "other": other}


def _headers(device, **extra):
    h = {
        "Authorization": f"Bearer {device['session_bearer']}",
        "Content-Type": "application/json",
        "X-Device-Id": device["device_id"],
        "X-Tenant-Id": device["tenant_id"],
        "X-Request-Id": "6f1c2a",
    }
    h.update(extra)
    return h


def _file(sha, **extra):
    return {"sha256": sha, "size": 48213, "fileType": "elf", **extra}


def _body(*files, request_id="6f1c2a-01", **extra):
    return {"v": 1, "requestId": request_id, "scanType": "on_access", "files": list(files), **extra}


def _lookup(gw, device, body, status=200, **headers):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    r = gw.post(f"/devices/{device['device_id']}/reputation/lookup", content=raw, headers=_headers(device, **headers))
    assert r.status_code == status, r.text
    return r


def _results(gw, device, *files):
    return {x["sha256"]: x for x in _lookup(gw, device, _body(*files)).json()["results"]}


def _add(api, token, sha, list_="block", **extra):
    body = {"sha256": sha, "list": list_, "comment": "INC-1", **extra}
    r = api.post("/api/reputation/hashes", json=body, headers=auth(token))
    assert r.status_code == 201, r.text
    return r.json()


def _counter(name, **labels):
    return REGISTRY.get_sample_value(name, labels) or 0.0


# ------------------------------------------------------------------------------ authentication


def test_lookup_authenticates_like_every_device_route(gw, org):
    dev, url = org["device"], f"/devices/{org['device']['device_id']}/reputation/lookup"
    body = json.dumps(_body(_file(H1))).encode()
    assert gw.post(url, content=body).status_code == 401  # no bearer
    other_bearer = {"Authorization": f"Bearer {org['other']['session_bearer']}"}
    assert gw.post(url, content=body, headers=other_bearer).status_code == 401  # another device's bearer
    upper = f"/devices/{dev['device_id'].upper()}/reputation/lookup"
    assert gw.post(upper, content=body, headers=_headers(dev)).status_code == 401  # non-canonical id (R4-04)
    r = _lookup(gw, dev, _body(_file(H1)), 400, **{"X-Device-Id": org["other"]["device_id"]})
    assert r.json()["error"]["code"] == "invalid_request"
    r = _lookup(gw, dev, _body(_file(H1)), 403, **{"X-Tenant-Id": str(uuid.uuid4())})
    assert r.json()["error"]["code"] == "tenant_mismatch"
    with session_scope() as db:
        db.get(Device, uuid.UUID(dev["device_id"])).state = "blocked"
    assert _lookup(gw, dev, _body(_file(H1)), 403).json()["error"]["code"] == "device_blocked"


# ------------------------------------------------------------------------------ request validation


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({**_body(_file(H1)), "v": 2}, "unsupported_version"),
        ({"requestId": "r", "files": [_file(H1)]}, "unsupported_version"),
        ({**_body(_file(H1)), "v": True}, "unsupported_version"),
        (_body(), "invalid_request"),  # no file
        (_body(*[_file(f"{i:064x}") for i in range(101)]), "invalid_request"),
        (_body(_file(H1), _file(H1)), "invalid_request"),  # same hash twice
        (_body(_file(H1.upper())), "invalid_request"),  # lowercase hex only
        (_body(_file(H1[:63])), "invalid_request"),
        (_body(_file(H1), request_id=""), "invalid_request"),
        ({**_body(_file(H1)), "files": "x"}, "invalid_request"),
        (_body({**_file(H1), "size": -1}), "invalid_request"),
        ([1, 2], "invalid_request"),
    ],
)
def test_invalid_requests_are_400(gw, org, body, code):
    assert _lookup(gw, org["device"], body, 400).json()["error"]["code"] == code


def test_not_json_and_too_large(gw, org):
    assert _lookup(gw, org["device"], b"{not json", 400).json()["error"]["code"] == "invalid_json"
    big = _body(*[_file(f"{i:064x}", detections=[{"name": "n" * 500, "source": "vdl"}]) for i in range(100)])
    assert len(json.dumps(big)) > 64 * 1024
    assert _lookup(gw, org["device"], big, 413).json()["error"]["code"] == "payload_too_large"
    # 100 files with detections, as the agent batches them, fit in 64 KiB
    full = _body(*[_file(f"{i:064x}", detections=[{"name": "Linux/Mirai-R", "source": "vdl"}]) for i in range(100)])
    assert len(_lookup(gw, org["device"], full).json()["results"]) == 100


def test_unknown_values_and_fields_are_accepted(gw, org):
    body = _body(
        _file(H1, fileType="script/brainfuck", detections=[{"name": "X", "source": "quantum"}], extra=1),
        _file(H2, fileType=None),
        {"sha256": H3},  # size and fileType are informative
        scanType="teleport",
        future_field={"a": 1},
    )
    r = _lookup(gw, org["device"], body)
    assert [x["sha256"] for x in r.json()["results"]] == [H1, H2, H3]


# ------------------------------------------------------------------------------ response


def test_response_echoes_the_request_and_answers_every_hash_once_in_order(gw, org):
    r = _lookup(gw, org["device"], _body(_file(H2), _file(H1), request_id="abc-123"))
    out = r.json()
    assert out["v"] == 1 and out["requestId"] == "abc-123"
    assert [x["sha256"] for x in out["results"]] == [H2, H1]
    assert out["results"][0] == {
        "sha256": H2,
        "status": "unknown",
        "score": -1,
        "category": "unknown",
        "suppression": "none",
        "ttl": 300,
    }
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.usefixtures("second_approval_on")
def test_hash_list_verdicts(api, gw, org):
    _add(api, org["a1"], H1)
    _add(api, org["a1"], H2, name="Linux/Mirai-R", score=10)
    allow = _add(api, org["a1"], H3, "allow", score=75, name="backup-agent")
    _add(api, org["a1"], H4, "allow")  # pending approval: no opinion yet
    res = _results(gw, org["device"], _file(H1), _file(H2), _file(H3), _file(H4))
    assert res[H1] == {
        "sha256": H1,
        "status": "known",
        "score": 0,
        "name": "Blocked by Administrator",
        "category": "malware",
        "suppression": "none",
        "ttl": 300,
    }
    assert (res[H2]["score"], res[H2]["name"]) == (10, "Linux/Mirai-R")
    assert res[H3]["status"] == "unknown" and res[H4]["status"] == "unknown"
    api.post(f"/api/reputation/hashes/{allow['id']}/approve", headers=auth(org["a2"]))
    res = _results(gw, org["device"], _file(H3))
    assert res[H3] == {
        "sha256": H3,
        "status": "clean",
        "score": 75,
        "name": "backup-agent",
        "category": "clean",
        "suppression": "none",
        "ttl": 300,
    }


def test_ttl_settings_and_expiry(api, gw, org, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "reputation_ttl_s", 120)
    monkeypatch.setattr(s, "reputation_unknown_ttl_s", 30)
    _add(api, org["a1"], H1, expires_at=(utc_now() + timedelta(seconds=60)).isoformat())
    _add(api, org["a1"], H2)
    res = _results(gw, org["device"], _file(H1), _file(H2), _file(H3))
    assert 55 <= res[H1]["ttl"] <= 60  # never cached past the entry's expiry
    assert res[H2]["ttl"] == 120 and res[H3]["ttl"] == 30
    with session_scope() as db:
        entry = db.execute(
            select(HashListEntry).where(HashListEntry.tenant_id == org["tenant"], HashListEntry.sha256 == H1)
        ).scalar_one()
        entry.expires_at = utc_now()
    assert _results(gw, org["device"], _file(H1))[H1]["status"] == "unknown"  # expired: no opinion


def test_lists_are_per_tenant(api, gw, org):
    _add(api, org["a1"], H1)
    stranger = enroll(gw, make_enrollment_token(make_tenant()))
    assert _results(gw, stranger, _file(H1))[H1]["status"] == "unknown"


def test_suppression_manual_only_for_an_allowed_hash_with_identity_detections(api, gw, org):
    allow = _add(api, org["a1"], H1, "allow", score=70)
    api.post(f"/api/reputation/hashes/{allow['id']}/approve", headers=auth(org["a2"]))
    _add(api, org["a1"], H2)
    vdl = [{"name": "Linux/Mirai-R", "source": "vdl"}]
    res = _results(
        gw,
        org["device"],
        _file(H1, detections=vdl),
        _file(H2, detections=vdl),  # a block entry never suppresses
        _file(H3, detections=vdl),  # unknown hash
    )
    assert (res[H1]["suppression"], res[H2]["suppression"], res[H3]["suppression"]) == ("manual", "none", "none")
    for source in ("rules", "hash", "signature"):
        got = _results(gw, org["device"], _file(H1, detections=[{"name": "x", "source": source}]))
        assert got[H1]["suppression"] == "manual", source
    ml = _results(gw, org["device"], _file(H1, detections=[{"name": "ML/Generic", "source": "ml"}]))
    assert ml[H1]["suppression"] == "none"  # ML is never suppressed by identity (§7.3)
    assert _results(gw, org["device"], _file(H1))[H1]["suppression"] == "none"


def _feed(gw, device, items, batch_id):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/x", content=body, headers=headers)
    assert r.status_code == 202, r.text


def test_fleet_verdicts(api, gw, org, monkeypatch):
    # Which alerts count (one device is enough here; the threshold has its own test below):
    # the engine found H1 (malware) on one host and H2 (PUA) on another; H3 was a false positive;
    # H4 only appears in a behaviour detection (no engine verdict); H5 came from the cloud itself
    monkeypatch.setattr(get_settings(), "reputation_fleet_min_devices", 1)
    _feed(
        gw,
        org["other"],
        [
            ar.av_event("e1", "clean", threat="Linux/Mirai-R", sha256=H1),
            ar.av_event("e2", "clean", threat="Generic PUA Miner", sha256=H2),
            ar.av_event("e3", "clean", threat="Fake/FP", sha256=H3),
            ar.detection("d4", 77, sha256=H4),
        ],
        1,
    )
    pua = ar.av_event("e2b", "clean", threat="Generic PUA Miner", sha256=H2)
    pua["columns"]["threat_type"] = "pua"
    cloud = ar.av_event("e5", "clean", threat="Mal/Generic-R", sha256=H5)
    cloud["columns"]["threat_source"] = "reputation"
    _feed(gw, org["device"], [pua, cloud], 1)
    with session_scope() as db:
        alerts = db.execute(select(Alert).where(Alert.tenant_id == org["tenant"])).scalars().all()
        for a in alerts:
            if a.external_id == "e2":
                a.summary = {**a.summary, "threat_type": "pua"}
            if a.external_id == "e3":
                a.status = "false_positive"
    res = _results(gw, org["device"], _file(H1), _file(H2), _file(H3), _file(H4), _file(H5))
    assert res[H1]["status"] == "known" and res[H1]["score"] == 5 and res[H1]["category"] == "malware"
    assert res[H1]["name"] == "Linux/Mirai-R" and res[H1]["prevalence"] == 1
    assert res[H1]["firstSeen"] <= res[H1]["lastSeen"]
    assert (res[H2]["score"], res[H2]["category"], res[H2]["prevalence"]) == (25, "pua", 2)
    assert all(res[h]["status"] == "unknown" for h in (H3, H4, H5))
    # an administrator's entry wins over the fleet
    allow = _add(api, org["a1"], H1, "allow")
    api.post(f"/api/reputation/hashes/{allow['id']}/approve", headers=auth(org["a2"]))
    assert _results(gw, org["device"], _file(H1))[H1]["status"] == "clean"
    monkeypatch.setattr(get_settings(), "reputation_fleet_verdicts", False)
    assert _results(gw, org["device"], _file(H2))[H2]["status"] == "unknown"


def test_a_fleet_verdict_needs_engine_detections_on_distinct_devices(api, gw, org, monkeypatch):
    assert get_settings().reputation_fleet_min_devices == 2  # the default
    third = enroll(gw, make_enrollment_token(org["tenant"]), hostname="host-3")
    # One device, however many reports, is not enough: a rogue or compromised host could otherwise
    # mark any file as malware for the whole tenant.
    _feed(
        gw,
        org["other"],
        [
            ar.av_event("m1", "clean", threat="Linux/Mirai-R", sha256=H1),
            ar.av_event("m2", "clean", threat="Linux/Mirai-R", sha256=H1),
            ar.av_event("r1", "clean", threat="Linux/Rogue", sha256=H2),
        ],
        1,
    )
    res = _results(gw, org["device"], _file(H1), _file(H2))
    assert res[H1]["status"] == "unknown" and res[H1]["score"] == -1 and "prevalence" not in res[H1]
    assert res[H2]["status"] == "unknown"
    console = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["a1"])).json()
    assert console["verdict"]["status"] == "unknown" and console["verdict"]["source"] == "none"
    # A second device with the same engine detection: the fleet verdict counts.
    _feed(gw, org["device"], [ar.av_event("m3", "clean", threat="Linux/Mirai-R", sha256=H1)], 1)
    res = _results(gw, org["device"], _file(H1))
    assert (res[H1]["status"], res[H1]["score"], res[H1]["category"], res[H1]["prevalence"]) == (
        "known",
        5,
        "malware",
        2,
    )
    assert res[H1]["name"] == "Linux/Mirai-R"
    console = api.get("/api/reputation/verdict", params={"sha256": H1}, headers=auth(org["a1"])).json()
    assert console["verdict"]["source"] == "fleet" and console["verdict"]["prevalence"] == 2
    # Malware needs the threshold of its own: one device saying malware next to another saying PUA is a
    # PUA verdict (with the PUA's name), not a malware one.
    pua = ar.av_event("p1", "clean", threat="Generic PUA Miner", sha256=H2)
    pua["columns"]["threat_type"] = "pua"
    _feed(gw, third, [pua], 1)
    res = _results(gw, org["device"], _file(H2))
    assert (res[H2]["score"], res[H2]["category"], res[H2]["name"], res[H2]["prevalence"]) == (
        25,
        "pua",
        "Generic PUA Miner",
        2,
    )
    # The threshold is a setting (1-1000).
    monkeypatch.setattr(get_settings(), "reputation_fleet_min_devices", 3)
    assert _results(gw, org["device"], _file(H1))[H1]["status"] == "unknown"


def test_amsi_detections_never_make_a_fleet_verdict(api, gw, org):
    """An AMSI hash names a script buffer, not a file: however many devices report it, no file verdict."""
    third = enroll(gw, make_enrollment_token(org["tenant"]), hostname="host-amsi-3")
    sha = "ab" * 32
    for n, device in enumerate((org["other"], org["device"], third)):
        _feed(gw, device, [ar.amsi_event(f"win-amsi-fleet-{n}", sha256=sha)], 1)
    res = _results(gw, org["device"], _file(sha))
    assert res[sha]["status"] == "unknown" and "prevalence" not in res[sha]
    console = api.get("/api/reputation/verdict", params={"sha256": sha}, headers=auth(org["a1"])).json()
    assert console["verdict"]["source"] == "none"


def test_fleet_min_devices_setting_range(monkeypatch):
    from pydantic import ValidationError

    from openedr.settings import Settings

    for bad in ("0", "1001"):
        monkeypatch.setenv("OPENEDR_REPUTATION_FLEET_MIN_DEVICES", bad)
        with pytest.raises(ValidationError):
            Settings()
    monkeypatch.setenv("OPENEDR_REPUTATION_FLEET_MIN_DEVICES", "1")
    assert Settings().reputation_fleet_min_devices == 1


# ------------------------------------------------------------------------------ operation


def test_disabled_is_404(gw, org, monkeypatch):
    monkeypatch.setattr(get_settings(), "reputation_enabled", False)
    before = _counter("openedr_gateway_reputation_lookups_total", result="disabled")
    assert _lookup(gw, org["device"], _body(_file(H1)), 404).json()["error"]["code"] == "not_found"
    assert _counter("openedr_gateway_reputation_lookups_total", result="disabled") == before + 1


@pytest.mark.parametrize(
    "error",
    [
        OperationalError("SELECT 1", {}, ConnectionRefusedError("connection refused")),
        InterfaceError("SELECT 1", {}, Exception("connection closed")),
        # the pool is exhausted (pool_size + max_overflow busy past pool_timeout)
        PoolTimeoutError("QueuePool limit of size 5 overflow 10 reached, connection timed out"),
        DBAPIError("SELECT 1", {}, Exception("server closed the connection unexpectedly")),
        # e.g. during a rollout, before `migrate` has created what the query reads
        ProgrammingError("SELECT 1", {}, Exception('relation "hash_list_entry" does not exist')),
    ],
    ids=lambda e: type(e).__name__,
)
def test_database_errors_are_503_with_retry_after(gw, org, monkeypatch, error):
    def down(*_a, **_k):
        raise error

    before = _counter("openedr_gateway_reputation_lookups_total", result="unavailable")
    monkeypatch.setattr("openedr.gateway.reputation.authenticate", down)
    r = _lookup(gw, org["device"], _body(_file(H1)), 503)
    assert r.json()["error"]["code"] == "database_unavailable" and r.headers["retry-after"] == "30"
    assert r.headers["content-type"].startswith("application/json")
    assert _counter("openedr_gateway_reputation_lookups_total", result="unavailable") == before + 1


def test_database_errors_in_the_verdict_query_are_503_too(gw, org, monkeypatch):
    def timeout(*_a, **_k):
        raise PoolTimeoutError("QueuePool limit of size 5 overflow 10 reached, connection timed out")

    monkeypatch.setattr("openedr.reputation.list_entries", timeout)
    r = _lookup(gw, org["device"], _body(_file(H1)), 503)
    assert r.json()["error"]["code"] == "database_unavailable" and r.headers["retry-after"] == "30"


def test_a_bug_that_is_not_the_database_is_still_a_500(org, monkeypatch):
    def bug(*_a, **_k):
        raise TypeError("not a database problem")

    monkeypatch.setattr("openedr.reputation.verdicts", bug)
    with TestClient(gateway_app, base_url="https://gateway", raise_server_exceptions=False) as client:
        r = _lookup(client, org["device"], _body(_file(H1)), 500)
    assert "retry-after" not in r.headers


def test_no_audit_per_lookup_and_counters(api, gw, org):
    _add(api, org["a1"], H1)
    with session_scope() as db:
        audits = db.execute(select(func.count()).select_from(AuditEvent)).scalar_one()
    ok = _counter("openedr_gateway_reputation_lookups_total", result="ok")
    known = _counter("openedr_gateway_reputation_verdicts_total", source="hash_list", status="known")
    unknown = _counter("openedr_gateway_reputation_verdicts_total", source="none", status="unknown")
    for _ in range(3):
        _results(gw, org["device"], _file(H1), _file(H2))
    _lookup(gw, org["device"], _body(), 400)
    with session_scope() as db:
        assert db.execute(select(func.count()).select_from(AuditEvent)).scalar_one() == audits
    assert _counter("openedr_gateway_reputation_lookups_total", result="ok") == ok + 3
    assert _counter("openedr_gateway_reputation_verdicts_total", source="hash_list", status="known") == known + 3
    assert _counter("openedr_gateway_reputation_verdicts_total", source="none", status="unknown") == unknown + 3
    assert _counter("openedr_gateway_reputation_lookups_total", result="invalid") >= 1
