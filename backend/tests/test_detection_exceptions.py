"""Detection exceptions (``openedr.detection_exceptions``): known-benign detections closed as they arrive, scoped,
expiring, audited, never for the agent's own self-protection alerts."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from openedr import alerts
from openedr import detection_exceptions as dx
from openedr.alerts import FeedRow
from openedr.db import session_scope
from openedr.models import Alert, AuditEvent, DetectionException, Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, login, make_tenant, make_user

RUNC_MOUNT = "PROD-Montagem suspeita de filesystem sensivel"


def _device(tenant: uuid.UUID, hostname: str, group: str | None = None) -> uuid.UUID:
    with session_scope() as db:
        d = Device(tenant_id=tenant, hostname=hostname, status_snapshot={}, group_name=group, last_seen_at=utc_now())
        db.add(d)
        db.flush()
        return d.id


def _row(alert_id: str, exe: str, name: str = "Montagem suspeita de filesystem sensivel", **columns: Any) -> FeedRow:
    r = ar.detection(alert_id, 812, "high", name=name, mitre="T1611", exe=exe)
    r["columns"].update(columns)
    return FeedRow("detections", r["columns"], alert_id, datetime.fromtimestamp(r["timestamp"], UTC))


def _ingest(tenant: uuid.UUID, device: uuid.UUID, rows: list[FeedRow]) -> list[Alert]:
    with session_scope() as db:
        alerts.ingest(db, tenant, device, rows)
    with session_scope() as db:
        out = list(db.execute(select(Alert).where(Alert.device_id == device)).scalars())
        for a in out:
            db.expunge(a)
        return out


def _exception(tenant: uuid.UUID, **fields: Any) -> uuid.UUID:
    with session_scope() as db:
        row = DetectionException(
            tenant_id=tenant,
            name=fields.pop("name", "runc do Docker"),
            reason=fields.pop("reason", "Montagem por descritor do runc em host Docker"),
            policy_id=fields.pop("policy_id", RUNC_MOUNT),
            expires_at=fields.pop("expires_at", utc_now() + timedelta(days=30)),
            **fields,
        )
        db.add(row)
        db.flush()
        return row.id


def _by_alert(rows: list[Alert], alert_id: str) -> Alert:
    """The stored alert of one agent row (its ``alert_id`` is the alert's external id)."""
    return next(a for a in rows if a.external_id == alert_id or a.external_id.endswith(f":{alert_id}"))


def test_a_scoped_exception_closes_matching_detections_as_they_arrive_and_keeps_them():
    tenant = make_tenant()
    docker = _device(tenant, "docker-01")
    other = _device(tenant, "web-01")
    rule = _exception(tenant, device_id=docker, process_path="/usr/bin/runc*")
    got = _ingest(tenant, docker, [_row("m-1", "/usr/bin/runc"), _row("m-2", "/tmp/.x/evil")])
    runc, evil = _by_alert(got, "m-1"), _by_alert(got, "m-2")
    # stored, already closed, with the exception named; the unknown process still reaches an analyst
    assert (runc.status, runc.summary["suppressed_by"], runc.summary["suppressed_name"]) == (
        "false_positive",
        str(rule),
        "runc do Docker",
    )
    assert runc.resolution == "Suprimida pela exceção «runc do Docker» (falso positivo conhecido)"
    assert runc.closed_at is not None
    assert evil.status == "new" and "suppressed_by" not in evil.summary
    # another device is not covered by a device exception
    other_rows = _ingest(tenant, other, [_row("m-3", "/usr/bin/runc")])
    assert _by_alert(other_rows, "m-3").status == "new"
    with session_scope() as db:
        row = db.get(DetectionException, rule)
        assert row.hits == 1 and row.last_hit_at is not None


def test_group_and_tenant_scopes_file_paths_and_what_never_applies():
    tenant = make_tenant()
    in_group = _device(tenant, "docker-02", group="docker")
    outside = _device(tenant, "db-01", group="databases")
    syslog = "PROD-SH/Base64Exec-A"
    _exception(tenant, group_name="docker", process_path="/usr/bin/runc")
    _exception(tenant, name="log de texto", policy_id=syslog, file_path="/var/log/*")
    expired = _exception(
        tenant, name="vencida", policy_id="PROD-Old", process_path="/x", expires_at=utc_now() - timedelta(days=1)
    )
    removed = _exception(tenant, name="removida", policy_id="PROD-Gone", process_path="/y")
    with session_scope() as db:
        db.get(DetectionException, removed).removed_at = utc_now()
    got = _ingest(
        tenant,
        in_group,
        [
            _row("g-1", "/usr/bin/runc"),
            _row("g-2", "/usr/bin/cat", name="SH/Base64Exec-A", target_path="/var/log/syslog"),
            _row("g-3", "/usr/bin/cat", name="SH/Base64Exec-A", target_path="/tmp/dropper.sh"),
            _row("g-4", "/x", name="Old"),
            _row("g-5", "/y", name="Gone"),
        ],
    )
    status = {k: _by_alert(got, k).status for k in ("g-1", "g-2", "g-3", "g-4", "g-5")}
    assert status == {"g-1": "false_positive", "g-2": "false_positive", "g-3": "new", "g-4": "new", "g-5": "new"}
    # the group exception does not reach a device of another group; the tenant-wide file exception does
    got = _ingest(
        tenant,
        outside,
        [_row("o-1", "/usr/bin/runc"), _row("o-2", "/bin/sh", name="SH/Base64Exec-A", target_path="/var/log/auth.log")],
    )
    assert (_by_alert(got, "o-1").status, _by_alert(got, "o-2").status) == ("new", "false_positive")
    with session_scope() as db:
        assert db.get(DetectionException, expired).hits == 0


def test_the_agents_self_protection_alerts_are_never_matched():
    assert dx.match([dx.Rule(uuid.uuid4(), "x", "SENSOR-STOPPING", None, None)], "SENSOR-STOPPING", {}) is None
    assert dx.protected_rule("sensor-tamper-file")


def test_path_patterns():
    assert dx.valid_path_pattern("/usr/bin/runc") and dx.valid_path_pattern("/var/log/*")
    assert (
        not dx.valid_path_pattern("/var/*/log") and not dx.valid_path_pattern("/a?b") and not dx.valid_path_pattern("")
    )
    assert dx.path_matches("/var/log/*", "/var/log/syslog") and not dx.path_matches("/var/log/*", "/var/lib/x")
    assert dx.path_matches(None, "") and not dx.path_matches("/usr/bin/runc", "")


def test_api_create_list_remove_with_the_guard_rails(api):
    tenant = make_tenant()
    device = _device(tenant, "docker-03")
    admin = auth(login(api, make_user(tenant, "admin")[1]))
    analyst = auth(login(api, make_user(tenant, "analyst")[1]))
    future = (utc_now() + timedelta(days=90)).isoformat()
    body = {
        "name": "runc do Docker",
        "reason": "Montagem por descritor do runc em host Docker",
        "policy_id": RUNC_MOUNT,
        "process_path": "/usr/bin/runc",
        "device_id": str(device),
        "expires_at": future,
    }
    assert api.post("/api/detection-exceptions", json=body, headers=analyst).status_code == 403
    r = api.post("/api/detection-exceptions", json=body, headers=admin)
    assert r.status_code == 201, r.text
    created = r.json()
    assert (created["scope"], created["hostname"], created["state"]) == ("device", "docker-03", "active")
    refused = {
        "protected_rule": {**body, "policy_id": "SENSOR-STOPPING"},
        "too_broad": {**body, "process_path": None, "device_id": None},
    }
    for code, bad in refused.items():
        r = api.post("/api/detection-exceptions", json=bad, headers=admin)
        assert (r.status_code, r.json()["error"]["code"]) == (400, code), code
    for bad in (
        {**body, "expires_at": (utc_now() + timedelta(days=400)).isoformat()},
        {**body, "process_path": "/usr/*/runc"},
        {**body, "group_name": "docker"},
        {**body, "reason": "curto"},
    ):
        assert api.post("/api/detection-exceptions", json=bad, headers=admin).status_code in (400, 422)
    listed = api.get("/api/detection-exceptions", headers=analyst).json()["items"]
    assert [i["id"] for i in listed] == [created["id"]]
    assert api.delete(f"/api/detection-exceptions/{created['id']}", headers=analyst).status_code == 403
    r = api.delete(f"/api/detection-exceptions/{created['id']}", headers=admin)
    assert r.status_code == 200 and r.json()["state"] == "removed"
    assert api.get("/api/detection-exceptions", headers=analyst).json()["items"] == []
    gone = api.get("/api/detection-exceptions?include_removed=true", headers=analyst).json()["items"]
    assert [i["state"] for i in gone] == ["removed"]
    with session_scope() as db:
        actions = (
            db.execute(select(AuditEvent.action).where(AuditEvent.target_id == created["id"]).order_by(AuditEvent.id))
            .scalars()
            .all()
        )
        assert actions == ["detection_exception.create", "detection_exception.remove"]
    # another organisation sees none of it
    stranger = auth(login(api, make_user(make_tenant(), "admin")[1]))
    assert api.get("/api/detection-exceptions?include_removed=true", headers=stranger).json()["items"] == []
    assert api.delete(f"/api/detection-exceptions/{created['id']}", headers=stranger).status_code == 404
