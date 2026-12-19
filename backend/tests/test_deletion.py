"""Logical delete of detections, cases and devices (openedr/deletion.py, docs/features/exclusao.md).

Hostile cases first: only an administrator deletes or restores, always with a reason, and at once (no second
administrator, even in the tenant's two-administrator mode); a deleted item is absent from every read (404 like an
unknown id); a deleted detection leaves its case and takes the case with it when it was the last one; the ingest
neither resurrects nor feeds a deleted alert; a deleted device is revoked, keeps its tamper token only inside the
window, and everything goes for good after the retention."""

import ast
import re
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from openedr import alerts as alert_rules
from openedr import deletion, mfa
from openedr.db import session_scope
from openedr.models import (
    INCLUDE_DELETED,
    Alert,
    AuditEvent,
    Device,
    DeviceSession,
    InvestigationCase,
    PolicySettings,
    User,
)
from openedr.timeutil import iso, utc_now
from tests import agent_rows
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

REASON = "teste de exclusão (chamado 42)"
SECRET = b"0123456789abcdef0123"


def _org(api, gw, *, roles=("admin", "admin2", "viewer", "analyst", "responder")):
    tenant = make_tenant()
    users = {}
    for name in roles:
        role = "admin" if name.startswith("admin") else name
        uid, username = make_user(tenant, role)
        users[name] = {"id": uid, "h": auth(login(api, username))}
    return {"tenant": tenant, "u": users, "token": make_enrollment_token(tenant)}


def _detection(api, gw, org, host="srv-del", seq=1, batch_id=1, device=None):
    device = device or enroll(gw, org["token"], hostname=host)
    body, headers = feed_request(
        device, [agent_rows.detection(f"{host}-{seq}", seq, "critical", ppid=str(100 + seq))], batch_id=batch_id
    )
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text
    return device


def _alerts(api, org, who="admin", **params):
    r = api.get("/api/alerts", headers=org["u"][who]["h"], params=params)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _audit(tenant, action):
    with session_scope() as db:
        return [
            a.detail
            for a in db.execute(
                select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == action)
            ).scalars()
        ]


def _two_admins(tenant, on=True):
    with session_scope() as db:
        row = db.get(PolicySettings, tenant)
        if row is None:
            db.add(PolicySettings(tenant_id=tenant, require_second_approval=on))
        else:
            row.require_second_approval = on


def _age(model, target_id, days):
    """Move a deletion ``days`` into the past."""
    with session_scope() as db:
        db.execute(
            update(model)
            .where(model.id == uuid.UUID(str(target_id)))
            .values(deleted_at=utc_now() - timedelta(days=days))
            .execution_options(**INCLUDE_DELETED)
        )


# ------------------------------------------------------------------------------ who and why


def test_only_an_admin_deletes_or_restores_and_always_with_a_reason(api, gw):
    org = _org(api, gw)
    device = _detection(api, gw, org)
    alert = _alerts(api, org, device_id=device["device_id"])[0]["id"]
    for who in ("viewer", "analyst", "responder"):
        h = org["u"][who]["h"]
        for path in (f"/api/alerts/{alert}/delete", f"/api/devices/{device['device_id']}/delete"):
            assert api.post(path, headers=h, json={"reason": REASON}).status_code == 403, (who, path)
        assert api.post(f"/api/alerts/{alert}/restore", headers=h, json={"reason": REASON}).status_code == 403
        assert api.get("/api/deleted", headers=h).status_code == 403
        assert api.get("/api/deletion-settings", headers=h).status_code == 403
    admin = org["u"]["admin"]["h"]
    for body in ({}, {"reason": ""}, {"reason": "abc"}, {"reason": "x" * 501}, {"reason": "ok\x00ok!"}):
        assert api.post(f"/api/alerts/{alert}/delete", headers=admin, json=body).status_code == 400, body
    assert api.post(f"/api/alerts/{uuid.uuid4()}/delete", headers=admin, json={"reason": REASON}).status_code == 404
    # another tenant's detection is not found either
    other = _org(api, gw, roles=("admin",))
    r = api.post(f"/api/alerts/{alert}/delete", headers=other["u"]["admin"]["h"], json={"reason": REASON})
    assert (r.status_code, r.json()["error"]["code"]) == (404, "not_found")
    assert _alerts(api, org, device_id=device["device_id"])  # nothing happened


# ------------------------------------------------------------------------------ detections


def test_deleted_detection_is_hidden_everywhere_and_restore_brings_it_back(api, gw):
    org = _org(api, gw, roles=("admin", "analyst"))
    admin, analyst = org["u"]["admin"]["h"], org["u"]["analyst"]["h"]
    device = _detection(api, gw, org)
    did = device["device_id"]
    alert = _alerts(api, org, device_id=did)[0]
    sa = api.post("/api/service-accounts", headers=admin, json={"name": "SIEM", "scopes": ["alerts:read"]}).json()
    window = {"from": iso(utc_now() - timedelta(hours=1)), "to": iso(utc_now() + timedelta(minutes=5))}

    def counts():
        facets = api.get("/api/alerts/facets", headers=analyst, params={"device_id": did}).json()
        dash = api.get("/api/dashboard", headers=analyst).json()["alerts"]
        stats = api.get("/api/alerts/stats", headers=analyst).json()
        siem = api.get("/api/integrations/v1/alerts", headers=auth(sa["token"]), params=window).json()["items"]
        dev = api.get(f"/api/devices/{did}", headers=analyst).json()
        return (
            facets["total"],
            dash["open_total"],
            dash["critical_unassigned"],
            stats["open_total"],
            len(siem),
            dev["open_alerts"]["count"],
        )

    assert counts() == (1, 1, 1, 1, 1, 1)
    r = api.post(f"/api/alerts/{alert['id']}/delete", headers=admin, json={"reason": REASON})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "deleted" and r.json()["purge_at"]
    r = api.get(f"/api/alerts/{alert['id']}", headers=analyst)
    assert (r.status_code, r.json()["error"]["code"]) == (404, "not_found")
    assert _alerts(api, org, "analyst", device_id=did) == []
    assert counts() == (0, 0, 0, 0, 0, 0)
    assert api.get(f"/api/alerts/{alert['id']}/incident-story", headers=analyst).status_code == 404
    # deleting twice: it is not found any more
    assert api.post(f"/api/alerts/{alert['id']}/delete", headers=admin, json={"reason": REASON}).status_code == 404

    trash = api.get("/api/deleted", headers=admin, params={"kind": "alert"}).json()
    assert trash["total"] == 1 and trash["retention_days"] == 90
    item = trash["items"][0]
    assert (item["id"], item["label"], item["reason"], item["hostname"]) == (
        alert["id"],
        alert["title"],
        REASON,
        "srv-del",
    )
    assert item["deleted_by"] == str(org["u"]["admin"]["id"]) and item["deleted_by_name"]
    deleted_at = datetime.fromisoformat(item["deleted_at"])
    assert datetime.fromisoformat(item["purge_at"]) - deleted_at == timedelta(days=90)

    r = api.post(f"/api/alerts/{alert['id']}/restore", headers=admin, json={"reason": "excluída por engano"})
    assert r.status_code == 200 and r.json()["state"] == "restored"
    assert api.get(f"/api/alerts/{alert['id']}", headers=analyst).status_code == 200
    assert counts() == (1, 1, 1, 1, 1, 1)
    assert api.post(f"/api/alerts/{alert['id']}/restore", headers=admin, json={"reason": REASON}).status_code == 404
    [deleted] = _audit(org["tenant"], "alert.delete")
    assert deleted["reason"] == REASON and deleted["previous"]["status"] == "new"
    assert deleted["previous"]["severity"] == "critical"
    [restored] = _audit(org["tenant"], "alert.restore")
    assert restored["reason"] == "excluída por engano" and restored["previous"]["delete_reason"] == REASON


def test_the_session_hides_deleted_rows_in_every_shape_of_query():
    tenant = make_tenant()
    with session_scope() as db:
        device = Device(tenant_id=tenant, hostname="orm-1")
        db.add(device)
        db.flush()
        case = InvestigationCase(tenant_id=tenant, title="caso")
        db.add(case)
        db.flush()
        live, gone = (
            Alert(
                tenant_id=tenant,
                device_id=device.id,
                case_id=case.id,
                source="detection",
                external_id=f"orm-{n}",
                group_key="g",
                severity="high",
                severity_rank=4,
                title=f"alerta {n}",
                event_id=str(n),
                observed_at=utc_now(),
            )
            for n in (1, 2)
        )
        db.add_all([live, gone])
        db.flush()
        gone.deleted_at = utc_now()
        live_id, gone_id, device_id, case_id = live.id, gone.id, device.id, case.id
    with session_scope() as db:
        mine = Alert.tenant_id == tenant
        assert db.execute(select(Alert.id).where(mine)).scalars().all() == [live_id]
        assert db.scalar(select(func.count()).select_from(Alert).where(mine)) == 1
        assert db.scalar(select(func.count()).select_from(select(Alert.id).where(mine).subquery())) == 1
        joined = select(Device.hostname, func.count(Alert.id)).join(Alert, Alert.device_id == Device.id)
        assert db.execute(joined.where(Device.id == device_id).group_by(Device.hostname)).one()[1] == 1
        inside = select(Device.id).where(Device.id.in_(select(Alert.device_id).where(Alert.id == gone_id)))
        assert db.execute(inside).first() is None
        assert db.get(Alert, gone_id) is None and db.get(Alert, live_id) is not None
        every = select(Alert.id).where(mine).execution_options(**INCLUDE_DELETED)
        assert set(db.execute(every).scalars()) == {live_id, gone_id}
        db.get(InvestigationCase, case_id).deleted_at = utc_now()
    with session_scope() as db:
        assert db.get(InvestigationCase, case_id) is None
        outer = select(Alert.id, InvestigationCase.id).outerjoin(
            InvestigationCase, InvestigationCase.id == Alert.case_id
        )
        assert db.execute(outer.where(Alert.id == live_id)).one() == (live_id, None)
        assert deletion.deleted_case_ids(db, [case_id, None]) == {case_id}


OPENEDR = Path(__file__).resolve().parents[1] / "openedr"
RAW_TABLE = re.compile(r"\b(from|join|update)\s+(alert|investigation_case)\b", re.IGNORECASE)


def test_queries_the_session_cannot_filter_filter_deleted_rows_themselves():
    """The session's criteria (openedr.models) cover ORM statements only: raw SQL naming ``alert`` or
    ``investigation_case`` and Core ``exists()`` over ``Alert`` must say ``deleted_at`` themselves."""
    offenders = []
    for path in OPENEDR.rglob("*.py"):
        source = path.read_text()
        for node in ast.walk(ast.parse(source)):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and RAW_TABLE.search(node.value)
                and "deleted_at" not in node.value
                and ("SELECT" in node.value.upper() or "UPDATE" in node.value.upper())
            ):
                offenders.append(f"{path.name}:{node.lineno} raw SQL")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "where"
                and isinstance(node.func.value, ast.Call)
                and getattr(node.func.value.func, "id", None) == "exists"
            ):
                segment = ast.get_source_segment(source, node) or ""
                if re.search(r"\b(Alert|InvestigationCase)\.", segment) and "deleted_at" not in segment:
                    offenders.append(f"{path.name}:{node.lineno} exists()")
    assert offenders == []


# ------------------------------------------------------------------------------ ingest


def test_ingest_neither_resurrects_nor_hides(api, gw):
    org = _org(api, gw, roles=("admin",))
    admin = org["u"]["admin"]["h"]
    device = _detection(api, gw, org, host="srv-ing")
    did = device["device_id"]
    [first] = _alerts(api, org, device_id=did)
    assert api.post(f"/api/alerts/{first['id']}/delete", headers=admin, json={"reason": REASON}).status_code == 200
    # the same agent alert again, in another batch: deduplicated, and it stays deleted
    _detection(api, gw, org, host="srv-ing", seq=1, batch_id=2, device=device)
    assert _alerts(api, org, device_id=did) == []
    with session_scope() as db:
        rows = db.execute(
            select(Alert.id, Alert.deleted_at)
            .where(Alert.device_id == uuid.UUID(did))
            .execution_options(**INCLUDE_DELETED)
        ).all()
    assert [(str(i), d is not None) for i, d in rows] == [(first["id"], True)]
    # a new occurrence of the same detection: a new, visible alert in the same group
    _detection(api, gw, org, host="srv-ing", seq=2, batch_id=3, device=device)
    [second] = _alerts(api, org, device_id=did)
    assert second["id"] != first["id"] and second["group_key"] == first["group_key"]


def test_an_upserted_window_gives_a_new_tamper_its_own_alert_after_a_delete(api, gw):
    org = _org(api, gw, roles=("admin",))
    device = enroll(gw, org["token"], hostname="srv-tamper")
    did = uuid.UUID(device["device_id"])

    def tamper(event_id: str) -> dict:
        now = utc_now()
        return {
            "tenant_id": org["tenant"],
            "device_id": did,
            "source": "detection",
            "external_id": "SENSOR-TAMPER-INTEGRITY:v1:20261126",
            "group_key": "SENSOR-TAMPER-INTEGRITY",
            "severity": "high",
            "severity_rank": 4,
            "title": "Integridade do agente",
            "policy_id": "SENSOR-TAMPER-INTEGRITY",
            "mitre": [],
            "summary": {},
            "raw": {},
            "event_id": event_id,
            "observed_at": now,
            "first_seen": now,
            "last_seen": now,
        }

    with session_scope() as db:
        assert alert_rules._upsert_tamper(db, [tamper("e1")]) == 1
    [alert] = _alerts(api, org, device_id=str(did))
    r = api.post(f"/api/alerts/{alert['id']}/delete", headers=org["u"]["admin"]["h"], json={"reason": REASON})
    assert r.status_code == 200
    with session_scope() as db:
        assert alert_rules._upsert_tamper(db, [tamper("e1")]) == 0  # redelivered: stays deleted
    assert _alerts(api, org, device_id=str(did)) == []
    with session_scope() as db:
        assert alert_rules._upsert_tamper(db, [tamper("e2")]) == 1  # a new tamper: its own visible alert
    [fresh] = _alerts(api, org, device_id=str(did))
    assert fresh["id"] != alert["id"] and fresh["external_id"].startswith("SENSOR-TAMPER-INTEGRITY:v1:20261126~")
    with session_scope() as db:
        assert alert_rules._upsert_tamper(db, [tamper("e3")]) == 0  # the next one updates that new alert
    assert _alerts(api, org, device_id=str(did))[0]["summary"]["occurrences"] == "2"


# ------------------------------------------------------------------------------ one administrator


def test_a_deletion_never_waits_for_a_second_administrator(api, gw):
    """Product owner, 27/11/2026: one administrator deletes, even with the tenant's two-administrator mode on (that
    mode is about policy publication); there is no request queue any more."""
    org = _org(api, gw, roles=("admin",))
    admin = org["u"]["admin"]["h"]
    _two_admins(org["tenant"])
    device = _detection(api, gw, org, host="srv-now")
    alert = _alerts(api, org, device_id=device["device_id"])[0]["id"]
    assert api.get("/api/deletion-settings", headers=admin).json() == {"retention_days": 90}
    r = api.post(f"/api/alerts/{alert}/delete", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["state"] == "deleted"
    assert api.get(f"/api/alerts/{alert}", headers=admin).status_code == 404
    [deleted] = _audit(org["tenant"], "alert.delete")
    assert "approved_by" not in deleted and "request_id" not in deleted
    assert api.get("/api/deletion-requests", headers=admin).status_code == 404


# ------------------------------------------------------------------------------ cases


def _case_with(api, org, title, *alerts):
    analyst = org["u"]["analyst"]["h"]
    case = api.post("/api/cases", headers=analyst, json={"title": title, "alert_id": alerts[0]}).json()
    for a in alerts[1:]:
        r = api.post(f"/api/cases/{case['id']}/alerts", headers=analyst, json={"alert_ids": [a]})
        assert r.status_code == 200, r.text
    return case


def _timeline(api, org, case_id):
    events = api.get(f"/api/cases/{case_id}", headers=org["u"]["analyst"]["h"]).json()["events"]
    return [(e["kind"], e["detail"].get("via")) for e in events if e["kind"] in ("linked_alert", "unlinked_alert")]


def test_deleting_a_case_frees_its_detections_and_restoring_it_takes_back_the_free_ones(api, gw):
    org = _org(api, gw, roles=("admin", "analyst"))
    admin, analyst = org["u"]["admin"]["h"], org["u"]["analyst"]["h"]
    device = _detection(api, gw, org, host="srv-case")
    _detection(api, gw, org, host="srv-case", seq=2, batch_id=2, device=device)
    first, second = [a["id"] for a in _alerts(api, org, device_id=device["device_id"])]
    case = _case_with(api, org, "Caso a excluir", first, second)
    assert api.post(f"/api/cases/{case['id']}/delete", headers=analyst, json={"reason": REASON}).status_code == 403
    r = api.post(f"/api/cases/{case['id']}/delete", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["state"] == "deleted"
    assert api.get(f"/api/cases/{case['id']}", headers=analyst).status_code == 404
    assert case["id"] not in [c["id"] for c in api.get("/api/cases?status=all", headers=analyst).json()["items"]]
    assert api.get("/api/dashboard", headers=analyst).json()["operations"]["open_cases"] == 0
    assert api.post(f"/api/cases/{case['id']}/notes", headers=analyst, json={"body": "x"}).status_code == 404
    # its detections are back in the queue, without a case, and still alive
    for a in (first, second):
        view = api.get(f"/api/alerts/{a}", headers=analyst).json()
        assert view["case_id"] is None, view
    assert _audit(org["tenant"], "case.delete")[0]["alerts_freed"] == 2
    # one joins another case meanwhile: it stays there
    other = api.post("/api/cases", headers=analyst, json={"title": "Outro caso", "alert_id": second})
    assert other.status_code == 201, other.text
    r = api.post(f"/api/cases/{case['id']}/restore", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["alerts_linked"] == 1
    assert api.get(f"/api/alerts/{first}", headers=analyst).json()["case_id"] == case["id"]
    assert api.get(f"/api/alerts/{second}", headers=analyst).json()["case_id"] == other.json()["id"]
    assert ("linked_alert", "case_restored") in _timeline(api, org, case["id"])
    assert _audit(org["tenant"], "case.restore")[0]["reason"] == REASON


def test_a_deleted_detection_leaves_its_case_and_the_last_one_takes_the_case_with_it(api, gw):
    org = _org(api, gw, roles=("admin", "analyst"))
    admin, analyst = org["u"]["admin"]["h"], org["u"]["analyst"]["h"]
    device = _detection(api, gw, org, host="srv-last")
    _detection(api, gw, org, host="srv-last", seq=2, batch_id=2, device=device)
    first, second = [a["id"] for a in _alerts(api, org, device_id=device["device_id"])]
    case = _case_with(api, org, "Caso de duas", first, second)

    # not the last one: the case stays, one detection fewer, and its timeline says why
    r = api.post(f"/api/alerts/{first}/delete", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["case_deleted"] is False
    body = api.get(f"/api/cases/{case['id']}", headers=analyst).json()
    assert body["alert_total"] == 1
    assert ("unlinked_alert", "alert_deleted") in _timeline(api, org, case["id"])

    # the last one: the case is deleted with it (automatic, audited as such)
    r = api.post(f"/api/alerts/{second}/delete", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["case_deleted"] is True
    assert api.get(f"/api/cases/{case['id']}", headers=analyst).status_code == 404
    [auto] = [d for d in _audit(org["tenant"], "case.delete") if d.get("auto")]
    assert auto["alert_id"] == second and REASON in auto["reason"]

    # restoring that detection brings the case back, linked; the other one comes back to it on its own restore
    r = api.post(f"/api/alerts/{second}/restore", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["case_restored"] == case["id"]
    assert api.get(f"/api/alerts/{second}", headers=analyst).json()["case_id"] == case["id"]
    assert api.get(f"/api/cases/{case['id']}", headers=analyst).json()["alert_total"] == 1
    r = api.post(f"/api/alerts/{first}/restore", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and r.json()["case_id"] == case["id"]
    assert api.get(f"/api/cases/{case['id']}", headers=analyst).json()["alert_total"] == 2

    # a case an administrator deleted on purpose is not brought back by a detection's restore
    assert api.post(f"/api/alerts/{first}/delete", headers=admin, json={"reason": REASON}).status_code == 200
    assert api.post(f"/api/cases/{case['id']}/delete", headers=admin, json={"reason": REASON}).status_code == 200
    r = api.post(f"/api/alerts/{first}/restore", headers=admin, json={"reason": REASON})
    assert r.status_code == 200 and "case_restored" not in r.json() and "case_id" not in r.json()
    assert api.get(f"/api/alerts/{first}", headers=analyst).json()["case_id"] is None
    assert api.get(f"/api/cases/{case['id']}", headers=analyst).status_code == 404


# ------------------------------------------------------------------------------ devices


def test_deleting_a_device_revokes_it_and_keeps_its_detections_in_the_queue(api, gw):
    org = _org(api, gw, roles=("admin", "analyst"))
    admin, analyst = org["u"]["admin"]["h"], org["u"]["analyst"]["h"]
    device = _detection(api, gw, org, host="srv-dev")
    did = device["device_id"]
    alert = _alerts(api, org, device_id=did)[0]["id"]
    r = api.post(f"/api/devices/{did}/delete", headers=admin, json={"reason": REASON})
    assert r.status_code == 200, r.text
    assert r.json()["revoked"] is True
    with session_scope() as db:
        row = db.get(Device, uuid.UUID(did))
        assert (row.state, row.deleted_at is not None) == ("revoked", True)
        sessions = db.execute(select(DeviceSession.revoked_at).where(DeviceSession.device_id == row.id)).scalars()
        assert all(s is not None for s in sessions)
    body, headers = feed_request(device, [agent_rows.detection("srv-dev-9", 9)], batch_id=9)
    r = gw.post(f"/devices/{did}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code in (401, 410), r.text  # the agent stops
    for path in (f"/api/devices/{did}", f"/api/devices/{did}/users", f"/api/devices/{did}/effective-policies"):
        assert api.get(path, headers=analyst).status_code == 404, path
    listed = api.get("/api/devices", headers=analyst, params={"q": "srv-dev"}).json()
    assert listed["total"] == 0 and listed["items"] == []
    assert api.get("/api/devices/facets", headers=analyst, params={"q": "srv-dev"}).json()["total"] == 0
    assert api.get("/api/dashboard", headers=analyst).json()["devices"]["total"] == 0
    r = api.post("/api/live-discover/targets/preview", headers=analyst, json={"target": {"device_ids": [did]}})
    assert (r.status_code, r.json()["error"]["code"]) == (404, "not_found")
    # its detection stays in the queue, with the hostname and the deleted flag
    [item] = _alerts(api, org, "analyst", q="srv-dev")
    assert (item["id"], item["hostname"], item["device_deleted"]) == (alert, "srv-dev", True)
    assert api.get(f"/api/alerts/{alert}", headers=analyst).json()["device_deleted"] is True
    # its story still reads the device (409: this test row names no process guid, not 404 for the device)
    r = api.get(f"/api/alerts/{alert}/incident-story", headers=analyst)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "no_process_guid")
    assert {d["value"] for d in api.get("/api/alerts/facets", headers=analyst).json()["facets"]["device"]} == {did}
    [revoked] = _audit(org["tenant"], "device.revoked")
    assert revoked == {"via": "delete", "previous_state": "active"}
    [deleted] = _audit(org["tenant"], "device.delete")
    assert deleted["revoked"] is True and deleted["previous"]["state"] == "active"
    trash = api.get("/api/deleted", headers=admin, params={"kind": "device"}).json()["items"]
    assert trash[0]["label"] == "srv-dev" and trash[0]["maintenance_token_available"] is True

    # restore clears the deletion only: still revoked (a new enrollment is needed)
    assert api.post(f"/api/devices/{did}/restore", headers=admin, json={"reason": REASON}).status_code == 200
    view = api.get(f"/api/devices/{did}", headers=analyst).json()
    assert view["state"] == "revoked"
    assert _alerts(api, org, "analyst", q="srv-dev")[0]["device_deleted"] is False


def test_a_deleted_device_can_never_be_active_or_blocked():
    tenant = make_tenant()
    with session_scope() as db:
        device = Device(tenant_id=tenant, hostname="chk-1", state="revoked", deleted_at=utc_now())
        db.add(device)
        db.flush()
        device_id = device.id
    with pytest.raises(IntegrityError), session_scope() as db:
        db.execute(update(Device).where(Device.id == device_id).values(state="active"))


def _with_totp(user_id):
    with session_scope() as db:
        user = db.get(User, user_id)
        user.mfa_secret_enc = mfa.seal(SECRET, user_id)
        user.mfa_enabled_at = utc_now()
        user.mfa_last_step = None


def _token(api, h, did, step=0):
    body = {
        "reason": "remover o agente do host excluído",
        "validity_hours": 1,
        "mfa_code": mfa.totp(SECRET, mfa.current_step() + step),
    }
    return api.post(f"/api/devices/{did}/maintenance-tokens", headers=h, json=body)


def test_a_deleted_device_keeps_its_tamper_token_only_inside_the_window(api, gw):
    org = _org(api, gw, roles=("admin",))
    _with_totp(org["u"]["admin"]["id"])
    h = org["u"]["admin"]["h"]
    deleted = enroll(gw, org["token"], hostname="srv-tok")["device_id"]
    revoked = enroll(gw, org["token"], hostname="srv-rev")["device_id"]
    assert api.post(f"/api/devices/{revoked}/revoke", headers=h).status_code == 200
    r = _token(api, h, revoked, -1)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "invalid_state")  # as before: revoked, not deleted
    assert api.post(f"/api/devices/{deleted}/delete", headers=h, json={"reason": REASON}).status_code == 200
    r = _token(api, h, deleted, 0)
    assert r.status_code == 201, r.text
    assert r.json()["device_hostname"] == "srv-tok"
    assert api.get(f"/api/devices/{deleted}/maintenance-tokens", headers=h).json()["items"][0]["id"] == r.json()["id"]
    [issued] = _audit(org["tenant"], "device.maintenance_token.issue")
    assert issued["device_deleted"] is True and issued["device_state"] == "revoked"
    _age(Device, deleted, 91)
    r = _token(api, h, deleted, 1)
    assert (r.status_code, r.json()["error"]["code"]) == (404, "not_found")
    assert api.get(f"/api/devices/{deleted}/maintenance-tokens", headers=h).status_code == 404


# ------------------------------------------------------------------------------ purge


def test_purge_after_the_retention_and_not_before(api, gw):
    org = _org(api, gw, roles=("admin", "analyst"))
    admin = org["u"]["admin"]["h"]
    keep_dev = _detection(api, gw, org, host="srv-keep")
    old_dev = _detection(api, gw, org, host="srv-old")
    old_alert = _alerts(api, org, device_id=keep_dev["device_id"])[0]["id"]
    _detection(api, gw, org, host="srv-keep", seq=2, batch_id=2, device=keep_dev)
    young_alert = next(a["id"] for a in _alerts(api, org, device_id=keep_dev["device_id"]) if a["id"] != old_alert)
    dev_alert = _alerts(api, org, device_id=old_dev["device_id"])[0]["id"]
    case = api.post(
        "/api/cases", headers=org["u"]["analyst"]["h"], json={"title": "Caso antigo", "alert_id": old_alert}
    ).json()
    for path in (
        f"/api/cases/{case['id']}/delete",  # first: deleting its last detection would take the case with it
        f"/api/alerts/{old_alert}/delete",
        f"/api/alerts/{young_alert}/delete",
        f"/api/devices/{old_dev['device_id']}/delete",
    ):
        assert api.post(path, headers=admin, json={"reason": REASON}).status_code == 200, path
    _age(Alert, young_alert, 89)
    deletion.purge_once()
    with session_scope() as db:
        still = set(
            db.execute(
                select(Alert.id).where(Alert.tenant_id == org["tenant"]).execution_options(**INCLUDE_DELETED)
            ).scalars()
        )
    assert {str(x) for x in still} >= {old_alert, young_alert, dev_alert}  # nothing is older than 90 days yet

    for model, target in ((Alert, old_alert), (InvestigationCase, case["id"]), (Device, old_dev["device_id"])):
        _age(model, target, 91)
    deletion.purge_once(utc_now())
    with session_scope() as db:
        alerts = set(
            db.execute(
                select(Alert.id).where(Alert.tenant_id == org["tenant"]).execution_options(**INCLUDE_DELETED)
            ).scalars()
        )
        assert {str(a) for a in alerts} == {young_alert}  # old one purged, the device's went with the device
        assert (
            db.execute(
                select(InvestigationCase.id)
                .where(InvestigationCase.id == uuid.UUID(case["id"]))
                .execution_options(**INCLUDE_DELETED)
            ).first()
            is None
        )
        assert db.execute(select(Device.id).where(Device.id == uuid.UUID(old_dev["device_id"]))).first() is None
    purged = {d["label"]: d for d in _audit(org["tenant"], "alert.purge") + _audit(org["tenant"], "case.purge")}
    assert {"Caso antigo"} <= set(purged) and purged["Caso antigo"]["reason"] == REASON
    [dev_purge] = _audit(org["tenant"], "device.purge")
    assert dev_purge["label"] == "srv-old" and dev_purge["alerts_removed"] == 1
    for path in (f"/api/alerts/{old_alert}/restore", f"/api/devices/{old_dev['device_id']}/restore"):
        r = api.post(path, headers=admin, json={"reason": REASON})
        assert (r.status_code, r.json()["error"]["code"]) == (404, "not_found"), path
    # past the window but not purged yet: not restorable either
    _age(Alert, young_alert, 95)
    r = api.post(f"/api/alerts/{young_alert}/restore", headers=admin, json={"reason": REASON})
    assert r.status_code == 404


# ------------------------------------------------------------------------------ bulk


def test_bulk_delete_is_the_one_by_one_delete_for_each_in_one_request(api, gw):
    """A page of the queue at once: admin only, with a reason, each one audited like a single delete; the last
    detection of a case still takes the case; an unknown or already deleted id is reported and the rest goes."""
    org = _org(api, gw, roles=("admin", "analyst"))
    admin, analyst = org["u"]["admin"]["h"], org["u"]["analyst"]["h"]
    device = _detection(api, gw, org, host="srv-bulk")
    _detection(api, gw, org, host="srv-bulk", seq=2, batch_id=2, device=device)
    _detection(api, gw, org, host="srv-bulk", seq=3, batch_id=3, device=device)
    first, second, third = [a["id"] for a in _alerts(api, org, device_id=device["device_id"])]
    case = _case_with(api, org, "Caso em lote", first, second)
    gone = str(uuid.uuid4())

    body = {"ids": [first, second, third, gone], "reason": REASON}
    assert api.post("/api/alerts/bulk-delete", headers=analyst, json=body).status_code == 403
    assert api.post("/api/alerts/bulk-delete", headers=admin, json={**body, "reason": "x"}).status_code == 400
    assert api.post("/api/alerts/bulk-delete", headers=admin, json={"ids": [], "reason": REASON}).status_code == 400
    too_many = {"ids": [str(uuid.uuid4()) for _ in range(101)], "reason": REASON}
    assert api.post("/api/alerts/bulk-delete", headers=admin, json=too_many).status_code == 400

    r = api.post("/api/alerts/bulk-delete", headers=admin, json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["deleted"] == 3 and sorted(out["ids"]) == sorted([first, second, third])
    assert out["not_found"] == [gone] and out["cases_deleted"] == 1 and out["purge_at"]
    assert _alerts(api, org, device_id=device["device_id"], status="") == []
    assert api.get(f"/api/cases/{case['id']}", headers=analyst).status_code == 404
    assert len([d for d in _audit(org["tenant"], "alert.delete") if d["reason"] == REASON]) == 3
    # a second run finds nothing left to delete
    again = api.post("/api/alerts/bulk-delete", headers=admin, json=body).json()
    assert again["deleted"] == 0 and len(again["not_found"]) == 4

    # devices: each live one is revoked, like the single delete
    other = enroll(gw, org["token"], hostname="srv-bulk-2")
    r = api.post(
        "/api/devices/bulk-delete",
        headers=admin,
        json={"ids": [device["device_id"], other["device_id"]], "reason": REASON},
    )
    assert r.status_code == 200 and r.json()["deleted"] == 2 and r.json()["revoked"] == 2
    assert api.get(f"/api/devices/{other['device_id']}", headers=analyst).status_code == 404
