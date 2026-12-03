"""Cases, their evidence, and the response queue on the real platform stores."""

from concurrent.futures import ThreadPoolExecutor

from openedr.actions import transition
from openedr.db import session_scope
from openedr.models import Action, ActionState
from tests import agent_rows
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user


def _detection(api, gw, tenant, headers, name="srv-fin", severity="critical"):
    device = enroll(gw, make_enrollment_token(tenant), hostname=name)
    body, feed_headers = feed_request(device, [agent_rows.detection(name, 1, severity, name=name)], batch_id=1)
    response = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=feed_headers)
    assert response.status_code == 202, response.text
    item = api.get("/api/alerts", params={"device_id": device["device_id"]}, headers=headers).json()["items"][0]
    return device["device_id"], item["id"]


def test_case_lifecycle_and_linked_response(api, gw):
    tenant = make_tenant()
    owner, analyst = make_user(tenant, "analyst")
    colleague, responder = make_user(tenant, "responder")
    headers, respond = auth(login(api, analyst)), auth(login(api, responder))
    device, alert = _detection(api, gw, tenant, headers)
    second_device, second_alert = _detection(api, gw, tenant, headers, "srv-db", "high")
    created = api.post("/api/cases", headers=headers, json={"title": "Investigação financeira", "alert_id": alert})
    assert created.status_code == 201, created.text
    case = created.json()
    path = f"/api/cases/{case['id']}"
    assert case["assignee_id"] == str(owner)
    assert api.get(f"/api/alerts/{alert}", headers=headers).json()["case_id"] == case["id"]
    assert api.put(f"{path}/assignee", headers=headers, json={"assignee_id": str(colleague)}).status_code == 200
    assert api.post(f"{path}/notes", headers=headers, json={"body": "   "}).status_code == 400
    assert api.post(f"{path}/notes", headers=headers, json={"body": "Verificação da equipe."}).status_code == 200

    action = {
        "app_id": "ISOLATION",
        "kind": "Isolation",
        "payload": {"enabled": True},
        "reason": "Preservar evidência",
        "case_id": case["id"],
    }
    assert api.post(f"/api/devices/{device}/actions", headers=headers, json=action).status_code == 403
    assert api.post(f"/api/devices/{second_device}/actions", headers=respond, json=action).status_code == 409
    posted = api.post(f"/api/devices/{device}/actions", headers=respond, json=action)
    assert posted.status_code == 201, posted.text
    assert posted.json()["case_id"] == case["id"]
    queued = api.get("/api/actions", headers=headers, params={"case_id": case["id"], "queue": "pending"}).json()
    assert [item["hostname"] for item in queued["items"]] == ["srv-fin"]
    result = api.get(path, headers=headers).json()
    assert result["alert_total"] == result["action_total"] == 1
    assert result["actions"][0]["id"] == posted.json()["id"]
    assert result["actions"][0]["state"] in ("requested", "queued")
    assert {e["kind"] for e in result["events"]} == {"created", "linked_alert", "assigned", "note", "linked_action"}
    assert api.post(f"{path}/alerts", headers=headers, json={"alert_id": alert}).status_code == 200
    assert sum(e["kind"] == "linked_alert" for e in api.get(path, headers=headers).json()["events"]) == 1
    assert (
        api.post(
            f"{path}/close", headers=headers, json={"classification": "confirmed", "resolution": "Validado"}
        ).status_code
        == 200
    )
    assert api.post(f"{path}/alerts", headers=headers, json={"alert_id": second_alert}).status_code == 409
    assert api.get(f"/api/alerts/{alert}", headers=headers).json()["status"] == "new"
    assert api.post(f"{path}/reopen", headers=headers).json()["status"] == "open"
    assert api.post(f"{path}/alerts", headers=headers, json={"alert_id": second_alert}).status_code == 200
    assert api.get("/api/dashboard", headers=headers).json()["operations"]["open_cases"] == 1
    with session_scope() as db:
        row = db.query(Action).filter(Action.id == posted.json()["id"]).one()
        if row.state == ActionState.REQUESTED.value:
            transition(db, row, ActionState.QUEUED, actor="user:approver")
        for state in (ActionState.DELIVERED, ActionState.ACCEPTED, ActionState.SUCCEEDED):
            transition(db, row, state, actor=f"device:{device}")
    confirmed = api.get("/api/actions", headers=headers, params={"case_id": case["id"], "queue": "confirmed"}).json()
    assert [item["id"] for item in confirmed["items"]] == [posted.json()["id"]]
    timeline = api.get(path, headers=headers).json()["events"]
    assert [e["detail"]["state"] for e in timeline if e["kind"] == "action_transition"][:3] == [
        "succeeded",
        "accepted",
        "delivered",
    ]


def test_cases_and_assignee_directory_are_tenant_scoped(api, gw):
    tenant, other = make_tenant(), make_tenant()
    own, name = make_user(tenant, "analyst", username="analista-interno")
    foreign, foreign_name = make_user(other, "analyst", username="analista-externo")
    _, viewer = make_user(tenant, "viewer")
    headers, outside, readonly = auth(login(api, name)), auth(login(api, foreign_name)), auth(login(api, viewer))
    _, alert = _detection(api, gw, other, outside)
    result = api.get("/api/triage/assignees", headers=headers, params={"q": "analista"}).json()
    assert result == {"items": [{"id": str(own), "name": name}], "next_offset": None}
    assert api.get("/api/triage/assignees", headers=readonly).status_code == 403
    assert api.get("/api/cases", headers=readonly).status_code == 403
    assert (
        api.post("/api/cases", headers=headers, json={"title": "Caso", "assignee_id": str(foreign)}).status_code == 400
    )
    assert api.post("/api/cases", headers=headers, json={"title": "Caso", "alert_id": alert}).status_code == 404
    assert api.get("/api/cases", headers=headers).json()["items"] == []
    created = api.post("/api/cases", headers=outside, json={"title": "Caso externo"}).json()
    assert api.get(f"/api/cases/{created['id']}", headers=headers).status_code == 404


def test_several_detections_are_linked_in_one_request_all_or_nothing(api, gw):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    headers = auth(login(api, name))
    alerts = [_detection(api, gw, tenant, headers, f"srv-{n}", "high")[1] for n in range(3)]
    elsewhere = make_tenant()
    _, outsider = make_user(elsewhere, "analyst")
    _, foreign = _detection(api, gw, elsewhere, auth(login(api, outsider)))  # another tenant's: invisible here
    case = api.post("/api/cases", headers=headers, json={"title": "Campanha"}).json()
    other = api.post("/api/cases", headers=headers, json={"title": "Outro", "alert_id": alerts[2]}).json()
    path = f"/api/cases/{case['id']}/alerts"

    assert api.post(path, headers=headers, json={}).status_code == 400
    assert api.post(path, headers=headers, json={"alert_id": alerts[0], "alert_ids": alerts[:2]}).status_code == 400
    assert api.post(path, headers=headers, json={"alert_ids": []}).status_code == 400
    # One that belongs to another case, or that does not exist for this tenant, refuses them all.
    taken = api.post(path, headers=headers, json={"alert_ids": alerts})
    assert taken.status_code == 409 and taken.json()["error"]["code"] == "alert_already_linked"
    assert api.post(path, headers=headers, json={"alert_ids": [alerts[0], foreign]}).status_code == 404
    assert api.get(f"/api/alerts/{alerts[0]}", headers=headers).json()["case_id"] is None

    linked = api.post(path, headers=headers, json={"alert_ids": [alerts[1], alerts[0], alerts[1]]})
    assert linked.status_code == 200, linked.text
    assert linked.json()["id"] == case["id"]
    assert api.get(f"/api/cases/{case['id']}", headers=headers).json()["alert_total"] == 2
    assert {api.get(f"/api/alerts/{a}", headers=headers).json()["case_id"] for a in alerts[:2]} == {case["id"]}
    assert api.get(f"/api/alerts/{alerts[2]}", headers=headers).json()["case_id"] == other["id"]
    # Linking again is a no-op: no second event per detection.
    assert api.post(path, headers=headers, json={"alert_ids": alerts[:2]}).status_code == 200
    events = api.get(f"/api/cases/{case['id']}", headers=headers).json()["events"]
    assert sum(e["kind"] == "linked_alert" for e in events) == 2


def test_a_detection_is_unlinked_from_an_open_case_and_can_be_linked_again(api, gw):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    _, viewer = make_user(tenant, "viewer")
    headers = auth(login(api, name))
    _, alert = _detection(api, gw, tenant, headers)
    _, loose = _detection(api, gw, tenant, headers, "srv-solto", "low")
    case = api.post("/api/cases", headers=headers, json={"title": "Engano", "alert_id": alert}).json()
    path = f"/api/cases/{case['id']}"

    assert api.delete(f"{path}/alerts/{alert}", headers=auth(login(api, viewer))).status_code == 403
    not_linked = api.delete(f"{path}/alerts/{loose}", headers=headers)
    assert not_linked.status_code == 409 and not_linked.json()["error"]["code"] == "alert_not_linked"
    closed = {"classification": "inconclusive", "resolution": "Encerrado para o teste"}
    assert api.post(f"{path}/close", headers=headers, json=closed).status_code == 200
    assert api.delete(f"{path}/alerts/{alert}", headers=headers).status_code == 409  # closed: reopen first
    assert api.post(f"{path}/reopen", headers=headers).status_code == 200

    removed = api.delete(f"{path}/alerts/{alert}", headers=headers)
    assert removed.status_code == 200, removed.text
    detection = api.get(f"/api/alerts/{alert}", headers=headers).json()
    assert detection["case_id"] is None and detection["status"] == "new"
    detail = api.get(path, headers=headers).json()
    assert detail["alert_total"] == 0
    assert [e["kind"] for e in detail["events"] if e["kind"].endswith("linked_alert")].count("unlinked_alert") == 1
    assert api.delete(f"{path}/alerts/{alert}", headers=headers).status_code == 409  # already out
    assert api.post(f"{path}/alerts", headers=headers, json={"alert_id": alert}).status_code == 200


def test_concurrent_creates_do_not_link_a_detection_twice(api, gw):
    tenant = make_tenant()
    _, name = make_user(tenant, "analyst")
    headers = auth(login(api, name))
    _, alert = _detection(api, gw, tenant, headers)
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [
            pool.submit(api.post, "/api/cases", headers=headers, json={"title": f"Caso {n}", "alert_id": alert})
            for n in (1, 2)
        ]
        assert sorted(r.result(timeout=15).status_code for r in requests) == [201, 409]
    assert len(api.get("/api/cases", headers=headers).json()["items"]) == 1


def test_detection_priority_cursor_and_unassigned_filter(api, gw):
    tenant = make_tenant()
    user, name = make_user(tenant, "analyst")
    headers = auth(login(api, name))
    _, critical = _detection(api, gw, tenant, headers)
    _, high = _detection(api, gw, tenant, headers, "srv-app", "high")
    first = api.get("/api/alerts", params={"limit": 1, "sort": "priority"}, headers=headers).json()
    assert first["items"][0]["id"] == critical
    page = api.get(
        "/api/alerts", params={"limit": 1, "sort": "priority", "cursor": first["next_cursor"]}, headers=headers
    ).json()
    assert page["items"][0]["id"] == high and page["next_cursor"] is None
    assert api.patch(f"/api/alerts/{critical}", headers=headers, json={"assignee_id": str(user)}).status_code == 200
    unassigned = api.get("/api/alerts", params={"unassigned": True}, headers=headers).json()["items"]
    assert [a["id"] for a in unassigned] == [high]
    named = api.get(f"/api/alerts/{critical}", headers=headers).json()
    assert named["assignee_name"] == name
    assert api.get("/api/dashboard", headers=headers).json()["alerts"]["critical_unassigned"] == 0
