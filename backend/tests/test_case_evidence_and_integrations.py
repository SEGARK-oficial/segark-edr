"""Evidence access, collector scopes and authentication detection through both real stores."""

import base64
import hashlib
from datetime import UTC, datetime, timedelta

from openedr import service_principal
from openedr.auth_detection import POLICY_ID, THRESHOLD, WINDOW
from openedr.timeutil import iso, utc_now
from tests.agent_rows import item
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aJ2sAAAAASUVORK5CYII=")


def account(api, tenant, role):
    _, name = make_user(tenant, role)
    return auth(login(api, name))


def send(gw, device, data, number):
    body, headers = feed_request(device, data, batch_id=number)
    result = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert result.status_code == 202
    return result.json()


def test_case_evidence_is_downloadable_only_inside_the_case_and_tenant(api):
    owner = account(api, make_tenant(), "analyst")
    outsider = account(api, make_tenant(), "analyst")
    created = api.post("/api/cases", headers=owner, json={"title": "Review"}).json()
    path = f"/api/cases/{created['id']}"
    assert api.post(f"{path}/notes", headers=owner, json={"body": "Earlier note"}).status_code == 200
    assert (
        api.post(
            f"{path}/notes/evidence",
            headers=owner,
            data={"body": "Screenshot"},
            files={"file": ("captura.png", PNG, "image/png")},
        ).status_code
        == 201
    )
    notes = api.get(f"{path}/notes", headers=owner).json()["items"]
    assert [note["body"] for note in notes] == ["Screenshot", "Earlier note"]
    assert notes[1]["attachment"] is None
    url = f"{path}/evidence/{notes[0]['attachment']['id']}"
    assert api.get(url, headers=outsider).status_code == 404
    downloaded = api.get(url, headers=owner)
    assert downloaded.content == PNG
    assert downloaded.headers["content-disposition"].startswith("attachment;")
    # the digest recorded in the case travels with the file: a direct link can still be verified
    recorded = notes[0]["attachment"]["sha256"]
    assert downloaded.headers["x-evidence-sha256"] == recorded == hashlib.sha256(PNG).hexdigest()
    invalid = api.post(
        f"{path}/notes/evidence",
        headers=owner,
        data={"body": "Invalid"},
        files={"file": ("bad.bin", bytes(8), "application/octet-stream")},
    )
    assert invalid.status_code == 415
    assert len(api.get(f"{path}/notes", headers=owner).json()["items"]) == 2


def test_service_accounts_are_scoped_explicitly_paginated_and_revocable(api, gw, monkeypatch):
    tenant, another = make_tenant(), make_tenant()
    admin, other = account(api, tenant, "admin"), account(api, another, "admin")
    analyst = account(api, tenant, "analyst")
    path = "/api/service-accounts"
    body = {
        "name": "SIEM",
        "scopes": ["events:read"],
        "feeds": ["priv_authentication_events"],
        "ip_allowlist": ["192.0.2.0/24"],
    }
    assert api.post(path, json=body, headers=analyst).status_code == 403
    made = api.post(path, json=body, headers=admin)
    assert made.status_code == 201
    assert made.headers["cache-control"] == "no-store"
    cred = made.json()
    token = auth(cred["token"])
    assert "token" not in api.get(path, headers=admin).json()["items"][0]
    assert api.get(path, headers=token).status_code == 401
    assert api.get("/api/cases", headers=token).status_code == 401
    revoke = f"{path}/{cred['account']['id']}/revoke"
    assert api.post(revoke, headers=other).status_code == 404
    local, remote = (enroll(gw, make_enrollment_token(t)) for t in (tenant, another))
    for device in (local, remote):
        send(
            gw,
            device,
            [
                item("priv_authentication_events", {"tag": "sshd", "message": "Accepted authentication"}),
                item("priv_authentication_events", {"tag": "sshd", "message": "Session closed"}),
            ],
            1,
        )
    start = utc_now() - timedelta(minutes=3)
    end = utc_now() + timedelta(seconds=2)
    window = {"from": iso(start), "to": iso(end), "limit": 1}
    events = "/api/integrations/v1/events"
    params = {**window, "feed": "priv_authentication_events"}
    monkeypatch.setattr(service_principal, "client_ip", lambda _: "198.51.100.1")
    assert api.get(events, headers=token, params=params).status_code == 403
    monkeypatch.setattr(service_principal, "client_ip", lambda _: "192.0.2.1")
    assert api.get("/api/integrations/v1/alerts", headers=token, params=window).status_code == 403
    assert api.get(events, headers=admin, params={**window, "feed": "priv_authentication_events"}).status_code == 401
    assert api.get(events, headers=token, params={**window, "feed": "process_events"}).status_code == 403
    one = api.get(events, headers=token, params=params)
    assert one.status_code == 200, one.text
    first = one.json()
    second = api.get(events, headers=token, params={**params, "cursor": first["next_cursor"]}).json()
    assert {row["device_id"] for row in first["items"] + second["items"]} == {local["device_id"]}
    assert first["items"][0]["event_id"] != second["items"][0]["event_id"]
    assert second["next_cursor"] is None
    assert api.post(revoke, headers=admin).status_code == 200
    assert api.get(events, headers=token, params=params).status_code == 401


def test_ssh_failure_burst_reaches_alerts_and_siem_without_counting_a_retry(api, gw):
    tenant = make_tenant()
    admin = account(api, tenant, "admin")
    linux = enroll(gw, make_enrollment_token(tenant))
    windows = enroll(gw, make_enrollment_token(tenant), os="windows")
    second = int(utc_now().timestamp())
    start = second - second % WINDOW - WINDOW
    failures = [
        item(
            "priv_authentication_events",
            {
                "tag": "sshd",
                "message": f"Failed password for demo from 192.0.2.20 port {32000 + n} ssh2",
            },
            start + n,
        )
        for n in range(THRESHOLD)
    ]
    send(gw, linux, failures[:-1], 1)
    send(gw, linux, failures[:-1], 2)
    send(gw, windows, failures, 1)
    assert api.get("/api/alerts", headers=admin, params={"policy_id": POLICY_ID}).json()["items"] == []
    send(gw, linux, failures[-1:], 3)
    items = api.get("/api/alerts", headers=admin, params={"policy_id": POLICY_ID}).json()["items"]
    assert len(items) == 1 and items[0]["device_id"] == linux["device_id"]
    assert items[0]["mitre"] == ["T1110.001"]
    created = api.post(
        "/api/service-accounts", headers=admin, json={"name": "Alerts", "scopes": ["alerts:read"]}
    ).json()
    alerts = api.get(
        "/api/integrations/v1/alerts",
        headers=auth(created["token"]),
        params={
            "from": iso(datetime.fromtimestamp(start, UTC)),
            "to": iso(utc_now() + timedelta(seconds=1)),
        },
    ).json()
    assert [a["id"] for a in alerts["items"]] == [items[0]["id"]]
