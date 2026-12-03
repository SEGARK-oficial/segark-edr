"""Container inventory of the fleet (openedr/container_inventory.py): ``GET /api/containers``, ``GET
/api/container-images`` and ``GET /api/devices/{id}/containers/summary``. The ``container_events`` rows grouped per
(host, container) and joined with the isolation state; the agent's ``runtime``, ``pod`` and ``namespace`` columns with
the fallback for an older agent; the tenant isolation, the filters, the sort, the paging and the data lake being
down."""

import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import container_inventory
from openedr.db import session_scope
from openedr.http import ApiError
from openedr.models import ContainerIsolation, Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_container_isolation import CAPS, _container, _report

C1 = "a1" * 32  # node-a, new agent: runtime, pod and namespace in the telemetry
C2 = "b2" * 32  # node-a, older agent: pod and namespace from its detection, runtime from the isolation status
C3 = "c3" * 32  # node-b, started and stopped
C4 = "d4" * 32  # node-b, isolated 20 days ago, never seen in the window
C5 = "e5" * 32  # node-b, no image known
FOREIGN = "f6" * 32  # another tenant


def _status(gw, device, hostname: str, extra: str = CAPS) -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")}" softwareVersion="1.0.0"/>'
        f"<computerName>{hostname}</computerName><operatingSystem>Debian GNU/Linux 12</operatingSystem>{extra}"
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


def _feed(gw, device, items, batch_id: int) -> None:
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _event(cid: str, action: str, ts: int, *, name: str = "", image: str = "", **new: str) -> dict[str, Any]:
    """A ``container_events`` row; ``new``: the columns of the agents from 22/11/2026 (runtime, pod, namespace)."""
    columns = {
        "time": str(ts),
        "container_id": cid,
        "action": action,
        "pid": "0" if action == "stop" else "900",
        "executable": "" if action == "stop" else "/usr/bin/containerd-shim",
        "image": image,
        "name": name,
        "eid": f"x:{cid[:4]}:{action}:{ts}",
    }
    return ar.item("container_events", {**columns, **new}, ts)


def _detection(alert_id: str, cid: str, ts: int, **columns: str) -> dict[str, Any]:
    det = ar.detection(alert_id, 300, "high", ts=ts)
    det["columns"].update(container_id=cid, **columns)
    return det


@pytest.fixture
def fleet(api, gw):
    """Two Linux hosts of one tenant with containers, and a third host of another tenant."""
    now = int(time.time())
    tenant = make_tenant()
    _, viewer = make_user(tenant, "viewer")
    a = enroll(gw, make_enrollment_token(tenant), hostname="node-a")
    b = enroll(gw, make_enrollment_token(tenant), hostname="node-b")
    _status(gw, a, "node-a")
    _status(gw, b, "node-b", extra="")  # an agent without the container isolation capability
    _feed(
        gw,
        a,
        [
            _event(
                C1,
                "start",
                now - 600,
                name="web",
                image="nginx:1.27",
                runtime="docker",
                pod="web-7f9c",
                namespace="prod",
            ),
            _event(C1, "seen", now - 60, runtime="docker", pod="web-7f9c", namespace="prod"),
            _event(C2, "start", now - 500, name="api", image="registry.example/team/api:2.1"),
            _detection("det-c2-1", C2, now - 400, pod_name="api-55d", namespace="payments"),
            _detection("det-c2-2", C2, now - 300, pod_name="api-55d", namespace="payments"),
        ],
        1,
    )
    _status(gw, a, "node-a", extra=_report(_container(C2, runtime="containerd")))
    _feed(
        gw,
        b,
        [
            _event(
                C3,
                "start",
                now - 900,
                name="cache",
                image="nginx:1.27",
                runtime="cri-o",
                namespace="prod",
                pod="cache-0",
            ),
            _event(C3, "stop", now - 800, runtime="cri-o"),
            _event(C5, "start", now - 700, name="mystery"),
        ],
        1,
    )
    with session_scope() as db:
        old = utc_now() - timedelta(days=20)
        db.add(
            ContainerIsolation(
                tenant_id=tenant,
                device_id=uuid.UUID(b["device_id"]),
                container_id=C4,
                container_name="legacy",
                image="busybox:1.36",
                runtime="docker",
                state="isolated",
                source="policy",
                exclusions=[],
                changed_at=old,
                created_at=old,
            )
        )
    other = make_tenant()
    _, stranger = make_user(other, "admin")
    c = enroll(gw, make_enrollment_token(other), hostname="node-a")
    _status(gw, c, "node-a")
    _feed(gw, c, [_event(FOREIGN, "start", now - 100, name="web", image="nginx:1.27", runtime="docker")], 1)
    return {
        "tenant": tenant,
        "a": a,
        "b": b,
        "c": c,
        "viewer": login(api, viewer),
        "stranger": login(api, stranger),
    }


def _get(api, token: str, path: str, **params: Any) -> dict[str, Any]:
    r = api.get(path, params=params, headers=auth(token))
    assert r.status_code == 200, r.text
    return r.json()


def _ids(body: dict[str, Any]) -> list[str]:
    return [i["container_id"] for i in body["items"]]


# ------------------------------------------------------------------------------ GET /api/containers


def test_the_fleet_inventory_groups_per_host_and_container_with_the_isolation_state(api, fleet):
    body = _get(api, fleet["viewer"], "/api/containers")
    assert body["datalake_available"] is True and body["data_incomplete"] is False and body["truncated"] is False
    assert body["window_days"] == 7 and body["total"] == 5
    by_id = {i["container_id"]: i for i in body["items"]}
    assert set(by_id) == {C1, C2, C3, C4, C5}, "the other tenant's container never shows up"
    web = by_id[C1]
    assert (web["name"], web["image"], web["short_id"], web["hostname"]) == ("web", "nginx:1.27", C1[:12], "node-a")
    assert (web["runtime"], web["pod"], web["namespace"], web["running"]) == ("docker", "web-7f9c", "prod", True)
    assert web["device_id"] == fleet["a"]["device_id"] and web["state"] == "not_isolated" and web["detections"] == 0
    assert web["device"]["container_isolation"]["capability"] is True and web["device"]["os"] == "linux"
    # an older agent: pod and namespace from its detections, the runtime from the isolation status
    api_ctr = by_id[C2]
    assert (api_ctr["pod"], api_ctr["namespace"], api_ctr["runtime"]) == ("api-55d", "payments", "containerd")
    assert api_ctr["state"] == "isolated" and api_ctr["detections"] == 2
    assert by_id[C3]["running"] is False and by_id[C3]["hostname"] == "node-b"
    assert by_id[C3]["device"]["container_isolation"]["capability"] is False
    # isolated outside the window: still listed, from the platform's own state
    legacy = by_id[C4]
    assert (legacy["state"], legacy["first_seen"], legacy["name"], legacy["image"]) == (
        "isolated",
        None,
        "legacy",
        "busybox:1.36",
    )
    assert by_id[C5]["image"] is None
    facets = body["facets"]
    assert {f["value"]: f["count"] for f in facets["runtime"]} == {"docker": 2, "containerd": 1, "cri-o": 1}
    assert {f["value"]: f["count"] for f in facets["namespace"]} == {"prod": 2, "payments": 1}
    assert facets["state"] == [
        {"value": "isolated", "count": 2},
        {"value": "pending", "count": 0},
        {"value": "not_isolated", "count": 3},
    ]
    # the other tenant sees only its own container
    theirs = _get(api, fleet["stranger"], "/api/containers")
    assert _ids(theirs) == [FOREIGN]


def test_the_fleet_inventory_filters(api, fleet):
    token = fleet["viewer"]

    def ids(**params: Any) -> set[str]:
        return set(_ids(_get(api, token, "/api/containers", **params)))

    assert ids(q="NODE-B") == {C3, C4, C5}, "q matches the hostname, case-insensitively"
    assert ids(q="api-55") == {C2}, "and the pod"
    assert ids(q=C3[:10]) == {C3}, "and the id"
    assert ids(image="nginx:1.27") == {C1, C3}
    assert ids(image="busybox:1.36") == {C4}, "an isolated container outside the window by its image"
    assert ids(image="-") == {C5}, "image=- is the unknown image"
    assert ids(runtime="cri-o") == {C3}
    assert ids(runtime="containerd") == {C2}, "the runtime of an older agent's isolation status counts"
    assert ids(namespace="prod") == {C1, C3}
    assert ids(state="isolated") == {C2, C4}
    assert ids(state="not_isolated") == {C1, C3, C5}
    assert ids(state="pending") == set()
    assert ids(running="true") == {C1, C2, C5}
    assert ids(running="false") == {C3}
    assert ids(device_id=fleet["b"]["device_id"]) == {C3, C4, C5}
    assert ids(namespace="prod", running="true") == {C1}
    # the facets of a filter ignore that filter (disjunctive) but follow the others
    body = _get(api, token, "/api/containers", runtime="docker", namespace="prod")
    assert _ids(body) == [C1]
    assert {f["value"]: f["count"] for f in body["facets"]["runtime"]} == {"docker": 1, "cri-o": 1}
    # another tenant's host is not found; bad parameters are refused
    r = api.get("/api/containers", params={"device_id": fleet["c"]["device_id"]}, headers=auth(token))
    assert r.status_code == 404
    for bad in ({"runtime": "Docker!"}, {"state": "bogus"}, {"sort": "random"}, {"days": "31"}, {"limit": "501"}):
        assert api.get("/api/containers", params=bad, headers=auth(token)).status_code in (400, 422), bad
    assert api.get("/api/containers").status_code == 401


def test_the_fleet_inventory_sorts_and_pages(api, fleet):
    token = fleet["viewer"]
    assert _ids(_get(api, token, "/api/containers", sort="last_seen"))[:4] == [C1, C2, C5, C3]
    by_name = _get(api, token, "/api/containers", sort="name")
    assert [i["name"] for i in by_name["items"]] == ["api", "cache", "legacy", "mystery", "web"]
    by_image = _get(api, token, "/api/containers", sort="image")
    assert [i["image"] for i in by_image["items"]] == [
        "busybox:1.36",
        "nginx:1.27",
        "nginx:1.27",
        "registry.example/team/api:2.1",
        None,
    ]
    assert [i["hostname"] for i in _get(api, token, "/api/containers", sort="host")["items"]] == [
        "node-a",
        "node-a",
        "node-b",
        "node-b",
        "node-b",
    ]
    page = _get(api, token, "/api/containers", sort="name", limit=2, offset=2)
    assert [i["name"] for i in page["items"]] == ["legacy", "mystery"]
    assert (page["total"], page["limit"], page["offset"]) == (5, 2, 2)


def test_the_fleet_inventory_survives_the_data_lake_being_down(api, fleet, monkeypatch):
    def down(*_a: Any, **_k: Any):
        raise ApiError(503, "datalake_unavailable", "down")

    monkeypatch.setattr(container_inventory, "scan", down)
    body = _get(api, fleet["viewer"], "/api/containers")
    assert body["data_incomplete"] is True and body["datalake_available"] is False
    assert set(_ids(body)) == {C2, C4}, "only what the platform keeps isolated"
    assert {i["hostname"] for i in body["items"]} == {"node-a", "node-b"}


def test_the_window_bounds_what_is_listed(api, gw, fleet):
    old = "ab" * 32
    _feed(gw, fleet["a"], [_event(old, "start", int(time.time()) - 3 * 86400, name="old", image="old:1")], 2)
    assert old in _ids(_get(api, fleet["viewer"], "/api/containers"))
    assert old not in _ids(_get(api, fleet["viewer"], "/api/containers", days=1))
    images = _get(api, fleet["viewer"], "/api/container-images", days=1)
    assert "old:1" not in {i["image"] for i in images["items"]}


# ------------------------------------------------------------------------------ GET /api/container-images


def test_images_aggregate_containers_hosts_detections_and_isolation(api, fleet):
    body = _get(api, fleet["viewer"], "/api/container-images")
    assert body["datalake_available"] is True and body["total"] == 3
    by_image = {i["image"]: i for i in body["items"]}
    nginx = by_image["nginx:1.27"]
    assert (nginx["repository"], nginx["tag"]) == ("nginx", "1.27")
    assert (nginx["containers"], nginx["running"], nginx["hosts"], nginx["isolated"]) == (2, 1, 2, 0)
    assert nginx["runtimes"] == ["cri-o", "docker"] and nginx["first_seen"] and nginx["last_seen"]
    team = by_image["registry.example/team/api:2.1"]
    assert (team["repository"], team["tag"]) == ("registry.example/team/api", "2.1")
    assert (team["containers"], team["isolated"], team["detections"]) == (1, 1, 2)
    assert team["runtimes"] == ["containerd"], "the isolation status fills an older agent's runtime"
    # isolated now, not seen in the window: still counted
    busy = by_image["busybox:1.36"]
    assert (busy["containers"], busy["isolated"], busy["hosts"], busy["last_seen"]) == (0, 1, 1, None)
    # the unknown image comes apart
    assert body["unknown"]["image"] is None and body["unknown"]["containers"] == 1
    assert body["items"][0]["image"] == "nginx:1.27", "most containers first"
    by_detections = _get(api, fleet["viewer"], "/api/container-images", sort="detections")
    assert by_detections["items"][0]["image"] == "registry.example/team/api:2.1"
    assert _get(api, fleet["viewer"], "/api/container-images", sort="hosts")["items"][0]["image"] == "nginx:1.27"
    filtered = _get(api, fleet["viewer"], "/api/container-images", q="TEAM")
    assert [i["image"] for i in filtered["items"]] == ["registry.example/team/api:2.1"] and filtered["unknown"] is None
    cri = _get(api, fleet["viewer"], "/api/container-images", runtime="cri-o")
    assert [(i["image"], i["containers"]) for i in cri["items"]] == [("nginx:1.27", 1)]
    paged = _get(api, fleet["viewer"], "/api/container-images", limit=1, offset=1)
    assert len(paged["items"]) == 1 and paged["total"] == 3
    # the other tenant's nginx is its own
    theirs = _get(api, fleet["stranger"], "/api/container-images")
    assert [(i["image"], i["containers"], i["hosts"]) for i in theirs["items"]] == [("nginx:1.27", 1, 1)]


def test_images_survive_the_data_lake_being_down(api, fleet, monkeypatch):
    def down(*_a: Any, **_k: Any):
        raise ApiError(503, "datalake_busy", "busy")

    monkeypatch.setattr(container_inventory, "image_scan", down)
    monkeypatch.setattr(container_inventory, "scan", down)
    body = _get(api, fleet["viewer"], "/api/container-images")
    assert body["data_incomplete"] is True
    # what the platform keeps isolated, by the image it recorded
    assert {(i["image"], i["isolated"]) for i in body["items"]} == {("busybox:1.36", 1)}
    assert body["unknown"]["isolated"] == 1, "the isolated container whose image the row never got"


@pytest.mark.parametrize(
    ("ref", "repository", "tag", "digest"),
    [
        ("nginx:1.27", "nginx", "1.27", None),
        ("nginx", "nginx", None, None),
        ("registry:5000/team/api", "registry:5000/team/api", None, None),
        ("registry:5000/team/api:2.1@sha256:abcd", "registry:5000/team/api", "2.1", "sha256:abcd"),
        ("sha256:0123456789ab", "sha256:0123456789ab", None, "sha256:0123456789ab"),
        ("", None, None, None),
    ],
)
def test_split_image(ref, repository, tag, digest):
    assert container_inventory.split_image(ref) == {"repository": repository, "tag": tag, "digest": digest}


# ------------------------------------------------------------------------- GET /api/devices/{id}/containers/summary


def test_the_device_summary_of_a_container_host(api, fleet):
    a = _get(api, fleet["viewer"], f"/api/devices/{fleet['a']['device_id']}/containers/summary")
    assert (a["seen"], a["running"], a["isolated"], a["pending"], a["detections"]) == (2, 2, 1, 0, 2)
    assert a["runtimes"] == [{"value": "containerd", "count": 1}, {"value": "docker", "count": 1}]
    assert [(i["image"], i["repository"], i["tag"], i["containers"]) for i in a["images"]] == [
        ("nginx:1.27", "nginx", "1.27", 1),
        ("registry.example/team/api:2.1", "registry.example/team/api", "2.1", 1),
    ]
    assert a["namespaces"] == [{"value": "payments", "count": 1}, {"value": "prod", "count": 1}]
    assert {(p["namespace"], p["pod"]) for p in a["pods"]} == {("prod", "web-7f9c"), ("payments", "api-55d")}
    assert a["last_seen"] and a["container_isolation"]["container_host"] is True and a["data_incomplete"] is False
    b = _get(api, fleet["viewer"], f"/api/devices/{fleet['b']['device_id']}/containers/summary")
    assert (b["seen"], b["running"], b["isolated"], b["image_count"]) == (2, 1, 1, 1), "C4 isolated, outside the window"
    assert b["images"][-1]["image"] is None, "the unknown image last"
    # another tenant's host is not found
    r = api.get(f"/api/devices/{fleet['c']['device_id']}/containers/summary", headers=auth(fleet["viewer"]))
    assert r.status_code == 404


def test_the_device_summary_of_a_host_without_containers_and_with_the_lake_down(api, gw, fleet, monkeypatch):
    lone = enroll(gw, make_enrollment_token(fleet["tenant"]), hostname="db-1")
    _status(gw, lone, "db-1")
    body = _get(api, fleet["viewer"], f"/api/devices/{lone['device_id']}/containers/summary")
    assert (body["seen"], body["running"], body["isolated"], body["images"], body["last_seen"]) == (0, 0, 0, [], None)
    assert body["container_isolation"]["container_host"] is False

    def down(*_a: Any, **_k: Any):
        raise ApiError(503, "datalake_unavailable", "down")

    monkeypatch.setattr(container_inventory, "scan", down)
    body = _get(api, fleet["viewer"], f"/api/devices/{fleet['a']['device_id']}/containers/summary")
    assert body["data_incomplete"] is True and body["isolated"] == 1 and body["seen"] == 0


# ------------------------------------------------------------------------------ the new telemetry columns elsewhere


def test_the_device_tab_reads_the_runtime_and_the_detections(api, fleet):
    body = _get(api, fleet["viewer"], f"/api/devices/{fleet['a']['device_id']}/containers")
    by_id = {i["container_id"]: i for i in body["items"]}
    assert (by_id[C1]["runtime"], by_id[C1]["pod"], by_id[C1]["namespace"]) == ("docker", "web-7f9c", "prod")
    assert by_id[C2]["detections"] == 2 and by_id[C2]["runtime"] == "containerd"


def test_the_timeline_fills_the_runtime_of_an_isolation_row(api, gw, fleet):
    """An isolation row without a runtime (created by the console from an id) takes the telemetry's."""
    with session_scope() as db:
        db.add(
            ContainerIsolation(
                tenant_id=fleet["tenant"],
                device_id=uuid.UUID(fleet["a"]["device_id"]),
                container_id=C1,
                state="not_isolated",
                source="console",
                exclusions=[],
                changed_at=utc_now(),
                created_at=utc_now(),
            )
        )
    _feed(gw, fleet["a"], [_event(C1, "seen", int(time.time()), runtime="docker")], 3)
    with session_scope() as db:
        row = db.execute(select(ContainerIsolation).where(ContainerIsolation.container_id == C1)).scalar_one()
        assert row.runtime == "docker"
        assert db.get(Device, uuid.UUID(fleet["a"]["device_id"])).containers_seen_at is not None
