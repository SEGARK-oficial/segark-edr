"""Network isolation of ONE container (agent contract ``sensor_wire::container_isolation``): the strict payload, the
capability gate, the pending → confirmed state machine with rollback, the full id of the result, the reconciliation
from the ``<containerIsolation>`` of the status (policy containment, expiry, container gone), the timeline rows and
the device's container inventory."""

import json
import time
import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

from openedr import actions, container_isolation
from openedr.db import session_scope
from openedr.gateway.status_xml import parse_status
from openedr.http import ApiError
from openedr.models import Action, AuditEvent, ContainerIsolation, Device
from openedr.timeutil import utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user

CID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
CID2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
CAPS = '<capabilities schema="1" containerIsolation="true"/>'
FAKE_ENVELOPE = {"version": 1, "note": "stand-in for the signer"}


def _now() -> int:
    return int(utc_now().timestamp())


def _status(gw, device, extra: str = CAPS, os_name: str = "Debian GNU/Linux 12") -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        f'<meta timestamp="{utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")}" softwareVersion="1.0.0"/>'
        f"<computerName>k8s-node-1</computerName><operatingSystem>{os_name}</operatingSystem>{extra}"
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


def _container(cid: str = CID, **attrs: Any) -> str:
    base = {
        "id": cid,
        "runtime": "docker",
        "cgroup": f"/system.slice/docker-{cid}.scope",
        "source": "console",
        "since": str(_now() - 60),
        "persistence": "pinned",
        "droppedEgress": "12",
        "droppedIngress": "3",
        "exclusions": "10.20.0.0/16",
    }
    base.update({k: str(v) for k, v in attrs.items()})
    return "<container " + " ".join(f'{k}="{v}"' for k, v in base.items() if v != "") + "/>"


def _report(*containers: str, supported: str = "true", count: int | None = None) -> str:
    n = len(containers) if count is None else count
    return (
        f'{CAPS}<containerIsolation schema="1" supported="{supported}" count="{n}">'
        + "".join(containers)
        + "</containerIsolation>"
    )


@pytest.fixture
def ctx(api, gw):
    tenant = make_tenant()
    _, responder = make_user(tenant, "responder")
    _, analyst = make_user(tenant, "analyst")
    _, viewer = make_user(tenant, "viewer")
    device = enroll(gw, make_enrollment_token(tenant))
    _status(gw, device)
    return {
        "tenant": tenant,
        "device": device,
        "responder": login(api, responder),
        "analyst": login(api, analyst),
        "viewer": login(api, viewer),
    }


def _create(api, ctx, payload: dict[str, Any], token: str | None = None, **extra: Any):
    body = {"app_id": "ISOLATION", "kind": "ContainerIsolation", "payload": payload, "reason": "IR-77 contém", **extra}
    return api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions", json=body, headers=auth(token or ctx["responder"])
    )


def _sign(action_id: str) -> None:
    with session_scope() as db:
        db.execute(update(Action).where(Action.id == uuid.UUID(action_id)).values(envelope=FAKE_ENVELOPE))


def _poll(gw, device):
    return gw.get(
        f"/devices/{device['device_id']}/commands/applications/ISOLATION;AV;CORE",
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )


def _ack(gw, device, action_id, body):
    return gw.post(
        f"/devices/{device['device_id']}/commands/{action_id}/ack",
        json=body,
        headers={"Authorization": f"Bearer {device['session_bearer']}"},
    )


def _feed(gw, device, items, batch_id):
    body, headers = feed_request(device, items, batch_id=batch_id)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202, r.text


def _result(action_id: str, status: str, data: dict[str, Any] | None = None, **extra: str) -> dict[str, Any]:
    columns = {
        "command_id": action_id,
        "action_id": action_id,
        "status": status,
        "reason": extra.get("reason", ""),
        "message": extra.get("message", ""),
        "started_at": "1760000000",
        "finished_at": "1760000005",
        "from_cache": "false",
        "data": json.dumps(data) if data is not None else "",
        "data_truncated": "false",
    }
    return {"query": "action_result", "timestamp": _now(), "columns": columns}


def _rows(device) -> dict[str, ContainerIsolation]:
    with session_scope() as db:
        rows = db.execute(
            select(ContainerIsolation).where(ContainerIsolation.device_id == uuid.UUID(device["device_id"]))
        ).scalars()
        out = {}
        for r in rows:
            db.expunge(r)
            out[r.container_id] = r
        return out


def _deliver(gw, ctx, action_id: str) -> None:
    _sign(action_id)
    assert [c["id"] for c in _poll(gw, ctx["device"]).json()["commands"]] == [action_id]


# ------------------------------------------------------------------------------ payload


def _validate(payload: dict[str, Any]):
    return actions.validate_payload("ISOLATION", "ContainerIsolation", payload)


def test_payload_mirrors_the_agent_contract():
    now = _now()
    ok, role, approval = _validate(
        {"containerId": CID, "enabled": True, "exclusions": ["10.20.0.0/16", "10.20.0.0/16"], "expiresAt": now + 3600}
    )
    assert ok == {"containerId": CID, "enabled": True, "exclusions": ["10.20.0.0/16"], "expiresAt": now + 3600}
    assert (role, approval) == ("responder", False)
    assert _validate({"containerId": CID[:12], "enabled": True})[0] == {"containerId": CID[:12], "enabled": True}
    assert _validate({"containerId": "web-01", "enabled": False})[0] == {"containerId": "web-01", "enabled": False}
    # the console sends a duration; the platform stamps expiresAt with its own clock
    stamped = _validate({"containerId": CID, "enabled": True, "durationSeconds": 3600})[0]
    assert abs(stamped["expiresAt"] - (now + 3600)) <= 2
    for bad in (
        {"containerId": CID, "enabled": True, "extra": 1},  # unknown field
        {"containerId": CID},  # enabled is required
        {"containerId": CID, "enabled": "true"},  # strict bool, like serde
        {"containerId": "abc123", "enabled": True},  # short hex
        {"containerId": "../etc", "enabled": True},
        {"containerId": "a" * 129, "enabled": True},
        {"containerId": CID, "enabled": False, "exclusions": ["10.20.0.0/16"]},  # a release takes nothing else
        {"containerId": CID, "enabled": False, "expiresAt": now + 3600},
        {"containerId": CID, "enabled": True, "exclusions": ["10.0.0.0/8"]},  # wider than /16
        {"containerId": CID, "enabled": True, "exclusions": ["127.0.0.1"]},
        {"containerId": CID, "enabled": True, "exclusions": [f"10.{i}.0.0/16" for i in range(65)]},
        {"containerId": CID, "enabled": True, "expiresAt": now + 60},  # under 5 minutes
        # 5 minutes is not enough: the envelope can be issued up to its TTL (900 s) later, plus clock slack
        {"containerId": CID, "enabled": True, "expiresAt": now + 300},
        {"containerId": CID, "enabled": True, "expiresAt": now + 1200},
        {"containerId": CID, "enabled": True, "durationSeconds": 600},
        {"containerId": CID, "enabled": True, "expiresAt": now + 31 * 86400},
        {"containerId": CID, "enabled": True, "expiresAt": "1800000000"},
    ):
        with pytest.raises(ApiError) as exc:
            _validate(bad)
        assert exc.value.code == "invalid_payload", bad


def test_catalog_offers_it_only_to_linux_agents_that_announce_it():
    assert actions.CATALOG[("ISOLATION", "ContainerIsolation")][1:] == ("responder", False)
    assert actions.supported_on(
        "linux", "ISOLATION", "ContainerIsolation", {"schema": "1", "containerIsolation": "true"}
    )
    assert not actions.supported_on("linux", "ISOLATION", "ContainerIsolation", {"schema": "1"})
    assert not actions.supported_on("linux", "ISOLATION", "ContainerIsolation", {})
    assert not actions.supported_on(
        "windows", "ISOLATION", "ContainerIsolation", {"schema": "1", "containerIsolation": "true"}
    )
    entry = next(e for e in actions.catalog_view() if e["kind"] == "ContainerIsolation")
    assert entry["platforms"] == ["linux"]
    kinds = [e["kind"] for e in actions.catalog_view("linux", {"schema": "1"})]
    assert "ContainerIsolation" not in kinds and "Isolation" in kinds


# ------------------------------------------------------------------------------ gate and roles


def test_role_and_capability_gate(api, gw, ctx):
    assert _create(api, ctx, {"containerId": CID, "enabled": True}, ctx["analyst"]).status_code == 403
    # an older agent (no capability) or a host without cgroup v2 is refused with a clear code
    other = enroll(gw, make_enrollment_token(ctx["tenant"]))
    _status(gw, other, extra='<capabilities schema="1"/>')
    r = api.post(
        f"/api/devices/{other['device_id']}/actions",
        json={
            "app_id": "ISOLATION",
            "kind": "ContainerIsolation",
            "payload": {"containerId": CID, "enabled": True},
            "reason": "IR-77 contém",
        },
        headers=auth(ctx["responder"]),
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "container_isolation_unsupported"
    _status(gw, other, extra=CAPS + '<containerIsolation schema="1" supported="false" reason="cgroup v1"/>')
    r = api.post(
        f"/api/devices/{other['device_id']}/actions",
        json={
            "app_id": "ISOLATION",
            "kind": "ContainerIsolation",
            "payload": {"containerId": CID, "enabled": True},
            "reason": "IR-77 contém",
        },
        headers=auth(ctx["responder"]),
    )
    assert r.status_code == 409 and "cgroup v1" in r.json()["error"]["message"]
    # a reason is always required
    r = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions",
        json={"app_id": "ISOLATION", "kind": "ContainerIsolation", "payload": {"containerId": CID, "enabled": True}},
        headers=auth(ctx["responder"]),
    )
    assert r.status_code == 400 and "reason" in r.text


def test_the_agents_ceiling_of_isolated_containers(api, gw, ctx):
    device_id = uuid.UUID(ctx["device"]["device_id"])
    with session_scope() as db:
        for i in range(container_isolation.MAX_ISOLATED):
            db.add(
                ContainerIsolation(
                    tenant_id=ctx["tenant"],
                    device_id=device_id,
                    container_id=f"{i:064x}",
                    state="isolated",
                    source="console",
                    exclusions=[],
                    changed_at=utc_now(),
                    created_at=utc_now(),
                )
            )
    r = _create(api, ctx, {"containerId": CID, "enabled": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "container_isolation_limit"
    # one already isolated can still be updated or released
    assert (
        _create(api, ctx, {"containerId": f"{1:064x}", "enabled": True, "exclusions": ["10.1.0.0/16"]}).status_code
        == 201
    )
    assert _create(api, ctx, {"containerId": f"{2:064x}", "enabled": False}).status_code == 201


# ------------------------------------------------------------------------------ state machine


def test_pending_until_the_agent_confirms_then_release(api, gw, ctx):
    r = _create(api, ctx, {"containerId": CID, "enabled": True, "durationSeconds": 3600})
    assert r.status_code == 201 and r.json()["kind"] == "ContainerIsolation"
    action_id = r.json()["id"]
    assert _rows(ctx["device"])[CID].state == "isolation_pending"
    assert _poll(gw, ctx["device"]).json() == {"commands": []}  # never delivered unsigned
    _deliver(gw, ctx, action_id)
    assert _ack(gw, ctx["device"], action_id, {}).status_code == 200
    assert _rows(ctx["device"])[CID].state == "isolation_pending"
    data = {
        "containerId": CID,
        "state": "isolated",
        "changed": True,
        "runtime": "docker",
        "cgroup": f"/system.slice/docker-{CID}.scope",
        "persistence": "pinned",
        "since": _now(),
        "exclusions": 0,
    }
    _feed(gw, ctx["device"], [_result(action_id, "success", data)], 1)
    row = _rows(ctx["device"])[CID]
    assert (row.state, row.source, row.runtime, row.persistence) == ("isolated", "console", "docker", "pinned")
    assert row.expires_at is not None and row.ended_reason is None
    action = api.get(f"/api/actions/{action_id}", headers=auth(ctx["viewer"])).json()
    assert action["state"] == "succeeded" and action["result"]["container"]["state"] == "isolated"
    assert "prior_container_state" not in action["result"]
    # audited with the container
    with session_scope() as db:
        ev = db.execute(
            select(AuditEvent).where(AuditEvent.action == "action.create", AuditEvent.target_id == action_id)
        ).scalar_one()
        assert ev.detail["container"] == CID and ev.detail["enabled"] is True

    release = _create(api, ctx, {"containerId": CID, "enabled": False}).json()["id"]
    assert _rows(ctx["device"])[CID].state == "release_pending"
    _deliver(gw, ctx, release)
    _ack(gw, ctx["device"], release, {"status": "succeeded", "code": 0, "summary": "released"})
    row = _rows(ctx["device"])[CID]
    assert (row.state, row.ended_reason, row.expires_at) == ("not_isolated", "released", None)
    # a status built before the release, arriving after its ack, does not isolate it again
    _status(gw, ctx["device"], _report(_container()))
    row = _rows(ctx["device"])[CID]
    assert (row.state, row.ended_reason, row.expires_at) == ("not_isolated", "released", None)


@pytest.mark.parametrize("outcome", ["failed", "rejected", "expired", "cancelled"])
def test_failure_rolls_back_to_the_last_confirmed_state(api, gw, ctx, outcome):
    action_id = _create(api, ctx, {"containerId": CID, "enabled": True}).json()["id"]
    if outcome == "expired":
        with session_scope() as db:
            db.execute(
                update(Action)
                .where(Action.id == uuid.UUID(action_id))
                .values(expires_at=utc_now() - timedelta(seconds=1))
            )
        with session_scope() as db:
            actions.expire_due(db, ctx["tenant"])
    elif outcome == "cancelled":
        r = api.post(f"/api/actions/{action_id}/cancel", headers=auth(ctx["responder"]))
        assert r.status_code == 200, r.text
    else:
        _deliver(gw, ctx, action_id)
        _feed(gw, ctx["device"], [_result(action_id, outcome, message="container not found")], 1)
    assert api.get(f"/api/actions/{action_id}", headers=auth(ctx["viewer"])).json()["state"] == outcome
    assert _rows(ctx["device"])[CID].state == "not_isolated"


def test_a_failed_release_returns_to_isolated_and_a_newer_action_is_not_undone(api, gw, ctx):
    first = _create(api, ctx, {"containerId": CID, "enabled": True}).json()["id"]
    _deliver(gw, ctx, first)
    _ack(gw, ctx["device"], first, {"status": "succeeded", "code": 0})
    release = _create(api, ctx, {"containerId": CID, "enabled": False}).json()["id"]
    _deliver(gw, ctx, release)
    _ack(gw, ctx["device"], release, {"status": "failed", "code": 1, "summary": "map update failed"})
    assert _rows(ctx["device"])[CID].state == "isolated"
    # two actions in flight: the older one failing does not undo the newer one's pending state
    a = _create(api, ctx, {"containerId": CID, "enabled": False}).json()["id"]
    b = _create(api, ctx, {"containerId": CID, "enabled": True, "exclusions": ["10.30.0.0/16"]}).json()["id"]
    _sign(a)
    _sign(b)
    _poll(gw, ctx["device"])
    _ack(gw, ctx["device"], a, {"status": "failed", "code": 1})
    assert _rows(ctx["device"])[CID].state == "isolation_pending"
    _ack(gw, ctx["device"], b, {"status": "succeeded", "code": 0})
    row = _rows(ctx["device"])[CID]
    assert row.state == "isolated" and row.exclusions == ["10.30.0.0/16"]


@pytest.mark.parametrize("ack_first", [True, False])
def test_a_short_prefix_becomes_the_full_id_of_the_result(api, gw, ctx, ack_first):
    action_id = _create(api, ctx, {"containerId": CID[:12], "enabled": True}).json()["id"]
    assert set(_rows(ctx["device"])) == {CID[:12]}
    _deliver(gw, ctx, action_id)
    data = {"containerId": CID, "state": "isolated", "changed": True, "persistence": "memory", "exclusions": 0}
    if ack_first:
        _ack(gw, ctx["device"], action_id, {"status": "succeeded", "code": 0})
    _feed(gw, ctx["device"], [_result(action_id, "success", data)], 1)
    rows = _rows(ctx["device"])
    assert set(rows) == {CID} and rows[CID].state == "isolated" and rows[CID].persistence == "memory"
    # the status lists the full id: nothing changes, no duplicate row
    _status(gw, ctx["device"], _report(_container()))
    rows = _rows(ctx["device"])
    assert set(rows) == {CID} and rows[CID].state == "isolated"
    # and the next action by the short prefix names the same row
    assert _create(api, ctx, {"containerId": CID[:12], "enabled": False}).status_code == 201
    assert _rows(ctx["device"])[CID].state == "release_pending"


def test_an_ambiguous_prefix_is_refused(api, gw, ctx):
    twin = CID[:12] + "f" * 52
    _status(gw, ctx["device"], _report(_container(CID), _container(twin)))
    r = _create(api, ctx, {"containerId": CID[:12], "enabled": False})
    assert r.status_code == 409 and r.json()["error"]["code"] == "container_ambiguous"


def test_host_isolation_is_not_blocked_by_a_container_action(api, gw, ctx):
    """A ContainerIsolation in flight is not a host Isolation: the host's rollback still happens."""
    _create(api, ctx, {"containerId": CID, "enabled": True})
    host = api.post(
        f"/api/devices/{ctx['device']['device_id']}/actions",
        json={"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": True}, "reason": "host"},
        headers=auth(ctx["responder"]),
    ).json()["id"]
    _sign(host)
    _poll(gw, ctx["device"])
    _ack(gw, ctx["device"], host, {"status": "failed", "code": 3})
    device = api.get(f"/api/devices/{ctx['device']['device_id']}", headers=auth(ctx["viewer"])).json()
    assert device["isolation_state"] == "not_isolated"
    assert _rows(ctx["device"])[CID].state == "isolation_pending"


# ------------------------------------------------------------------------------ reconciliation from the status


def test_status_parsing_keeps_recognised_fields_only():
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        + _report(
            _container(actionId=str(uuid.uuid4()), expiresAt=_now() + 600, exclusions="10.20.0.0/16,2001:db8::/48,x"),
            _container("web-01", source="policy", rule="LNX-REVSHELL-01", runtime="lxc", cgroup="/lxc.payload.web-01"),
            _container("abc123"),  # short hex: dropped
            _container(CID),  # repeated id: dropped
            '<container id="../x"/>',
            count=5,
        )
        + "</cs:computerStatus>"
    ).encode()
    report = parse_status(body)
    ci = report.container_isolation
    # a child the platform could not read: the list is not complete (it never ends an isolation from it)
    assert ci is not None and ci.supported is True and not ci.complete
    assert [c.container_id for c in ci.containers] == [CID, "web-01"]
    assert ci.containers[0].enforced is True and ci.containers[0].waiting is None
    assert ci.containers[0].exclusions == ("10.20.0.0/16", "2001:db8::/48")
    assert ci.containers[0].dropped_egress == 12 and ci.containers[0].persistence == "pinned"
    assert (ci.containers[1].source, ci.containers[1].rule, ci.containers[1].runtime) == (
        "policy",
        "LNX-REVSHELL-01",
        "lxc",
    )
    assert report.snapshot()["containerIsolation"] == {"schema": "1", "supported": "true", "count": "5"}
    # the agent says it has more than it sent: never end an isolation from a partial list
    partial = parse_status(body.replace(b'count="5"', b'count="300"'))
    assert partial.container_isolation.complete is False
    unsupported = parse_status(
        b'<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        b'<containerIsolation schema="1" supported="false" reason="cgroup v1 (hybrid)"/></cs:computerStatus>'
    )
    assert unsupported.snapshot()["containerIsolation"]["reason"] == "cgroup v1 (hybrid)"
    other_schema = parse_status(
        b'<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        b'<containerIsolation schema="2" supported="true"/></cs:computerStatus>'
    )
    assert other_schema.container_isolation is None and "containerIsolation" not in other_schema.snapshot()


def _parse(inner: str):
    return parse_status(
        f'<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">{inner}</cs:computerStatus>'.encode()
    ).container_isolation


def test_only_a_supported_counted_list_is_complete():
    one = _container()
    assert _parse(f'<containerIsolation schema="1" supported="true" count="1">{one}</containerIsolation>').complete
    for inner in (
        f'<containerIsolation schema="1" count="1">{one}</containerIsolation>',  # no supported
        f'<containerIsolation schema="1" supported="true">{one}</containerIsolation>',  # no count
        f'<containerIsolation schema="1" supported="true" count="2">{one}</containerIsolation>',  # more than sent
        f'<containerIsolation schema="1" supported="true" count="0">{one}</containerIsolation>',  # fewer than sent
        '<containerIsolation schema="1" supported="true" count="0" locked="true" reason="registro ilegível: x"/>',
    ):
        assert _parse(inner).complete is False, inner


def test_enforced_waiting_and_locked_are_read():
    ci = _parse(
        '<containerIsolation schema="1" supported="true" count="2">'
        + _container(enforced="false")
        + _container(CID2, waiting="1800000100")
        + "</containerIsolation>"
    )
    assert [(c.enforced, c.waiting) for c in ci.containers] == [(False, None), (True, 1800000100)]
    locked = parse_status(
        b'<cs:computerStatus xmlns:cs="urn:agent-sensor:mcs:computerstatus:1">'
        b'<containerIsolation schema="1" supported="true" count="0" locked="true" '
        b'reason="registro ileg\xc3\xadvel: json"/>'
        b"</cs:computerStatus>"
    )
    assert locked.container_isolation.locked is True
    assert locked.snapshot()["containerIsolation"] == {
        "schema": "1",
        "supported": "true",
        "reason": "registro ilegível: json",
        "locked": "true",
        "count": "0",
    }


def test_policy_containment_appears_from_the_status_and_is_idempotent(api, gw, ctx):
    xml = _report(_container(source="policy", rule="LNX-REVSHELL-01", expiresAt=_now() + 7200))
    _status(gw, ctx["device"], xml)
    row = _rows(ctx["device"])[CID]
    assert (row.state, row.source, row.rule, row.last_action_id) == ("isolated", "policy", "LNX-REVSHELL-01", None)
    assert row.dropped_egress == 12 and row.exclusions == ["10.20.0.0/16"]
    _status(gw, ctx["device"], xml)
    with session_scope() as db:
        audited = (
            db.execute(
                select(AuditEvent).where(
                    AuditEvent.action == "container.isolation_reported",
                    AuditEvent.target_id == ctx["device"]["device_id"],
                )
            )
            .scalars()
            .all()
        )
    assert len(audited) == 1 and audited[0].detail["source"] == "policy"
    device = api.get(f"/api/devices/{ctx['device']['device_id']}", headers=auth(ctx["viewer"])).json()
    assert device["container_isolation"] == {
        # one container kept isolated: a container host even before any container telemetry
        "container_host": True,
        "containers_seen_at": None,
        "capability": True,
        "supported": True,
        "reason": None,
        "locked": False,
        "isolated_count": 1,
    }


def test_the_containers_tab_is_for_hosts_that_run_containers(api, gw, ctx):
    """No container telemetry and nothing isolated: not a container host (the console hides the tab). A
    container_events row marks it for 30 days; the mark is written at most once an hour."""
    did = ctx["device"]["device_id"]

    def view() -> dict[str, Any]:
        return api.get(f"/api/devices/{did}", headers=auth(ctx["viewer"])).json()["container_isolation"]

    _status(gw, ctx["device"])
    assert view()["container_host"] is False
    now = _now()
    seen = ar.item(
        "container_events",
        {
            "time": str(now),
            "container_id": CID,
            "action": "start",
            "pid": "41",
            "executable": "/usr/sbin/nginx",
            "image": "nginx:1.27",
            "name": "web",
            "eid": "x:1:0",
        },
        now,
    )
    _feed(gw, ctx["device"], [seen], 1)
    first = view()
    assert first["container_host"] is True and first["containers_seen_at"]
    _feed(gw, ctx["device"], [seen], 2)
    assert view()["containers_seen_at"] == first["containers_seen_at"], "not rewritten within the hour"
    with session_scope() as db:
        db.execute(
            update(Device).where(Device.id == uuid.UUID(did)).values(containers_seen_at=utc_now() - timedelta(days=31))
        )
    assert view()["container_host"] is False, "older than the window"


def _age(device, cid: str, seconds: int) -> None:
    with session_scope() as db:
        db.execute(
            update(ContainerIsolation)
            .where(
                ContainerIsolation.device_id == uuid.UUID(device["device_id"]), ContainerIsolation.container_id == cid
            )
            .values(changed_at=utc_now() - timedelta(seconds=seconds))
        )


def test_an_isolation_the_agent_stopped_reporting_ends_with_its_reason(api, gw, ctx):
    _status(gw, ctx["device"], _report(_container(CID, expiresAt=_now() + 400), _container(CID2)))
    _age(ctx["device"], CID, 600)
    _age(ctx["device"], CID2, 600)
    # the deadline passed (within the clock tolerance): expired; the other one vanished: its container is gone
    with session_scope() as db:
        db.execute(
            update(ContainerIsolation)
            .where(ContainerIsolation.container_id == CID)
            .values(expires_at=utc_now() - timedelta(seconds=5))
        )
    _status(gw, ctx["device"], _report())
    rows = _rows(ctx["device"])
    assert (rows[CID].state, rows[CID].ended_reason) == ("not_isolated", "expired")
    assert (rows[CID2].state, rows[CID2].ended_reason) == ("not_isolated", "container_gone")


def test_reconciliation_never_moves_pending_nor_just_confirmed_rows_nor_reads_a_partial_list(api, gw, ctx):
    action_id = _create(api, ctx, {"containerId": CID, "enabled": True}).json()["id"]
    _status(gw, ctx["device"], _report())  # an older status, built before the action ran
    assert _rows(ctx["device"])[CID].state == "isolation_pending"
    _deliver(gw, ctx, action_id)
    _ack(gw, ctx["device"], action_id, {"status": "succeeded", "code": 0})
    _status(gw, ctx["device"], _report())  # within the grace window: not ended
    assert _rows(ctx["device"])[CID].state == "isolated"
    _age(ctx["device"], CID, 600)
    _status(gw, ctx["device"], _report(count=3))  # the agent has more than it sent: no conclusion
    assert _rows(ctx["device"])[CID].state == "isolated"
    _status(gw, ctx["device"], _report(supported="false"))  # nor from a host that lost support
    assert _rows(ctx["device"])[CID].state == "isolated"
    _status(gw, ctx["device"], _report())
    assert _rows(ctx["device"])[CID].state == "not_isolated"


def test_the_timeline_refines_why_it_ended_but_never_the_state(api, gw, ctx):
    _status(gw, ctx["device"], _report(_container()))
    _age(ctx["device"], CID, 600)
    now = _now()
    gone = ar.item(
        "container_events",
        {
            "time": str(now),
            "container_id": CID,
            "action": "isolation_container_gone",
            "pid": "0",
            "executable": "",
            "image": "nginx:1.27",
            "name": "web",
            "eid": "x:9:0",
        },
        now,
    )
    stale = ar.item(
        "container_events",
        {
            "time": str(now - 900),
            "container_id": CID,
            "action": "isolated",
            "pid": "0",
            "executable": "",
            "image": "",
            "name": "",
            "eid": "x:8:0",
        },
        now - 900,
    )
    _feed(gw, ctx["device"], [gone, stale], 1)
    row = _rows(ctx["device"])[CID]
    assert row.state == "isolated" and (row.container_name, row.image) == ("web", "nginx:1.27")
    _status(gw, ctx["device"], _report())
    row = _rows(ctx["device"])[CID]
    assert (row.state, row.ended_reason) == ("not_isolated", "container_gone")


# ------------------------------------------------------------------------------ inventory


def test_inventory_joins_the_lifecycle_with_the_isolation_state(api, gw, ctx):
    now = int(time.time())
    third = "ab" * 32

    def lifecycle(cid: str, action: str, ts: int, name: str = "", image: str = "") -> dict[str, Any]:
        return ar.item(
            "container_events",
            {
                "time": str(ts),
                "container_id": cid,
                "action": action,
                "pid": "900",
                "executable": "/usr/bin/containerd-shim",
                "image": image,
                "name": name,
                "eid": f"x:{cid[:4]}:{ts}",
            },
            ts,
        )

    det = ar.detection("d-ctr", 300, "high", ts=now - 30)
    det["columns"].update(container_id=CID, pod_name="api-7f9c", namespace="prod", container_name="api")
    _feed(
        gw,
        ctx["device"],
        [
            lifecycle(CID, "start", now - 300, "api", "registry.example/api:2.1"),
            lifecycle(CID, "isolated", now - 100),
            lifecycle(CID2, "start", now - 200, "worker", "worker:1"),
            lifecycle(CID2, "stop", now - 50),
            det,
        ],
        1,
    )
    _status(gw, ctx["device"], _report(_container(CID)))
    # isolated long ago, outside the window: still listed
    with session_scope() as db:
        db.add(
            ContainerIsolation(
                tenant_id=ctx["tenant"],
                device_id=uuid.UUID(ctx["device"]["device_id"]),
                container_id=third,
                state="isolated",
                source="policy",
                exclusions=[],
                changed_at=utc_now() - timedelta(days=20),
                created_at=utc_now() - timedelta(days=20),
            )
        )
    r = api.get(f"/api/devices/{ctx['device']['device_id']}/containers", headers=auth(ctx["viewer"]))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["datalake_available"] is True and body["isolated_count"] == 2 and body["window_days"] == 7
    by_id = {i["container_id"]: i for i in body["items"]}
    api_ctr = by_id[CID]
    assert (api_ctr["name"], api_ctr["image"], api_ctr["short_id"]) == ("api", "registry.example/api:2.1", CID[:12])
    assert (api_ctr["pod"], api_ctr["namespace"], api_ctr["running"]) == ("api-7f9c", "prod", True)
    assert api_ctr["state"] == "isolated" and api_ctr["isolation"]["runtime"] == "docker"
    assert by_id[CID2]["running"] is False and by_id[CID2]["state"] == "not_isolated"
    assert by_id[third]["state"] == "isolated" and by_id[third]["last_seen"] is None
    isolated = api.get(
        f"/api/devices/{ctx['device']['device_id']}/containers",
        params={"state": "isolated"},
        headers=auth(ctx["viewer"]),
    ).json()["items"]
    assert {i["container_id"] for i in isolated} == {CID, third}
    running = api.get(
        f"/api/devices/{ctx['device']['device_id']}/containers",
        params={"running": "true"},
        headers=auth(ctx["viewer"]),
    ).json()["items"]
    assert [i["container_id"] for i in running] == [CID]
    # another tenant sees nothing of this device
    stranger_tenant = make_tenant()
    _, stranger = make_user(stranger_tenant, "admin")
    r = api.get(f"/api/devices/{ctx['device']['device_id']}/containers", headers=auth(login(api, stranger)))
    assert r.status_code == 404


def test_inventory_survives_the_data_lake_being_down(api, gw, ctx, monkeypatch):
    _status(gw, ctx["device"], _report(_container()))

    def down(*_a, **_k):
        raise ApiError(503, "datalake_unavailable", "down")

    monkeypatch.setattr(container_isolation, "seen_containers", down)
    body = api.get(f"/api/devices/{ctx['device']['device_id']}/containers", headers=auth(ctx["viewer"])).json()
    assert body["datalake_available"] is False and [i["container_id"] for i in body["items"]] == [CID]


# ------------------------------------------------------------------------------ review fixes


def test_a_late_result_of_an_older_action_stays_in_its_history(api, gw, ctx):
    """Isolate (A) then release (B), both delivered; B's success arrives first, A's afterwards: the row follows B."""
    a = _create(api, ctx, {"containerId": CID, "enabled": True}).json()["id"]
    b = _create(api, ctx, {"containerId": CID, "enabled": False}).json()["id"]
    _sign(a)
    _sign(b)
    _poll(gw, ctx["device"])
    _ack(gw, ctx["device"], b, {"status": "succeeded", "code": 0})
    assert _rows(ctx["device"])[CID].state == "not_isolated"
    _ack(gw, ctx["device"], a, {"status": "succeeded", "code": 0})
    row = _rows(ctx["device"])[CID]
    assert (row.state, str(row.last_action_id), row.ended_reason) == ("not_isolated", b, "released")
    assert api.get(f"/api/actions/{a}", headers=auth(ctx["viewer"])).json()["state"] == "succeeded"
    # and an older failure never rolls the newer outcome back either
    c = _create(api, ctx, {"containerId": CID, "enabled": True}).json()["id"]
    d = _create(api, ctx, {"containerId": CID, "enabled": True, "exclusions": ["10.40.0.0/16"]}).json()["id"]
    _sign(c)
    _sign(d)
    _poll(gw, ctx["device"])
    _ack(gw, ctx["device"], d, {"status": "succeeded", "code": 0})
    _ack(gw, ctx["device"], c, {"status": "failed", "code": 1})
    row = _rows(ctx["device"])[CID]
    assert (row.state, str(row.last_action_id), row.exclusions) == ("isolated", d, ["10.40.0.0/16"])


def _seed(ctx, n: int, *, state: str, age_days: int = 0, start: int = 0) -> None:
    now = utc_now() - timedelta(days=age_days)
    with session_scope() as db:
        for i in range(start, start + n):
            db.add(
                ContainerIsolation(
                    tenant_id=ctx["tenant"],
                    device_id=uuid.UUID(ctx["device"]["device_id"]),
                    container_id=f"{i:064x}",
                    state=state,
                    source="console",
                    exclusions=[],
                    changed_at=now,
                    created_at=now,
                )
            )


def test_rows_per_device_are_bounded_and_old_ended_ones_pruned(api, gw, ctx):
    # ended more than 30 days ago: pruned by the next status
    _seed(ctx, 5, state="not_isolated", age_days=40)
    _status(gw, ctx["device"], _report())
    assert _rows(ctx["device"]) == {}
    # at the row limit: the oldest ended rows make room; isolated rows never go
    limit = container_isolation.MAX_ROWS
    _seed(ctx, limit - 10, state="not_isolated", age_days=2)
    _seed(ctx, 10, state="isolated", start=limit)
    _status(gw, ctx["device"], _report(*(_container(f"{limit + i:064x}") for i in range(10)), _container(CID)))
    rows = _rows(ctx["device"])
    assert len(rows) == limit and rows[CID].state == "isolated"
    assert sum(1 for r in rows.values() if r.state == "isolated") == 11
    assert f"{0:064x}" not in rows  # the oldest ended row made room


def test_the_status_never_adds_more_isolated_rows_than_the_agent_holds(api, gw, ctx):
    _seed(ctx, container_isolation.MAX_ISOLATED, state="isolated")
    _status(gw, ctx["device"], _report(_container(CID), count=1))
    assert CID not in _rows(ctx["device"])


def test_creating_the_row_twice_never_fails_on_the_unique_key(api, gw, ctx):
    """The row is created with INSERT … ON CONFLICT DO NOTHING: a concurrent creator (here, the same call twice in
    one transaction, and a row the status created in between) gets the existing row instead of a 500."""
    from openedr.models import Device

    with session_scope() as db:
        device = db.get(Device, uuid.UUID(ctx["device"]["device_id"]))
        first = container_isolation._insert_row(db, device, CID, "console", utc_now())
        again = container_isolation._insert_row(db, device, CID, "policy", utc_now())
        assert first is again and again.source == "console"
    _status(gw, ctx["device"], _report(_container(CID2)))
    assert _create(api, ctx, {"containerId": CID2, "enabled": False}).status_code == 201
    assert set(_rows(ctx["device"])) == {CID, CID2}


def test_enforced_and_waiting_are_kept_and_shown(api, gw, ctx):
    since = _now() - 30
    _status(gw, ctx["device"], _report(_container(enforced="false"), _container(CID2, waiting=str(since))))
    rows = _rows(ctx["device"])
    assert (rows[CID].state, rows[CID].enforced) == ("isolated", False)
    assert rows[CID2].waiting_since is not None and int(rows[CID2].waiting_since.timestamp()) == since
    items = {
        i["container_id"]: i["isolation"]
        for i in api.get(f"/api/devices/{ctx['device']['device_id']}/containers", headers=auth(ctx["viewer"])).json()[
            "items"
        ]
    }
    assert items[CID]["enforced"] is False and items[CID]["waiting_since"] is None
    assert items[CID2]["enforced"] is True and items[CID2]["waiting_since"] is not None
    # reapplied: the next status says enforced again
    _status(gw, ctx["device"], _report(_container(), _container(CID2)))
    rows = _rows(ctx["device"])
    assert rows[CID].enforced is True and rows[CID2].waiting_since is None


def test_a_locked_registry_is_an_error_and_is_not_reconciled(api, gw, ctx):
    _status(gw, ctx["device"], _report(_container()))
    _age(ctx["device"], CID, 600)
    locked = (
        f'{CAPS}<containerIsolation schema="1" supported="true" count="0" locked="true" '
        'reason="registro ilegível: estado.json"/>'
    )
    _status(gw, ctx["device"], locked)
    assert _rows(ctx["device"])[CID].state == "isolated"  # nothing ended from a locked report
    device = api.get(f"/api/devices/{ctx['device']['device_id']}", headers=auth(ctx["viewer"])).json()
    assert device["container_isolation"]["locked"] is True
    assert device["container_isolation"]["reason"] == "registro ilegível: estado.json"
    r = _create(api, ctx, {"containerId": CID, "enabled": False})
    assert r.status_code == 409 and r.json()["error"]["code"] == "container_isolation_locked"
    assert "estado.json" in r.json()["error"]["message"]
