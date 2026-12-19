"""The agent's lifecycle notices are the device's activity, not alerts (openedr/device_activity.py, migration 0078).

Lab, 19/12/2026: every agent update left, per Linux host, 7 informational "alerts", all legitimate (the install window
opened twice and closed once, four components stopped by systemd for the published update). They go to the device's
activity now: no alert, readable on the device (console API) and by the SIEM collector. Everything that is not the
platform's own authorized lifecycle still alerts with the severity it always had.
"""

import importlib.util
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from alembic import command
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from openedr import alerts, device_activity
from openedr.alerts import FeedRow
from openedr.cli import _alembic
from openedr.db import session_scope
from openedr.models import Alert, AlertHistory, Device, DeviceActivity, DeviceUpdateStatus, Tenant
from openedr.timeutil import iso, utc_now
from tests import agent_rows as ar
from tests.conftest import auth, enroll, feed_request, login, make_enrollment_token, make_tenant, make_user
from tests.test_policy_migration import scratch  # noqa: F401 - pytest fixture

ROOT = Path(__file__).resolve().parents[2]
VERSION = "3.3.0-dev.990"
COMPONENTS = ("agentd", "onaccess", "responder", "isolation_watchdog")


def _window(alert_id: str, ts: int, state: str = "aberta", severity: str = "informational") -> dict[str, Any]:
    """The agent's notice (17_sensor_wire/install_window.rs ``window_alert``), as the lab got it."""
    row = ar.detection(alert_id, 66896, severity, name=f"Janela de instalação autorizada {state}", mitre="", ts=ts)
    reason = "motivo=instalador_saiu " if state == "fechada" else ""
    describe = (
        f"janela de instalação autorizada {state}: pid=66896 op=promote versão={VERSION} "
        + ("unit=sensor-promote.service até=1766150000" if state == "aberta" else "")
    ).strip()
    row["columns"].update(
        policy_id="SENSOR-INSTALL-WINDOW",
        details=f"estado={state} {reason}{describe}",
        subject=f"promote:{VERSION}",
        exe="/opt/sensor-spl/bin/sensor-installer",
    )
    return row


def _stop(alert_id: str, ts: int, component: str, tokens: str) -> dict[str, Any]:
    """A component's last gasp (contract §18.3), with the anti-tamper fields only in ``details``, as the lab got it."""
    row = ar.detection(alert_id, 812, "high", name="SENSOR-STOPPING", mitre="T1562.001", exe="/x", ts=ts)
    row["columns"].update(
        policy_id="SENSOR-STOPPING",
        details=(
            f"sinal=15 (SIGTERM) remetente_pid=1 remetente_uid=0 comm=systemd via_systemd=true componente={component} "
            f"{tokens}"
        ),
        subject="systemd",
    )
    return row


AUTHORIZED = "autorizado=true base=installer autorizacao=promote"


def _update_rows(prefix: str, at: int) -> list[dict[str, Any]]:
    """What one agent update sent (lab-linux, 19/12/2026): 2 windows opened, 4 authorized stops, the window closed."""
    rows = [_window(f"{prefix}-w1", at), _window(f"{prefix}-w2", at + 1)]
    rows += [_stop(f"{prefix}-s{i}", at + 2 + i, comp, AUTHORIZED) for i, comp in enumerate(COMPONENTS)]
    rows.append(_window(f"{prefix}-w3", at + 40, "fechada"))
    return rows


def _published_update(device: uuid.UUID, tenant: uuid.UUID) -> None:
    with session_scope() as db:
        db.add(DeviceUpdateStatus(device_id=device, tenant_id=tenant, pending_version=VERSION, update_now="pending"))


def _ingest(tenant: uuid.UUID, device: uuid.UUID, rows: list[dict[str, Any]]) -> int:
    feed = [
        FeedRow("detections", r["columns"], r["columns"]["alert_id"], datetime.fromtimestamp(r["timestamp"], UTC))
        for r in rows
    ]
    with session_scope() as db:
        return alerts.ingest(db, tenant, device, feed)


def _device(tenant: uuid.UUID, hostname: str) -> uuid.UUID:
    with session_scope() as db:
        d = Device(tenant_id=tenant, hostname=hostname, last_seen_at=utc_now(), status_snapshot={})
        db.add(d)
        db.flush()
        return d.id


def _alerts(device: uuid.UUID) -> dict[str, Alert]:
    with session_scope() as db:
        rows = db.execute(select(Alert).where(Alert.device_id == device)).scalars().all()
        for a in rows:
            db.expunge(a)
        return {a.event_id: a for a in rows}


def _activity(device: uuid.UUID) -> dict[str, DeviceActivity]:
    with session_scope() as db:
        rows = db.execute(select(DeviceActivity).where(DeviceActivity.device_id == device)).scalars().all()
        for a in rows:
            db.expunge(a)
        return {a.event_id: a for a in rows}


def _send(gw, device: dict[str, Any], rows: list[dict[str, Any]], number: int) -> None:
    body, headers = feed_request(device, rows, batch_id=number)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202 and r.json()["invalid"] == 0, r.text


# ------------------------------------------------------------------------------ authorized: the device's activity


def test_an_agent_update_leaves_no_alert_and_seven_notices_on_the_device(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant), hostname="lab-linux-01")
    device_id = uuid.UUID(device["device_id"])
    _published_update(device_id, tenant)
    at = int(time.time()) - 120
    rows = _update_rows("up", at)
    _send(gw, device, rows, 1)
    assert _alerts(device_id) == {}
    # Through the gateway the event id is the data lake's: by the agent's key (the stop's is per component and window).
    got = {a.summary.get("component") or a.external_id: a for a in _activity(device_id).values()}
    assert len(got) == 7
    kinds = sorted(a.kind for a in got.values())
    assert kinds == ["authorized_stop"] * 4 + ["install_window"] * 3
    stop = got["agentd"]
    assert stop.title == "Parada autorizada do agente: agentd por systemd (atualização publicada pela plataforma)"
    assert stop.summary["authorization_check"] == "platform_update" and stop.alert_id is None
    window = got["up-w1"]
    assert window.event_id and window.event_id != "up-w1"
    assert window.title == "Janela de instalação autorizada aberta" and window.policy_id == "SENSOR-INSTALL-WINDOW"
    assert "update_in_progress" in window.summary
    # A redelivered batch (same agent events) never doubles them.
    _send(gw, device, rows, 2)
    assert len(_activity(device_id)) == 7 and _alerts(device_id) == {}

    # The console reads them on the device, newest first, with the window's and the stop's fields; the alert queue
    # does not have them.
    analyst = auth(login(api, make_user(tenant, "analyst")[1]))
    page = api.get(f"/api/devices/{device_id}/activity", headers=analyst)
    assert page.status_code == 200, page.text
    items = page.json()["items"]
    assert len(items) == 7 and page.json()["next_cursor"] is None
    assert items[0]["title"] == "Janela de instalação autorizada fechada"
    assert items[0]["window"] == {
        "state": "fechada",
        "reason": "instalador_saiu",
        "installer_pid": "66896",
        "operation": "promote",
        "version": VERSION,
    }
    opened = next(i for i in items if i["external_id"] == "up-w1")
    assert opened["window"]["unit"] == "sensor-promote.service" and opened["window"]["until"] == "1766150000"
    stops = [i for i in items if i["kind"] == "authorized_stop"]
    stopped = next(i for i in stops if i["stop"]["component"] == "isolation_watchdog")
    assert stopped["external_id"].startswith("SENSOR-STOPPING:authorized:isolation_watchdog:")
    assert stopped["stop"]["authorized"] == "true" and stopped["stop"]["authorization_check"] == "platform_update"
    assert api.get("/api/alerts", params={"device_id": str(device_id)}, headers=analyst).json()["items"] == []
    # Keyset pages and the kind filter.
    first = api.get(f"/api/devices/{device_id}/activity", params={"limit": 4}, headers=analyst).json()
    assert len(first["items"]) == 4 and first["next_cursor"]
    rest = api.get(
        f"/api/devices/{device_id}/activity", params={"limit": 4, "cursor": first["next_cursor"]}, headers=analyst
    ).json()
    assert len(rest["items"]) == 3 and rest["next_cursor"] is None
    assert {i["id"] for i in first["items"]} | {i["id"] for i in rest["items"]} == {i["id"] for i in items}
    windows = api.get(f"/api/devices/{device_id}/activity", params={"kind": "install_window"}, headers=analyst)
    assert [i["kind"] for i in windows.json()["items"]] == ["install_window"] * 3
    bad = api.get(f"/api/devices/{device_id}/activity", params={"cursor": "nope"}, headers=analyst)
    assert bad.status_code == 400
    # Another tenant's device answers like an unknown one.
    other = auth(login(api, make_user(make_tenant(), "analyst")[1]))
    assert api.get(f"/api/devices/{device_id}/activity", headers=other).status_code == 404

    # The SIEM collector exports them (alerts:read), with the device's name and platform; not as alerts.
    admin = auth(login(api, make_user(tenant, "admin")[1]))
    created = api.post("/api/service-accounts", headers=admin, json={"name": "SIEM", "scopes": ["alerts:read"]})
    token = auth(created.json()["token"])
    window_q = {"from": iso(utc_now() - timedelta(minutes=5)), "to": iso(utc_now() + timedelta(seconds=2))}
    siem = api.get("/api/integrations/v1/device-activity", headers=token, params={**window_q, "limit": 5})
    assert siem.status_code == 200, siem.text
    assert len(siem.json()["items"]) == 5 and siem.json()["next_cursor"]
    tail = api.get(
        "/api/integrations/v1/device-activity",
        headers=token,
        params={**window_q, "limit": 5, "cursor": siem.json()["next_cursor"]},
    ).json()
    exported = siem.json()["items"] + tail["items"]
    assert len(exported) == 7 and tail["next_cursor"] is None
    assert {i["hostname"] for i in exported} == {"lab-linux-01"} and {i["device_os"] for i in exported} == {"linux"}
    assert api.get("/api/integrations/v1/alerts", headers=token, params=window_q).json()["items"] == []
    events_only = api.post(
        "/api/service-accounts", headers=admin, json={"name": "ev", "scopes": ["events:read"], "feeds": ["detections"]}
    )
    assert events_only.status_code == 201, events_only.text
    denied = api.get("/api/integrations/v1/device-activity", headers=auth(events_only.json()["token"]), params=window_q)
    assert denied.status_code == 403


def test_a_maintenance_window_stop_and_the_window_without_an_update_are_activity_too():
    """``platform_token`` (a window the console signed) is confirmed by the platform as well; an install window with
    no update the platform knows of is still the agent's validated window (a repair): activity, with the evidence
    empty."""
    from openedr.models import MaintenanceToken

    tenant = make_tenant()
    device = _device(tenant, "maint")
    now = utc_now()
    with session_scope() as db:
        db.add(
            MaintenanceToken(
                tenant_id=tenant,
                device_id=device,
                purpose="maintenance",
                reason="troca de kernel",
                not_before=now - timedelta(minutes=30),
                not_after=now + timedelta(minutes=60),
                state="signed",
            )
        )
    at = int(now.timestamp()) - 60
    created = _ingest(
        tenant,
        device,
        [
            _stop("mt-1", at, "agentd", "autorizado=true base=token autorizacao=maintenance"),
            _window("mt-2", at + 1),
        ],
    )
    assert created == 0 and _alerts(device) == {}
    got = _activity(device)
    assert got["mt-1"].summary["authorization_check"] == "platform_token"
    assert got["mt-1"].title.endswith("(janela de manutenção emitida pela console)")
    assert got["mt-2"].summary["update_in_progress"] == ""


def test_a_confirmed_stop_still_explains_what_settles_after_the_update():
    """The settling window (15 min after a confirmed update stop) reads its anchors from the activity now: a sensor
    down after the update is still labelled and MEDIUM, in the same batch or in a later one."""
    tenant = make_tenant()
    device = _device(tenant, "settle")
    _published_update(device, tenant)
    at = int(utc_now().timestamp()) - 3600
    _ingest(tenant, device, [_stop("se-1", at, "agentd", AUTHORIZED)])
    assert "se-1" in _activity(device) and _alerts(device) == {}
    down = ar.detection("se-2", 52126, "high", name="SENSOR-DOWN", mitre="T1562.001", exe="/x", ts=at + 160)
    down["columns"].update(
        policy_id="SENSOR-DOWN", details="motivo=unresponsive unit=sensor-ebpf.service calado_s=31 ativo=active"
    )
    _ingest(tenant, device, [down])
    got = _alerts(device)["se-2"]
    assert got.severity == "medium" and got.title.endswith(" (logo após atualização publicada)")
    assert got.summary["after_platform_update"] == iso(datetime.fromtimestamp(at, UTC))


# ------------------------------------------------------------------------------ not authorized: still alerts


def test_everything_that_is_not_the_platforms_own_lifecycle_still_alerts_with_its_severity():
    tenant = make_tenant()
    device = _device(tenant, "attack")
    at = int(utc_now().timestamp()) - 300
    intent = ar.detection("na-tamper", 4242, "high", name="SENSOR-TAMPER-STOP", mitre="T1562.001", ts=at + 6)
    intent["columns"].update(
        policy_id="SENSOR-TAMPER-STOP",
        details="categoria=stop operacao=stop alvo=sensor-agentd.service via=systemctl autorizado=false base=none",
    )
    down = ar.detection("na-down", 52126, "high", name="SENSOR-DOWN", mitre="T1562.001", exe="/x", ts=at + 7)
    down["columns"].update(policy_id="SENSOR-DOWN", details="motivo=stopped unit=sensor-ebpf.service calado_s=31")
    rows = [
        # Nobody authorized it.
        _stop("na-unauth", at, "agentd", "autorizado=false base=none autorizacao=- nota=sem_autorizacao"),
        # Authorized only by the host (no update published, no maintenance window): the installer base root can forge.
        _stop("na-host", at + 1, "onaccess", AUTHORIZED),
        # The host shutting down (checked later by the boot id).
        _stop("na-shut", at + 2, "responder", "autorizado=false base=none estado_sistema=desligando"),
        intent,
        down,
        # A window notice in a state the agent never sends today, or sent with another severity.
        _window("na-refused", at + 8, state="recusada"),
        _window("na-loud", at + 9, severity="high"),
    ]
    expected = {v["event_id"]: (v["severity"], v["title"]) for v in alerts.candidates(_feed(rows))}
    _ingest(tenant, device, rows)
    got = _alerts(device)
    assert _activity(device) == {}
    assert {k: (a.severity, a.title) for k, a in got.items() if k != "na-shut"} == {
        k: v for k, v in expected.items() if k != "na-shut"
    }
    assert got["na-unauth"].severity == "critical"
    assert got["na-host"].severity == "medium" and got["na-host"].summary["authorization_check"] == "unverified"
    assert got["na-tamper"].severity == "high" and got["na-down"].severity == "high"
    assert got["na-refused"].policy_id == got["na-loud"].policy_id == "SENSOR-INSTALL-WINDOW"
    assert got["na-loud"].severity == "high"
    # The host shutdown is its own LOW alert, as before.
    assert (got["na-shut"].severity, got["na-shut"].summary["host_shutdown"]) == ("low", "true")
    assert all(a.status == "new" for a in got.values())


def test_a_confirmed_stop_or_a_window_with_a_bad_device_signature_stays_an_alert():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from openedr.models import DeviceIdentity

    tenant = make_tenant()
    device = _device(tenant, "forged")
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    with session_scope() as db:
        db.add(DeviceIdentity(device_id=device, tenant_id=tenant, public_key=pub, key_source="enroll"))
    _published_update(device, tenant)
    at = int(utc_now().timestamp()) - 60
    forged_stop = _stop("bs-1", at, "agentd", AUTHORIZED)
    forged_window = _window("bs-2", at + 1)
    for row in (forged_stop, forged_window):
        row["columns"].update(device_sig="ab" * 64, device_key=pub, event_ts=str(at))
    _ingest(tenant, device, [forged_stop, forged_window])
    got = _alerts(device)
    assert _activity(device) == {}
    assert got["bs-1"].summary["device_signature"] == "invalid"
    assert (got["bs-1"].severity, got["bs-1"].summary["authorization_check"]) == ("medium", "unverified")
    assert got["bs-2"].summary["device_signature"] == "invalid" and got["bs-2"].severity == "informational"


def _feed(rows: list[dict[str, Any]]) -> list[FeedRow]:
    return [
        FeedRow("detections", r["columns"], r["columns"]["alert_id"], datetime.fromtimestamp(r["timestamp"], UTC))
        for r in rows
    ]


def test_lifecycle_kind_fails_closed():
    window = {"details": "estado=aberta janela de instalação autorizada aberta: pid=1 op=promote"}
    assert alerts.lifecycle_kind("SENSOR-INSTALL-WINDOW", "informational", window) == "install_window"
    assert alerts.lifecycle_kind("SENSOR-INSTALL-WINDOW", "low", window) == ""
    assert alerts.lifecycle_kind("SENSOR-INSTALL-WINDOW", "informational", {"details": "estado=recusada"}) == ""
    assert alerts.lifecycle_kind("SENSOR-INSTALL-WINDOW", "informational", {"details": "aberta"}) == ""
    stop = {"authorized": "true", "authorization_check": "platform_update"}
    assert alerts.lifecycle_kind("SENSOR-STOPPING", "informational", stop) == "authorized_stop"
    assert alerts.lifecycle_kind("SENSOR-STOPPING", "informational", {**stop, "authorized": "false"}) == ""
    assert alerts.lifecycle_kind("SENSOR-STOPPING", "medium", {**stop, "authorization_check": "unverified"}) == ""
    assert alerts.lifecycle_kind("SENSOR-STOPPING", "low", {**stop, "host_shutdown": "true"}) == ""
    assert alerts.lifecycle_kind("SENSOR-STOPPING", "informational", {**stop, "device_signature": "key_mismatch"}) == ""
    assert alerts.lifecycle_kind("SENSOR-DOWN", "informational", stop) == ""
    assert alerts.lifecycle_kind("SENSOR-TAMPER-STOP", "informational", stop) == ""
    assert device_activity.window_fields("estado=fechada motivo=expirada x: pid=7 versão=1.2") == {
        "state": "fechada",
        "reason": "expirada",
        "installer_pid": "7",
        "version": "1.2",
    }


# ------------------------------------------------------------------------------ the alerts already stored (0078)


def _migration():
    path = ROOT / "backend/migrations/versions/0078_device_activity.py"
    spec = importlib.util.spec_from_file_location("mig0078", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_0078_moves_the_stored_notices_and_resolves_the_open_ones(scratch):  # noqa: F811
    cfg = _alembic()
    command.upgrade(cfg, "0077")
    engine = create_engine(scratch)
    now = utc_now()
    confirmed = {"authorized": "true", "authorization_check": "platform_update", "authorized_by": "installer"}
    opened = {"details": "estado=aberta janela de instalação autorizada aberta: pid=1 op=promote"}
    cases: dict[str, tuple[str, str, str, dict[str, Any], bool]] = {
        # key: (policy, severity, status, summary, deleted) -> moved?
        "win-new": ("SENSOR-INSTALL-WINDOW", "informational", "new", opened, False),
        "win-done": ("SENSOR-INSTALL-WINDOW", "informational", "resolved", opened, False),
        "win-high": ("SENSOR-INSTALL-WINDOW", "high", "new", opened, False),
        "win-gone": ("SENSOR-INSTALL-WINDOW", "informational", "new", opened, True),
        "stop-new": ("SENSOR-STOPPING", "informational", "new", confirmed, False),
        "stop-token": (
            "SENSOR-STOPPING",
            "informational",
            "in_progress",
            {**confirmed, "authorization_check": "platform_token"},
            False,
        ),
        "stop-host": ("SENSOR-STOPPING", "medium", "new", {**confirmed, "authorization_check": "unverified"}, False),
        "stop-bad": ("SENSOR-STOPPING", "informational", "new", {**confirmed, "device_signature": "invalid"}, False),
        "stop-unauth": ("SENSOR-STOPPING", "critical", "new", {"authorized": "false"}, False),
    }
    moved = {"win-new", "win-done", "stop-new", "stop-token"}
    with Session(engine) as db:
        tenant = Tenant(slug="acme", name="Acme")
        db.add(tenant)
        db.flush()
        device = Device(tenant_id=tenant.id, hostname="h-1")
        db.add(device)
        db.flush()
        for key, (policy, severity, status, summary, deleted) in cases.items():
            db.add(
                Alert(
                    tenant_id=tenant.id,
                    device_id=device.id,
                    source="detection",
                    external_id=key,
                    group_key=policy,
                    severity=severity,
                    severity_rank=1,
                    title=key,
                    policy_id=policy,
                    mitre=[],
                    status=status,
                    summary=summary,
                    raw={},
                    event_id=key,
                    observed_at=now,
                    deleted_at=now if deleted else None,
                )
            )
        db.commit()

    def stored() -> dict[str, tuple[str, str | None]]:
        with Session(engine) as db:
            rows = db.execute(text("SELECT external_id, status, resolution FROM alert")).all()
            return {r[0]: (r[1], r[2]) for r in rows}

    command.upgrade(cfg, "0078")
    after = stored()
    resolution = _migration().RESOLUTION
    for key, (_, _, status, _, _) in cases.items():
        expected = ("resolved", resolution) if key in ("win-new", "stop-new") else (status, None)
        assert after[key] == expected, key
    with Session(engine) as db:
        activity = db.execute(text("SELECT external_id, kind, alert_id FROM device_activity")).all()
        history = db.execute(
            text("SELECT a.external_id, h.actor, h.change FROM alert_history h JOIN alert a ON a.id = h.alert_id")
        ).all()
        ids = dict(db.execute(text("SELECT external_id, id FROM alert")).all())
    assert {r[0] for r in activity} == moved
    assert {r[0]: r[1] for r in activity}["stop-token"] == "authorized_stop"
    assert all(r[2] == ids[r[0]] for r in activity)
    assert {(r[0], r[1]) for r in history} == {
        ("win-new", "system:agent-lifecycle"),
        ("stop-new", "system:agent-lifecycle"),
    }
    assert all(r[2] == {"status": ["new", "resolved"], "moved_to": "device_activity"} for r in history)
    # Again: nothing new to copy, nothing left to resolve.
    module = _migration()
    with engine.begin() as conn:
        conn.execute(text(module.COPY))
        conn.execute(text(module.RESOLVE), {"resolution": module.RESOLUTION})
    assert stored() == after
    with Session(engine) as db:
        assert db.execute(text("SELECT count(*) FROM device_activity")).scalar_one() == len(moved)
        assert db.execute(text("SELECT count(*) FROM alert_history")).scalar_one() == 2
    command.downgrade(cfg, "0077")
    with Session(engine) as db:
        assert db.execute(text("SELECT to_regclass('device_activity')")).scalar_one() is None
    assert stored() == after  # the history stays
    engine.dispose()


def test_the_migration_freezes_the_same_rule_as_the_ingest():
    """The migration's SQL selects exactly what :func:`openedr.alerts.lifecycle_kind` diverts (frozen copy)."""
    sql = _migration().LIFECYCLE
    for needle in (
        "'SENSOR-INSTALL-WINDOW'",
        "'informational'",
        "estado=(aberta|fechada)",
        "'SENSOR-STOPPING'",
        "'platform_update', 'platform_token'",
        "'invalid', 'key_mismatch'",
        "host_shutdown",
        "deleted_at IS NULL",
    ):
        assert needle in sql, needle
    assert set(alerts.LIFECYCLE_CHECK_LABEL) == {"platform_update", "platform_token"}
    assert alerts.INSTALL_WINDOW_STATES == ("aberta", "fechada")


def test_history_of_a_stop_confirmed_late_is_kept_and_reachable():
    """A stop stored MEDIUM (no evidence yet) and confirmed by the version change: the alert keeps its history and
    links to the activity; one already under analysis is not closed behind the analyst's back."""
    from openedr.gateway.app import _store_update_status

    tenant = make_tenant()
    device = _device(tenant, "late")
    now = utc_now()
    at = int(now.timestamp()) - 60
    _ingest(tenant, device, [_stop("lt-1", at, "agentd", AUTHORIZED), _stop("lt-2", at + 1, "onaccess", AUTHORIZED)])
    stored = _alerts(device)
    assert {stored["lt-1"].severity, stored["lt-2"].severity} == {"medium"}
    with session_scope() as db:
        db.get(Alert, stored["lt-2"].id).status = "in_progress"
    with session_scope() as db:
        _store_update_status(db, db.get(Device, device), {"agentVersion": "3.2.0"}, now - timedelta(minutes=5))
    with session_scope() as db:
        _store_update_status(db, db.get(Device, device), {"agentVersion": VERSION}, now)
    got = _alerts(device)
    assert got["lt-1"].status == "resolved" and got["lt-2"].status == "in_progress"
    assert {got["lt-1"].severity, got["lt-2"].severity} == {"informational"}
    notices = _activity(device)
    assert {k: n.alert_id for k, n in notices.items()} == {"lt-1": got["lt-1"].id, "lt-2": got["lt-2"].id}
    with session_scope() as db:
        changes = db.execute(select(AlertHistory.change).where(AlertHistory.alert_id == got["lt-2"].id)).scalars()
        [change] = list(changes)
    assert change["moved_to"] == "device_activity" and "status" not in change
