"""Sensor silenced (docs/features/sensor-silenciado.md): the platform's dead-man's switch (``openedr/silence.py``),
the anti-tamper fields of ``SENSOR-STOPPING`` and the ``SENSOR-TAMPER-*`` alerts (``openedr/alerts.py``), the
``silenced`` presence rule of device health and its SQL twin, the alert category and the tenant thresholds."""

import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from openedr import alerts, device_health, mfa, silence
from openedr.alerts import FeedRow, candidates
from openedr.db import session_scope
from openedr.models import (
    Alert,
    AlertHistory,
    AlertNote,
    AuditEvent,
    Device,
    DeviceActivity,
    DeviceIdentity,
    DeviceUpdateStatus,
    MaintenanceToken,
    Tenant,
    User,
)
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now
from tests import agent_rows as ar
from tests.conftest import (
    auth,
    enroll,
    feed_request,
    login,
    make_enrollment_token,
    make_tenant,
    make_user,
    set_presence,
)

MIN = timedelta(minutes=1)


def _device(tenant: uuid.UUID, quiet: timedelta, hostname: str = "srv-01", **extra: Any) -> uuid.UUID:
    now = utc_now()
    with session_scope() as db:
        d = Device(
            tenant_id=tenant,
            hostname=hostname,
            last_seen_at=now - quiet,
            last_status_at=now - quiet,
            status_snapshot={},
            **extra,
        )
        db.add(d)
        db.flush()
        return d.id


def _run(tenant: uuid.UUID, now: datetime | None = None) -> silence.Result:
    with session_scope() as db:
        return silence.run(db, now or utc_now(), [tenant])


def _silenced_alerts(device_id: uuid.UUID) -> list[Alert]:
    with session_scope() as db:
        rows = db.execute(
            select(Alert).where(Alert.device_id == device_id, Alert.policy_id == alerts.SENSOR_SILENCED)
        ).scalars()
        out = list(rows)
        for a in out:
            db.expunge(a)
        return out


def _get(device_id: uuid.UUID) -> Device:
    with session_scope() as db:
        d = db.get(Device, device_id)
        db.expunge(d)
        return d


def _health(device_id: uuid.UUID, now: datetime | None = None) -> tuple[str, str, list[str]]:
    """(Python state, SQL state, reasons)."""
    now = now or utc_now()
    timeout = get_settings().presence_timeout_s
    with session_scope() as db:
        d = db.get(Device, device_id)
        h = device_health.evaluate(d, now, timeout)
        sql = db.execute(select(device_health.state_expr(now, timeout)).where(Device.id == device_id)).scalar_one()
        return h.state, sql, h.reasons


def _talk(device_id: uuid.UUID, at: datetime | None = None) -> None:
    with session_scope() as db:
        db.get(Device, device_id).last_seen_at = at or utc_now()


# ------------------------------------------------------------------------------ opening an episode


def test_a_quiet_server_raises_one_high_alert_and_turns_bad():
    tenant = make_tenant()
    quiet = _device(tenant, 11 * MIN, "srv-quiet")
    recent = _device(tenant, 9 * MIN, "srv-recent")
    assert _run(tenant).opened == 1
    [alert] = _silenced_alerts(quiet)
    assert (alert.severity, alert.source, alert.mitre) == ("high", "platform", ["T1685"])  # ATT&CK v20.1
    assert alert.title == "Sensor silenciado: sem contato com a plataforma há mais de 10 min"
    assert alert.summary["device_kind"] == "server" and alert.summary["silence_state"] == "silenced"
    assert alert.status == "new"
    d = _get(quiet)
    assert d.silenced_kind == "server" and d.silence_alert_id == alert.id
    assert d.silenced_since is not None
    assert _silenced_alerts(recent) == []
    # Health: bad at once (not after 24 h), Python and SQL agree.
    py, sql, reasons = _health(quiet)
    assert (py, sql) == ("bad", "bad") and reasons[0] == "silenced"
    # Idempotent: the next cycles open nothing more.
    assert _run(tenant).opened == 0
    assert _run(tenant, utc_now() + 5 * MIN).opened == 1  # only the other one, now quiet for 14 min
    assert len(_silenced_alerts(quiet)) == 1 and len(_silenced_alerts(recent)) == 1


def test_workstations_wait_longer_and_are_medium():
    tenant = make_tenant()
    laptop = _device(tenant, 30 * MIN, "nb-01", is_server=False)
    tagged = _device(tenant, 30 * MIN, "srv-but-laptop", is_server=True, tags={"device_type": "laptop"})
    assert _run(tenant).opened == 0
    old = _device(tenant, 61 * MIN, "nb-02", tags={"laptop": ""})
    assert _run(tenant).opened == 1
    [alert] = _silenced_alerts(old)
    assert alert.severity == "medium" and alert.summary["device_kind"] == "workstation"
    assert "60 min" in alert.title
    py, sql, reasons = _health(old)
    assert (py, sql) == ("warning", "warning") and "silenced" in reasons
    assert _silenced_alerts(laptop) == [] and _silenced_alerts(tagged) == []


def test_device_kind_rules():
    def kind(**kw: Any) -> str:
        return silence.device_kind(Device(hostname="h", tags=kw.pop("tags", {}), status_snapshot={}, **kw))

    assert kind() == "server"  # never reported: the stricter threshold
    assert kind(is_server=False) == "workstation"
    assert kind(is_server=False, tags={"tipo": "servidor"}) == "server"
    assert kind(is_server=True, tags={"role": "Workstation"}) == "workstation"
    assert kind(tags={"notebook": "sim"}) == "workstation"
    snap_only = Device(hostname="h", tags={}, status_snapshot={"isServer": False})
    assert silence.device_kind(snap_only) == "workstation"


def test_exemptions_maintenance_isolation_state_tenant_and_age():
    tenant = make_tenant()
    isolated = _device(tenant, 20 * MIN, "iso", isolation_state="isolated")
    removed = _device(tenant, 20 * MIN, "gone", state="deregistered")
    ancient = _device(tenant, timedelta(days=8), "ancient")
    maint = _device(tenant, 20 * MIN, "maint")
    expired = _device(tenant, 20 * MIN, "expired-window")
    now = utc_now()
    with session_scope() as db:
        for device_id, start, end in (
            (maint, now - 30 * MIN, now + MIN * 60),
            (expired, now - 5 * 60 * MIN, now - MIN),
        ):
            db.add(
                MaintenanceToken(
                    tenant_id=tenant,
                    device_id=device_id,
                    purpose="uninstall",
                    reason="janela de manutenção",
                    not_before=start,
                    not_after=end,
                    state="signed",
                )
            )
    assert _run(tenant).opened == 1  # only the one whose window closed
    assert len(_silenced_alerts(expired)) == 1
    for device_id in (isolated, removed, ancient, maint):
        assert _silenced_alerts(device_id) == []
    # The tenant turned it off.
    other = make_tenant()
    _device(other, 20 * MIN, "off")
    with session_scope() as db:
        db.get(Tenant, other).silence_enabled = False
    assert _run(other).opened == 0


def test_tenant_thresholds_override_the_defaults():
    tenant = make_tenant()
    with session_scope() as db:
        t = db.get(Tenant, tenant)
        t.silence_server_after_s = 1800
        t.silence_workstation_after_s = 900
        t.silence_workstation_severity = "high"
    srv = _device(tenant, 20 * MIN, "srv")
    ws = _device(tenant, 20 * MIN, "ws", is_server=False)
    assert _run(tenant).opened == 1
    assert _silenced_alerts(srv) == []
    [alert] = _silenced_alerts(ws)
    assert alert.severity == "high" and "15 min" in alert.title


def test_the_push_stream_close_and_the_command_poll_count_as_contact():
    tenant = make_tenant()
    device = _device(tenant, 60 * MIN, "stream")
    set_presence(device, polled_at=utc_now() - 40 * MIN, stream_closed_at=utc_now() - 5 * MIN)
    assert _run(tenant).opened == 0  # the stream ended 5 min ago: not silent long enough
    set_presence(device, stream_closed_at=utc_now() - 12 * MIN)
    assert _run(tenant).opened == 1
    [alert] = _silenced_alerts(device)
    assert alert.summary["push_stream_closed_at"]
    d = _get(device)
    assert (utc_now() - d.silenced_since) > 11 * MIN  # the silence starts at the stream close


# ------------------------------------------------------------------------------ return and conclusion


def test_a_clean_return_clears_health_and_resolves_after_the_grace():
    tenant = make_tenant()
    device = _device(tenant, 15 * MIN, "srv-back")
    _run(tenant)
    [alert] = _silenced_alerts(device)
    _talk(device)
    # Health is good again at once (the status moved last_seen past silenced_since), before the job runs.
    py, sql, reasons = _health(device)
    assert py == sql != "bad" and "silenced" not in reasons
    assert _run(tenant).returned == 1
    d = _get(device)
    assert d.silenced_since is None and d.silence_alert_id is None
    [alert] = _silenced_alerts(device)
    assert alert.summary["silence_state"] == "returned" and alert.status == "new"
    assert int(alert.summary["silence_duration_s"]) >= 14 * 60
    # Inside the grace: nothing concluded yet.
    assert _run(tenant).concluded == 0
    grace = get_settings().silence_return_grace_s
    assert _run(tenant, utc_now() + timedelta(seconds=grace + 5)).concluded == 1
    [alert] = _silenced_alerts(device)
    assert alert.status == "resolved" and alert.summary["outcome"] == "returned_clean"
    assert alert.resolution.startswith("Resolvido automaticamente")
    with session_scope() as db:
        notes = db.execute(select(AlertNote.body, AlertNote.author_id).where(AlertNote.alert_id == alert.id)).all()
        history = db.execute(select(AlertHistory.actor, AlertHistory.change).where(AlertHistory.alert_id == alert.id))
        history = history.all()
        audited = db.execute(
            select(AuditEvent).where(AuditEvent.action == "alert.auto_resolve", AuditEvent.target_id == str(alert.id))
        ).first()
    assert len(notes) == 1 and notes[0][1] is None and "não relatou" in notes[0][0]
    assert history[0][0] == "system:sensor-silenced" and history[0][1]["status"] == ["new", "resolved"]
    assert audited is not None
    # Concluded once only; a new silence later is a new episode.
    assert _run(tenant, utc_now() + timedelta(seconds=grace + 60)).concluded == 0


def _stop_row(alert_id: str, ts: int, **columns: Any) -> dict[str, Any]:
    row = ar.detection(alert_id, 812, "high", name="SENSOR-STOPPING", mitre="T1562.001", exe="/x", ts=ts)
    base = {
        "policy_id": "SENSOR-STOPPING",
        "details": "sinal=15 (SIGTERM) remetente_pid=4242 remetente_uid=0 comm=systemctl via_systemd=true",
        "subject": "systemd",
    }
    row["columns"].update({**base, **columns})
    return row


def _ingest(tenant: uuid.UUID, device: uuid.UUID, rows: list[dict[str, Any]]) -> None:
    feed = [
        FeedRow("detections", r["columns"], r["columns"]["alert_id"], datetime.fromtimestamp(r["timestamp"], UTC))
        for r in rows
    ]
    with session_scope() as db:
        alerts.ingest(db, tenant, device, feed)


def test_a_return_with_an_unauthorized_stop_keeps_the_alert_open_and_raises_it():
    tenant = make_tenant()
    device = _device(tenant, 70 * MIN, "nb-tamper", is_server=False)
    _run(tenant)
    [alert] = _silenced_alerts(device)
    assert alert.severity == "medium"
    # The agent comes back and delivers what it journaled: the last gasp and a tamper intent.
    stopped = int((utc_now() - 69 * MIN).timestamp())
    requester = {
        "uid": 0,
        "user": "root",
        "tty": "pts/0",
        "pid": 4242,
        "comm": "systemctl",
        "cmdline": "systemctl stop",
    }
    _ingest(
        tenant,
        device,
        [
            _stop_row("t-1", stopped, authorized="false", component="sensor-agentd", requestedBy=json.dumps(requester)),
            _tamper_row("t-2", stopped + 5, "SENSOR-TAMPER-CHMOD"),
        ],
    )
    _talk(device)
    _run(tenant)
    grace = get_settings().silence_return_grace_s
    _run(tenant, utc_now() + timedelta(seconds=grace + 5))
    [alert] = _silenced_alerts(device)
    assert alert.status == "new"  # kept open
    assert alert.severity == "high"  # raised from medium
    assert alert.summary["outcome"] == "tamper_reported" and alert.summary["tamper_reported"] == "true"
    reported = {r["policy_id"]: r for r in alert.summary["reported"]}
    assert reported["SENSOR-STOPPING"]["authorized"] == "false"
    assert reported["SENSOR-STOPPING"]["requested_by_user"] == "root"
    assert reported["SENSOR-TAMPER-CHMOD"]["evidence"] == "true"
    with session_scope() as db:
        [body] = db.execute(select(AlertNote.body).where(AlertNote.alert_id == alert.id)).scalars()
    assert "NÃO autorizada" in body and "continua aberto" in body


def test_a_return_after_a_published_update_lists_its_stops_from_the_device_activity():
    """The confirmed stops of an update are the device's activity, not alerts (lab 19/12/2026): the silence's
    conclusion still reports them, never as evidence, and resolves the episode."""
    tenant = make_tenant()
    device = _device(tenant, 15 * MIN, "srv-update")
    _run(tenant)
    [alert] = _silenced_alerts(device)
    with session_scope() as db:
        db.add(DeviceUpdateStatus(device_id=device, tenant_id=tenant, pending_version="3.2.0", update_now="pending"))
    stopped = int((utc_now() - 14 * MIN).timestamp())
    _ingest(tenant, device, [_promote("ru-1", stopped)])
    assert "ru-1" not in _stored(device) and "ru-1" in _activity(device)
    _talk(device)
    _run(tenant)
    _run(tenant, utc_now() + timedelta(seconds=get_settings().silence_return_grace_s + 5))
    [alert] = _silenced_alerts(device)
    assert alert.status == "resolved" and alert.summary["outcome"] == "returned_clean"
    [reported] = alert.summary["reported"]
    assert (reported["policy_id"], reported["evidence"], reported["activity"]) == ("SENSOR-STOPPING", "false", "true")
    with session_scope() as db:
        [body] = db.execute(select(AlertNote.body).where(AlertNote.alert_id == alert.id)).scalars()
    assert "Parada autorizada do agente: agentd" in body and "[autorizada]" in body


def test_an_alert_under_analysis_only_gets_the_note():
    tenant = make_tenant()
    device = _device(tenant, 15 * MIN, "srv-analysis")
    _run(tenant)
    [alert] = _silenced_alerts(device)
    with session_scope() as db:
        db.get(Alert, alert.id).status = "in_progress"
    _talk(device)
    _run(tenant)
    _run(tenant, utc_now() + timedelta(seconds=get_settings().silence_return_grace_s + 5))
    [alert] = _silenced_alerts(device)
    assert alert.status == "in_progress" and alert.summary["outcome"] == "returned_clean"


@pytest.mark.parametrize(("state", "status"), [("revoked", "resolved"), ("deregistered", "new")])
def test_a_device_removed_while_silent(state, status):
    tenant = make_tenant()
    device = _device(tenant, 15 * MIN, f"srv-{state}")
    _run(tenant)
    with session_scope() as db:
        db.get(Device, device).state = state
    assert _run(tenant).returned == 1
    [alert] = _silenced_alerts(device)
    assert alert.status == status and alert.summary["outcome"] == "device_removed"
    assert _get(device).silenced_since is None


# ------------------------------------------------------------------------------ health and the device view


def test_health_twin_and_device_view(api):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    now = utc_now()
    cases = {
        "server": (dict(silenced_kind="server"), "bad"),
        "workstation": (dict(silenced_kind="workstation"), "warning"),
    }
    for name, (extra, expected) in cases.items():
        device = _device(tenant, 12 * MIN, f"twin-{name}", silenced_since=now - 11 * MIN, **extra)
        py, sql, reasons = _health(device, now)
        assert (py, sql) == (expected, expected) and reasons[0] == "silenced"
        view = api.get(f"/api/devices/{device}", headers=auth(admin)).json()
        assert view["silenced"] is True and view["silenced_kind"] == extra["silenced_kind"]
        assert view["silenced_since"] and view["online"] is False
        presence = next(c for c in view["health"]["checks"] if c["key"] == "presence")
        assert presence["codes"] == ["silenced"] and presence["metrics"]["silenced_since"]
    # A device that talked after silenced_since is not silenced any more (the job clears it later).
    back = _device(tenant, MIN, "twin-back", silenced_since=now - 12 * MIN, silenced_kind="server")
    assert "silenced" not in _health(back, now)[2]
    assert api.get(f"/api/devices/{back}", headers=auth(admin)).json()["silenced"] is False
    # The list filter by health uses the SQL twin.
    listed = api.get("/api/devices", params={"health": "bad", "q": "twin-"}, headers=auth(admin)).json()
    assert [d["hostname"] for d in listed["items"]] == ["twin-server"]


# ------------------------------------------------------------------------------ anti-tamper alerts (agent side)


def _tamper_row(alert_id: str, ts: int, policy: str, **columns: Any) -> dict[str, Any]:
    row = ar.detection(alert_id, 77, columns.pop("severity", "high"), name=columns.pop("name", policy), ts=ts)
    row["columns"].update(
        policy_id=policy,
        mitre="T1222.002",
        details="alvo=/opt/sensor-spl/bin/sensor-agentd",
        requestedBy=json.dumps({"uid": 0, "user": "root", "comm": "chmod", "cmdline": "chmod -x /opt/x"}),
        component="sensor-agentd",
        **columns,
    )
    return row


def _candidates(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return candidates(
        [
            FeedRow("detections", r["columns"], r["columns"]["alert_id"], datetime.fromtimestamp(r["timestamp"], UTC))
            for r in rows
        ]
    )


def test_unauthorized_and_authorized_stops():
    at = 1_762_400_000
    requester = {
        "uid": 0,
        "user": "root",
        "tty": "pts/1",
        "pid": 999,
        "comm": "systemctl",
        "cmdline": "systemctl\nstop",
    }
    out = _candidates(
        [
            _stop_row("s-1", at, authorized=False, component="sensor-agentd", requestedBy=json.dumps(requester)),
            _stop_row("s-2", at, authorized="true", component="sensor-ebpf"),
            _stop_row("s-3", at, authorized="talvez", component="sensor-fanotify"),  # garbled: fail closed
            _stop_row("s-4", at, **{"requested_by_user": "alice", "requested_by_uid": "1000"}, authorized="0"),
        ]
    )
    by_id = {a["event_id"]: a for a in out}
    bad = by_id["s-1"]
    assert bad["severity"] == "critical"
    assert bad["title"] == "Parada não autorizada do agente: sensor-agentd por root"
    s = bad["summary"]
    assert (s["authorized"], s["component"], s["requested_by_uid"], s["requested_by_tty"]) == (
        "false",
        "sensor-agentd",
        "0",
        "pts/1",
    )
    assert s["requested_by_cmdline"] == "systemctl stop"  # control characters never reach the console
    assert bad["external_id"] == f"SENSOR-STOPPING:unauthorized:sensor-agentd:{at // 600}"
    ok = by_id["s-2"]
    # Authorized by the host only: MEDIUM until ingest() matches it with the platform (test_authorized_stop_*).
    assert ok["severity"] == "medium"
    assert ok["title"] == "Parada autorizada localmente (não verificada pela plataforma): sensor-ebpf por systemctl"
    assert by_id["s-3"]["summary"]["authorized"] == "false" and by_id["s-3"]["severity"] == "critical"
    flat = by_id["s-4"]
    assert (
        flat["title"] == "Parada não autorizada do agente por alice" and flat["summary"]["requested_by_uid"] == "1000"
    )
    # Older agents (no field): unchanged.
    [legacy] = _candidates([_stop_row("s-5", at)])
    assert legacy["severity"] == "high" and legacy["external_id"] == f"SENSOR-STOPPING:{at // 600}"
    assert "authorized" not in legacy["summary"]


# Contract §18.1/§18.6 (segark-edr-agent docs/CONTRATO_BACKEND_v1.md; pacote anti-tamper, branch feat/anti-tamper-pacote
# of the archived Linux-Agent repository): the columns of an intent alert.
def _intent_row(alert_id: str, ts: int, policy: str, **columns: Any) -> dict[str, Any]:
    row = ar.detection(alert_id, 77, columns.pop("severity", "high"), name=columns.pop("name", policy), ts=ts)
    base = dict(
        policy_id=policy,
        mitre="T1562.001,T1222.002",
        details="categoria=file operacao=chmod alvo=/opt/sensor-spl/bin via=exec autorizado=false base=none "
        "autorizacao=- pid=900 uid=0 comm=chmod solicitante_pid=900 solicitante_uid=0 solicitante_tty=pts/2",
        event_ts=str(ts),
        tamper_category="file",
        tamper_operation="chmod",
        tamper_target="/opt/sensor-spl/bin",
        tamper_via="exec",
        authorized="false",
        authorized_by="none",
        requester_pid="900",
        requester_uid="0",
        requester_loginuid="1000",
        requester_session="3",
        requester_tty="pts/2",
        requester_comm="chmod",
        requester_exe="/usr/bin/chmod",
        requester_cmdline="chmod -R -x /opt/sensor-spl/bin/",
        requester_source="ebpf_exec",
    )
    row["columns"].update({**base, **columns})
    return row


@pytest.mark.parametrize(("policy", "label"), sorted(alerts.TAMPER_INTENT_LABEL.items()))
def test_every_contract_intent_rule_has_its_title(policy, label):
    [a] = _candidates([_intent_row("i-1", 1_762_400_000, policy)])
    # SENSOR-TAMPER-POLICY (agent PR A): the agent's policy or state tampered with, the protection may be off
    expected = "critical" if policy == alerts.SENSOR_TAMPER_POLICY else "high"
    assert a["severity"] == expected and a["mitre"][0] == "T1685"  # ATT&CK v20.1 (formerly T1562.001)
    assert a["title"] == f"Adulteração do agente: {label} por uid 0"
    assert alerts.alert_category(policy) == "agent_tamper"


def test_tamper_intent_alerts_carry_the_contract_fields_and_dedup_per_window():
    at = 1_762_400_000
    out = _candidates(
        [
            _intent_row("x-1", at, "SENSOR-TAMPER-FILE"),
            _intent_row("x-2", at + 30, "SENSOR-TAMPER-FILE", requester_comm="rm"),  # same rule and window: one
            _intent_row("x-3", at, "SENSOR-TAMPER-NOVA-REGRA", name="Remoção do módulo LSM", severity="critical"),
            _intent_row("x-4", at, "SENSOR-TAMPER-OUTRA", name="SENSOR-TAMPER-OUTRA", severity="low"),
        ]
    )
    by_policy = {a["policy_id"]: a for a in out}
    assert len(out) == 3
    f = by_policy["SENSOR-TAMPER-FILE"]
    assert f["external_id"].startswith("SENSOR-TAMPER-FILE:") and f["external_id"].endswith(f":{at // 600}")
    # an agent on ATT&CK v18.1: the techniques in v20.1, the row's list kept as sent (openedr/attack.py)
    assert f["mitre"] == ["T1685", "T1222.002"]
    assert f["summary"]["mitre_received"] == ["T1562.001", "T1222.002"]
    s = f["summary"]
    assert s["rule_id"] == "SENSOR-TAMPER-FILE"
    assert (s["tamper_category"], s["tamper_operation"], s["tamper_target"], s["tamper_via"]) == (
        "file",
        "chmod",
        "/opt/sensor-spl/bin",
        "exec",
    )
    assert (s["authorized"], s["authorized_by"], s["requested_by_loginuid"], s["requested_by_session"]) == (
        "false",
        "none",
        "1000",
        "3",
    )
    assert s["requested_by_exe"] == "/usr/bin/chmod" and s["requested_by_source"] == "ebpf_exec"
    assert s["device_signature"] == "absent"
    novel = by_policy["SENSOR-TAMPER-NOVA-REGRA"]
    assert novel["severity"] == "critical" and novel["title"].startswith("Adulteração do agente: Remoção do módulo LSM")
    assert by_policy["SENSOR-TAMPER-OUTRA"]["severity"] == "high"  # never below high
    assert alerts.alert_category("SENSOR-SILENCED") == "agent_tamper"
    assert alerts.alert_category("PROD-Reverse shell") is None


def test_the_same_tamper_action_twice_is_one_alert_and_different_targets_are_two():
    """Lab DTNTESTAV01 (07/11): each operator action came twice in the same second (``sudo`` + the command, two
    pids). Same rule, operation, target and login/session/terminal in the window = one alert; another target, another
    operation or another session = another alert."""
    at = 1_762_400_000
    no_login = {
        "requester_loginuid": "",
        "requester_session": "",
        "requester_tty": "",
        "details": "categoria=stop operacao=systemctl_stop alvo=sensor-agentd.service via=exec",
    }
    out = _candidates(
        [
            _intent_row("d-1", at, "SENSOR-TAMPER-FILE", requester_pid="901", requester_comm="sudo"),
            _intent_row("d-2", at, "SENSOR-TAMPER-FILE", requester_pid="902", requester_comm="chmod"),
            _intent_row("d-3", at + 1, "SENSOR-TAMPER-FILE", tamper_target="/opt/sensor-spl/bin/sensor_daemon"),
            _intent_row("d-4", at + 1, "SENSOR-TAMPER-FILE", tamper_operation="mv"),
            _intent_row("d-5", at + 2, "SENSOR-TAMPER-FILE", requester_session="9"),
            # no login information at all: the pid decides
            _intent_row("d-6", at, "SENSOR-TAMPER-STOP", **no_login),
            _intent_row("d-7", at, "SENSOR-TAMPER-STOP", **no_login),
            _intent_row("d-8", at, "SENSOR-TAMPER-STOP", **{**no_login, "requester_pid": "903"}),
        ]
    )
    files = sorted(a["external_id"] for a in out if a["policy_id"] == "SENSOR-TAMPER-FILE")
    assert len(files) == 4, files  # d-1/d-2 merged; d-3, d-4, d-5 apart
    stops = [a for a in out if a["policy_id"] == "SENSOR-TAMPER-STOP"]
    assert len(stops) == 2  # d-6/d-7 (same pid) merged, d-8 apart


def test_tamper_intent_context_and_user_fall_back_to_the_requester():
    """Agents before PR #117 of the archived Linux-Agent sent the requester's login uid/session/tty but an empty
    context: the console showed "Quem logou / Sessão / Terminal —"."""
    at = 1_762_400_000
    [a] = _candidates([_intent_row("c-1", at, "SENSOR-TAMPER-FILE", pid="900", user="root")])
    s = a["summary"]
    assert (s["loginuid"], s["session_id"], s["tty"]) == ("1000", "3", "pts/2")
    u = s["context"]["user"]
    assert (u["loginuid"], u["session_id"], u["tty"], u["user"]) == ("1000", "3", "pts/2", "root")
    assert s["requested_by_user"] == "root" and a["title"].endswith("por root")
    # the actor is not the requester (pid differs): nothing borrowed
    [b] = _candidates([_intent_row("c-2", at, "SENSOR-TAMPER-FILE", pid="77", user="root")])
    assert b["summary"]["loginuid"] == "" and b["summary"]["requested_by_user"] == ""
    # what the agent sent wins
    [c] = _candidates([_intent_row("c-3", at, "SENSOR-TAMPER-FILE", pid="900", loginuid="1001", login_user="ana")])
    assert c["summary"]["context"]["user"]["loginuid"] == "1001" and c["summary"]["login_user"] == "ana"


def test_rule_id_on_every_anti_tamper_alert():
    at = 1_762_400_000
    stop = _stop_row("r-1", at, authorized=False, component="sensor-agentd")
    blocked = ar.detection("r-2", 77, "high", ts=at)
    blocked["columns"].update(
        policy_id="SENSOR-TAMPER-BLOCKED",
        details="acao=auditada operacao=write alvo=/opt/sensor-spl/bin/x sinal=0 pid=9 uid=0 comm=touch "
        "mecanismo=fanotify",
    )
    got = {a["policy_id"]: a["summary"]["rule_id"] for a in _candidates([stop, blocked])}
    assert got == {"SENSOR-STOPPING": "SENSOR-STOPPING", "SENSOR-TAMPER-BLOCKED": "SENSOR-TAMPER-BLOCKED"}


def test_a_repeated_tamper_action_across_batches_counts_occurrences():
    tenant = make_tenant()
    device = _device(tenant, MIN, "dup")
    at = int(utc_now().timestamp()) - 60
    _ingest(tenant, device, [_intent_row("b-1", at, "SENSOR-TAMPER-STOP", requester_pid="901")])
    _ingest(tenant, device, [_intent_row("b-2", at + 1, "SENSOR-TAMPER-STOP", requester_pid="902")])
    _ingest(tenant, device, [_intent_row("b-3", at + 2, "SENSOR-TAMPER-STOP", tamper_target="sensor-ebpf.service")])
    stored = _stored(device)
    assert len(stored) == 2, list(stored)
    merged = next(a for a in stored.values() if a.summary["tamper_target"] == "/opt/sensor-spl/bin")
    assert int(merged.summary.get("occurrences", 1)) == 2


def test_a_stopping_with_only_the_portuguese_tokens():
    """§18.3: an agent that sends the tokens in ``details`` and none of the §18.6 columns."""
    at = 1_762_400_000
    details = (
        "sinal=15 (SIGTERM) remetente_pid=1 remetente_uid=0 comm=systemd via_systemd=true componente=agentd "
        "autorizado=false base=none autorizacao=- nota=sem_autorizacao solicitante_pid=4242 solicitante_uid=0 "
        "solicitante_loginuid=1000 solicitante_sessao=7 solicitante_tty=pts/0 solicitante_comm=systemctl "
        "solicitante_fonte=ebpf_exec"
    )
    [a] = _candidates([_stop_row("p-1", at, details=details)])
    s = a["summary"]
    assert a["severity"] == "critical" and a["title"] == "Parada não autorizada do agente: agentd por uid 0"
    assert (s["component"], s["authorized_by"], s["authorization"], s["authorization_note"]) == (
        "agentd",
        "none",
        "",
        "sem_autorizacao",
    )
    assert (s["requested_by_pid"], s["requested_by_tty"], s["requested_by_session"], s["requested_by_source"]) == (
        "4242",
        "pts/0",
        "7",
        "ebpf_exec",
    )


def _signed_stop(alert_id: str, ts: int, signer: Ed25519PrivateKey | None, **columns: Any) -> dict[str, Any]:
    row = _stop_row(alert_id, ts, **{"component": "agentd", "event_ts": str(ts), **columns})
    c = row["columns"]
    if signer is not None:
        pub = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        material = alerts.signature_material({**c, "device_sig": "00"})
        c["device_sig"] = signer.sign(material["message"].encode()).hex()
        c["device_key"] = pub
    return row


def _register_key(device: uuid.UUID, key: Ed25519PrivateKey) -> None:
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    with session_scope() as db:
        d = db.get(Device, device)
        db.add(DeviceIdentity(device_id=device, tenant_id=d.tenant_id, public_key=pub, key_source="enroll"))


def _stored(device: uuid.UUID) -> dict[str, Alert]:
    with session_scope() as db:
        rows = db.execute(select(Alert).where(Alert.device_id == device)).scalars().all()
        for a in rows:
            db.expunge(a)
        return {a.event_id: a for a in rows}


def _activity(device: uuid.UUID) -> dict[str, DeviceActivity]:
    """The device's lifecycle notices (openedr/device_activity.py), by agent event id."""
    with session_scope() as db:
        rows = db.execute(select(DeviceActivity).where(DeviceActivity.device_id == device)).scalars().all()
        for a in rows:
            db.expunge(a)
        return {a.event_id: a for a in rows}


def test_the_device_signature_is_checked_against_the_registered_key():
    tenant = make_tenant()
    device = _device(tenant, MIN, "signed")
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    _register_key(device, key)
    at = int(utc_now().timestamp()) - 60
    forged = _signed_stop("sg-2", at + 1, key, authorized="false")
    forged["columns"]["details"] += " extra"  # details changed after signing
    _ingest(
        tenant,
        device,
        [
            _signed_stop("sg-1", at, key, authorized="false"),
            forged | {"columns": {**forged["columns"], "component": "sensor"}},
            _signed_stop("sg-3", at + 2, other, authorized="false", component="responder"),
            _signed_stop("sg-4", at + 3, None, authorized="false", component="onaccess"),
        ],
    )
    got = {e: a.summary["device_signature"] for e, a in _stored(device).items()}
    assert got == {"sg-1": "verified", "sg-2": "invalid", "sg-3": "key_mismatch", "sg-4": "absent"}
    legacy = _device(tenant, MIN, "no-key")
    _ingest(tenant, legacy, [_signed_stop("sg-5", at, key, authorized="false")])
    assert _stored(legacy)["sg-5"].summary["device_signature"] == "no_registered_key"


def test_an_authorized_stop_is_informational_only_when_the_platform_confirms_it():
    tenant = make_tenant()
    device = _device(tenant, MIN, "maint")
    key = Ed25519PrivateKey.generate()
    _register_key(device, key)
    at = int(utc_now().timestamp()) - 60
    token = {"authorized": "true", "authorized_by": "token", "authorization": "maintenance"}
    # No token issued by the platform: "token" is only the host's word.
    _ingest(tenant, device, [_signed_stop("au-1", at, key, **token)])
    a = _stored(device)["au-1"]
    assert (a.severity, a.summary["authorization_check"]) == ("medium", "unverified")
    assert a.title.startswith("Parada autorizada localmente (não verificada pela plataforma): agentd")
    # A signed maintenance window of this device covers it: informational.
    now = utc_now()
    with session_scope() as db:
        db.add(
            MaintenanceToken(
                tenant_id=tenant,
                device_id=device,
                purpose="maintenance",
                reason="troca de kernel",
                not_before=now - 30 * MIN,
                not_after=now + 60 * MIN,
                state="signed",
            )
        )
    _ingest(tenant, device, [_signed_stop("au-2", at + 700, key, **token)])
    # Confirmed by the platform: the device's activity, not an alert (lab 19/12/2026).
    assert "au-2" not in _stored(device)
    a = _activity(device)["au-2"]
    assert (a.kind, a.summary["authorization_check"]) == ("authorized_stop", "platform_token")
    assert a.title == "Parada autorizada do agente: agentd por systemctl (janela de manutenção emitida pela console)"
    # A bad signature is never confirmed, window or not.
    bad = _signed_stop("au-3", at + 1300, Ed25519PrivateKey.generate(), **token)
    _ingest(tenant, device, [bad])
    assert _stored(device)["au-3"].summary["authorization_check"] == "unverified"


def test_an_installer_update_stop_matches_an_update_the_platform_published():
    tenant = make_tenant()
    device = _device(tenant, MIN, "upd")
    at = int(utc_now().timestamp()) - 60
    installer = {"authorized": "true", "authorized_by": "installer", "authorization": "update"}
    _ingest(tenant, device, [_signed_stop("up-1", at, None, **installer)])
    assert _stored(device)["up-1"].severity == "medium"
    with session_scope() as db:
        db.add(DeviceUpdateStatus(device_id=device, tenant_id=tenant, pending_version="3.2.0", update_now="pending"))
    _ingest(tenant, device, [_signed_stop("up-2", at + 700, None, **installer)])
    assert "up-2" not in _stored(device)
    assert _activity(device)["up-2"].summary["authorization_check"] == "platform_update"


def test_a_linux_maintenance_token_opens_the_window_the_silence_job_honours(api):
    tenant = make_tenant()
    admin_id, admin_name = make_user(tenant, "admin")
    admin = login(api, admin_name)
    secret = b"0123456789abcdef0123"
    with session_scope() as db:
        user = db.get(User, admin_id)
        user.mfa_secret_enc = mfa.seal(secret, admin_id)
        user.mfa_enabled_at = utc_now()
    device = _device(tenant, 20 * MIN, "maint-linux")
    code = mfa.totp(secret, mfa.current_step())
    r = api.post(
        f"/api/devices/{device}/maintenance-tokens",
        json={"purpose": "maintenance", "reason": "troca de disco", "validity_hours": 2, "mfa_code": code},
        headers=auth(admin),
    )
    assert r.status_code == 201, r.text
    assert r.json()["purpose"] == "maintenance"
    with session_scope() as db:
        db.get(MaintenanceToken, uuid.UUID(r.json()["id"])).state = "signed"  # what the signer does
    assert _run(tenant).opened == 0
    assert _silenced_alerts(device) == []


def test_the_gateway_takes_requested_by_as_an_object_and_the_console_groups_the_category(api, gw):
    tenant = make_tenant()
    device = enroll(gw, make_enrollment_token(tenant))
    analyst = login(api, make_user(tenant, "analyst")[1])
    at = int(time.time()) - 60
    row = _stop_row("g-1", at, authorized=False, component="sensor-agentd")
    row["columns"]["requestedBy"] = {"uid": 0, "user": "root", "tty": "pts/0", "pid": 31337, "comm": "kill"}
    other = ar.detection("g-2", 55, "high", ts=at)
    body, headers = feed_request(device, [row, other], batch_id=1)
    r = gw.post(f"/devices/{device['device_id']}/feeds/scheduled_query", content=body, headers=headers)
    assert r.status_code == 202 and r.json()["invalid"] == 0, r.text
    items = api.get("/api/alerts", params={"category": "agent_tamper"}, headers=auth(analyst)).json()["items"]
    assert [a["policy_id"] for a in items] == ["SENSOR-STOPPING"]
    stop = items[0]
    assert stop["category"] == "agent_tamper" and stop["severity"] == "critical"
    assert stop["summary"]["requested_by_pid"] == "31337" and stop["summary"]["requested_by_comm"] == "kill"
    every = api.get("/api/alerts", headers=auth(analyst)).json()["items"]
    assert {a["category"] for a in every} == {"agent_tamper", None}
    facets = api.get("/api/alerts/facets", headers=auth(analyst)).json()["facets"]
    assert facets["category"] == [{"value": "agent_tamper", "count": 1}]
    bad = api.get("/api/alerts", params={"category": "nope"}, headers=auth(analyst))
    assert bad.status_code == 400


# ------------------------------------------------------------------------------ tenant settings


def test_silence_settings_api(api):
    tenant = make_tenant()
    admin = login(api, make_user(tenant, "admin")[1])
    analyst = login(api, make_user(tenant, "analyst")[1])
    view = api.get("/api/settings/sensor-silence", headers=auth(analyst)).json()
    assert (view["enabled"], view["server_after_s"], view["workstation_after_s"]) == (True, 600, 3600)
    assert view["workstation_severity"] == "medium" and view["overrides"]["server_after_s"] is None
    body = {"enabled": True, "server_after_s": 900, "workstation_after_s": None, "workstation_severity": "high"}
    assert api.put("/api/settings/sensor-silence", json=body, headers=auth(analyst)).status_code == 403
    r = api.put("/api/settings/sensor-silence", json=body, headers=auth(admin))
    assert r.status_code == 200, r.text
    assert (r.json()["server_after_s"], r.json()["workstation_after_s"], r.json()["workstation_severity"]) == (
        900,
        3600,
        "high",
    )
    too_short = {**body, "server_after_s": 30}
    assert api.put("/api/settings/sensor-silence", json=too_short, headers=auth(admin)).status_code in (400, 422)
    with session_scope() as db:
        assert db.execute(
            select(AuditEvent).where(AuditEvent.action == "tenant.sensor_silence", AuditEvent.tenant_id == tenant)
        ).first()


def _promote(alert_id: str, ts: int, signer: Ed25519PrivateKey | None = None, **extra: Any) -> dict[str, Any]:
    """A stop the agent's own self-update made (sensor-installer promote, contract §18.2)."""
    kind = {"authorized": "true", "authorized_by": "installer", "authorization": "promote"}
    return _signed_stop(alert_id, ts, signer, **kind, **extra)


def test_a_self_update_stop_is_confirmed_by_the_version_change_whichever_arrives_first():
    from openedr.gateway.app import _store_update_status

    tenant = make_tenant()
    device = _device(tenant, MIN, "promote")
    now = utc_now()
    at = int(now.timestamp()) - 60
    # No evidence of an update: the installer's word only, MEDIUM.
    _ingest(tenant, device, [_promote("pr-1", at)])
    first = _stored(device)["pr-1"]
    assert (first.severity, first.summary["authorization_check"]) == ("medium", "unverified")
    # The new version arrives in the next status (after the stop): the gateway records the change and confirms the
    # stop that was waiting, with the change in its history.
    with session_scope() as db:
        d = db.get(Device, device)
        _store_update_status(db, d, {"agentVersion": "3.1.0"}, now - 5 * MIN)
    with session_scope() as db:
        d = db.get(Device, device)
        _store_update_status(db, d, {"agentVersion": "3.2.0"}, now)
    with session_scope() as db:
        status = db.get(DeviceUpdateStatus, device)
        assert (status.previous_version, status.installed_version) == ("3.1.0", "3.2.0")
        assert status.version_changed_at is not None
    a = _stored(device)["pr-1"]
    assert (a.severity, a.summary["authorization_check"]) == ("informational", "platform_update")
    assert a.title.startswith("Parada autorizada do agente: agentd")
    assert a.title.endswith("(atualização publicada pela plataforma)")
    # Now a lifecycle notice: on the device's activity (linked to the alert) and the alert resolved with the reason.
    assert a.status == "resolved" and a.closed_at is not None
    assert a.resolution == (
        "Resolvido automaticamente: parada autorizada confirmada pela plataforma (atualização publicada), registrada "
        "na atividade do dispositivo."
    )
    notice = _activity(device)["pr-1"]
    assert (notice.kind, notice.alert_id, notice.title) == ("authorized_stop", a.id, a.title)
    with session_scope() as db:
        history = db.execute(select(AlertHistory).where(AlertHistory.alert_id == a.id)).scalars().all()
        assert [h.actor for h in history] == ["system:update-confirmation"]
        assert history[0].change["status"] == ["new", "resolved"]
        assert history[0].change["moved_to"] == "device_activity"
    # The status came first: the next stop of the same update is confirmed as it arrives, and is no alert at all.
    _ingest(tenant, device, [_promote("pr-2", at + 700)])
    assert "pr-2" not in _stored(device)
    assert _activity(device)["pr-2"].summary["authorization_check"] == "platform_update"
    # Far from the version change: not vouched for.
    _ingest(tenant, device, [_promote("pr-3", at - 4 * 3600)])
    assert _stored(device)["pr-3"].summary["authorization_check"] == "unverified"


def test_a_self_update_stop_with_a_bad_signature_is_never_confirmed():
    from openedr.gateway.app import _store_update_status

    tenant = make_tenant()
    device = _device(tenant, MIN, "promote-bad")
    key = Ed25519PrivateKey.generate()
    _register_key(device, key)
    now = utc_now()
    at = int(now.timestamp()) - 60
    _ingest(tenant, device, [_promote("pb-1", at, Ed25519PrivateKey.generate())])
    with session_scope() as db:
        db.add(DeviceUpdateStatus(device_id=device, tenant_id=tenant, installed_version="3.1.0"))
    with session_scope() as db:
        _store_update_status(db, db.get(Device, device), {"agentVersion": "3.2.0"}, now)
    a = _stored(device)["pb-1"]
    got = (a.summary["device_signature"], a.summary["authorization_check"], a.severity)
    assert got == ("key_mismatch", "unverified", "medium")


def test_a_stop_while_the_host_shuts_down_is_low_and_never_grouped_with_tampering():
    at = 1_762_400_000
    details = (
        "sinal=15 (SIGTERM) remetente_pid=1 remetente_uid=0 comm=systemd via_systemd=true componente=agentd "
        "autorizado=false base=none autorizacao=- nota=sem_autorizacao estado_sistema=desligando"
    )
    plain = details.replace(" estado_sistema=desligando", "")
    [down, tamper] = _candidates([_stop_row("sd-1", at, details=details), _stop_row("sd-2", at + 1, details=plain)])
    assert (down["severity"], down["title"], down["summary"]["host_shutdown"]) == (
        "low",
        "Agente parado pelo desligamento do host: agentd",
        "true",
    )
    assert tamper["severity"] == "critical" and "host_shutdown" not in tamper["summary"]
    assert down["external_id"] != tamper["external_id"]


# ------------------------------------------------------------------------------ settling after a published update


def _death_row(alert_id: str, ts: int, operation: str, unit: str = "sensor-agentd.service") -> dict[str, Any]:
    """The agent's unit watch (contract §18.10): a component that ended without its last gasp."""
    component = {"sensor-agentd.service": "agentd", "sensor-ebpf.service": "sensor"}.get(unit, "")
    no_requester = {f"requester_{k}": "" for k in ("pid", "uid", "loginuid", "session", "tty", "comm", "exe")}
    return _intent_row(
        alert_id,
        ts,
        "SENSOR-TAMPER-STOP",
        name="Componente do agente terminou sem aviso",
        severity="medium" if operation in ("died_exit", "died_watchdog") else "high",
        details=f"categoria=stop operacao={operation} alvo={unit} pid:63959 via=systemd autorizado=false base=none "
        f"autorizacao=- unit={unit} componente={component} pid=63959",
        tamper_category="stop",
        tamper_operation=operation,
        tamper_target=f"{unit} pid:63959",
        tamper_via="systemd",
        component=component,
        requester_cmdline="",
        requester_source="",
        **no_requester,
    )


def _down_row(alert_id: str, ts: int) -> dict[str, Any]:
    row = ar.detection(alert_id, 52126, "high", name="SENSOR-DOWN", mitre="T1562.001", exe="/x", ts=ts)
    row["columns"].update(
        policy_id="SENSOR-DOWN", details="motivo=unresponsive unit=sensor-ebpf.service calado_s=31 ativo=active"
    )
    return row


@pytest.mark.parametrize(
    ("operation", "severity", "title"),
    [
        ("died_exit", "medium", "Componente do agente terminou sem aviso (agentd): saiu com erro"),
        ("died_watchdog", "medium", "Componente do agente terminou sem aviso (agentd): travou (watchdog do systemd)"),
        ("died_oom", "high", "Componente do agente terminou sem aviso (agentd): morto por falta de memória (OOM)"),
        ("died_signal", "high", "Adulteração do agente: tentativa de parar o agente (agentd)"),
        ("died_unknown", "high", "Adulteração do agente: tentativa de parar o agente (agentd)"),
    ],
)
def test_a_component_that_failed_on_its_own_is_not_a_stop_attempt(operation, severity, title):
    """lab-linux-01 30/11 22:16: the agentd of the new version died 7 min after the update and the platform showed
    HIGH "tentativa de parar o agente" for what the agent sent MEDIUM "Componente do agente terminou sem aviso"."""
    [a] = _candidates([_death_row("ud-1", 1_762_400_000, operation)])
    assert (a["severity"], a["title"]) == (severity, title)
    assert (a["summary"]["tamper_operation"], a["summary"]["tamper_via"]) == (operation, "systemd")
    assert alerts.alert_category(a["policy_id"]) == "agent_tamper"
    # The same operation reported as an intent someone carried out (not the unit watch) is still a stop attempt.
    [intent] = _candidates([_intent_row("ud-2", 1_762_400_000, "SENSOR-TAMPER-STOP", tamper_operation=operation)])
    assert intent["severity"] == "high" and intent["title"].startswith("Adulteração do agente: tentativa de parar")


def test_self_protection_alerts_right_after_a_published_update_say_so():
    """lab-linux-01 30/11 19:08 and 22:09: after the confirmed stops of an update, a blocked removal (+82 s), the
    sensor down (+160 s) and a death by signal (+459 s). Labelled within 15 min, the sensor down MEDIUM, the rest
    keeping its severity; past the window, unchanged."""
    tenant = make_tenant()
    device = _device(tenant, MIN, "settle")
    with session_scope() as db:
        db.add(DeviceUpdateStatus(device_id=device, tenant_id=tenant, pending_version="3.2.0", update_now="pending"))
    at = int(utc_now().timestamp()) - 3600
    _ingest(tenant, device, [_promote("st-1", at)])
    # The confirmed stop is the device's activity, and it still anchors the settling window of the update.
    assert "st-1" not in _stored(device)
    assert _activity(device)["st-1"].summary["authorization_check"] == "platform_update"
    blocked = _tamper_row("st-2", at + 82, "SENSOR-TAMPER-BLOCKED")
    blocked["columns"]["details"] = "acao=negada operacao=unlink alvo=/opt/sensor-spl/x pid=52520"
    _ingest(tenant, device, [blocked, _down_row("st-3", at + 160), _death_row("st-4", at + 459, "died_signal")])
    _ingest(tenant, device, [_down_row("st-5", at + 20 * 60)])
    got = _stored(device)
    suffix = " (logo após atualização publicada)"
    assert got["st-2"].severity == "high" and got["st-2"].title.endswith(suffix)
    assert (got["st-3"].severity, got["st-3"].severity_rank) == ("medium", 3)
    assert got["st-3"].title == "Sensor fora do ar: travado (sem resposta)" + suffix
    assert got["st-4"].severity == "high" and got["st-4"].title.endswith(suffix)
    anchor = iso(datetime.fromtimestamp(at, UTC))
    assert {got[k].summary["after_platform_update"] for k in ("st-2", "st-3", "st-4")} == {anchor}
    late = got["st-5"]
    assert late.severity == "high" and "after_platform_update" not in late.summary and not late.title.endswith(suffix)


def test_a_late_update_confirmation_labels_the_alerts_already_stored():
    from openedr.gateway.app import _store_update_status

    tenant = make_tenant()
    device = _device(tenant, MIN, "settle-late")
    now = utc_now()
    at = int(now.timestamp()) - 120
    # The stop arrives before any evidence of the update: unverified, and the sensor down after it stays HIGH.
    _ingest(tenant, device, [_promote("sl-1", at), _down_row("sl-2", at + 60)])
    assert _stored(device)["sl-2"].severity == "high"
    # The new version arrives: the stop is confirmed and the sensor down of its window is labelled, with history.
    with session_scope() as db:
        _store_update_status(db, db.get(Device, device), {"agentVersion": "3.1.0"}, now - 5 * MIN)
    with session_scope() as db:
        _store_update_status(db, db.get(Device, device), {"agentVersion": "3.2.0"}, now)
    got = _stored(device)
    assert got["sl-1"].summary["authorization_check"] == "platform_update"
    down = got["sl-2"]
    assert down.severity == "medium" and down.title.endswith(" (logo após atualização publicada)")
    with session_scope() as db:
        history = db.execute(select(AlertHistory).where(AlertHistory.alert_id == down.id)).scalars().all()
        assert [h.actor for h in history] == ["system:update-settle"]
        assert history[0].change["severity"] == ["high", "medium"]
    # Once labelled, a repeat confirmation changes nothing.
    with session_scope() as db:
        assert alerts._label_stored_after_update(db, tenant, device, [datetime.fromtimestamp(at, UTC)], now) == 0


# ------------------------------------------------------------------------------ host shutdown (lab 2026-12-15)
# Agent 3.3.0-dev.933: every component sends SENSOR-STOPPING with ``estado_sistema=desligando`` when systemd takes the
# host down. One alert per shutdown, a LOW "host desligado" silence, and the kernel boot_id decides on the return:
# changed = a reboot, the same = the shutdown was forged to stop the agent (HIGH), unknown = treated as unauthorized.

SHUTDOWN_COMPONENTS = ("agentd", "sensor", "onaccess", "responder", "isolation_watchdog")
BOOT_A = "0f6b5c1e-4d2a-4b8e-9c3f-aaaaaaaaaaaa"
BOOT_B = "7d1e2f3a-5b6c-4d7e-8f90-bbbbbbbbbbbb"


def _shutdown_stop(alert_id: str, ts: int, component: str, pid: int, shutdown: bool = True) -> dict[str, Any]:
    details = (
        f"sinal=15 (SIGTERM) remetente_pid=1 remetente_uid=0 comm=systemd via_systemd=true componente={component} "
        "autorizado=false base=none autorizacao=- nota=sem_autorizacao"
    ) + (" estado_sistema=desligando" if shutdown else "")
    return _stop_row(alert_id, ts, details=details, pid=str(pid))


def _shutdown_rows(prefix: str, ts: int, components: tuple[str, ...] = SHUTDOWN_COMPONENTS) -> list[dict[str, Any]]:
    """One stop per component, a second apart, each from its own process."""
    return [_shutdown_stop(f"{prefix}-{i}", ts + i, c, 1000 + i) for i, c in enumerate(components)]


def _prove_boot(device: uuid.UUID, boot: str, at: datetime) -> None:
    """A verified session proof of possession (what the gateway hands to device_identity.observe)."""
    from openedr import device_identity

    pop = device_identity.PopBody(
        ts=int(at.timestamp()), nonce="ab" * 8, boot_id=boot, fingerprint="0" * 32, sig="0" * 128
    )
    with session_scope() as db:
        d = db.get(Device, device)
        ident = db.get(DeviceIdentity, device) or DeviceIdentity(device_id=device, tenant_id=d.tenant_id)
        db.add(ident)
        db.flush()
        proof = device_identity.Proof(pop=pop, components=None)
        device_identity.observe(db, d, ident, proof, at, 600, authorized=True, ip=None)


def _shutdowns(device: uuid.UUID) -> list[Alert]:
    with session_scope() as db:
        rows = db.execute(
            select(Alert)
            .where(Alert.device_id == device, Alert.policy_id == alerts.SENSOR_STOPPING)
            .order_by(Alert.first_seen)
        ).scalars()
        out = list(rows)
        for a in out:
            db.expunge(a)
        return out


def _high(device: uuid.UUID) -> list[str]:
    with session_scope() as db:
        rows = db.execute(
            select(Alert.policy_id, Alert.title).where(Alert.device_id == device, Alert.severity_rank >= 3)
        ).all()
    return [f"{p}: {t}" for p, t in rows]


def test_one_alert_per_host_shutdown_not_one_per_component():
    tenant = make_tenant()
    device = _device(tenant, MIN, "srv-7-stops")
    # Across a 10-min window boundary (the old per-window key split them), in two batches, with the same process
    # reported twice (agentd and the sensor relay the same stop): 7 rows, one shutdown.
    window = alerts.SELF_PROTECTION_WINDOW_S
    ts = (int((utc_now() - 30 * MIN).timestamp()) // window + 1) * window - 3
    rows = _shutdown_rows("sh", ts)
    rows += [_shutdown_stop("sh-dup-0", ts + 5, "agentd", 1000), _shutdown_stop("sh-dup-1", ts + 6, "sensor", 1001)]
    assert len(rows) == 7
    _ingest(tenant, device, rows[:3])
    _ingest(tenant, device, rows[3:])
    _ingest(tenant, device, rows)  # a redelivered batch changes nothing
    [alert] = _shutdowns(device)
    assert alert.severity == "low"
    assert (
        alert.title
        == "Agente parado pelo desligamento do host: agentd, isolation_watchdog, onaccess, responder, sensor"
    )
    s = alert.summary
    assert s["host_shutdown"] == "true" and s["shutdown_state"] == "pending"
    assert s["components"] == "agentd,isolation_watchdog,onaccess,responder,sensor"
    assert s["stops"] == "7" and len(s["stopped"]) == 5
    # The same components started again (new processes) and stopped by the next shutdown: a second alert.
    again = [_shutdown_stop(f"sh2-{i}", ts + 180 + i, c, 2000 + i) for i, c in enumerate(SHUTDOWN_COMPONENTS)]
    _ingest(tenant, device, again)
    assert len(_shutdowns(device)) == 2
    # A stop without the shutdown flag keeps its own per-component CRITICAL alert.
    _ingest(tenant, device, [_shutdown_stop("kill-1", ts + 400, "agentd", 3000, shutdown=False)])
    tamper = [a for a in _shutdowns(device) if a.summary.get("host_shutdown") != "true"]
    assert [(a.severity, a.title) for a in tamper] == [
        ("critical", "Parada não autorizada do agente: agentd por systemd")
    ]


def test_a_shutdown_and_a_return_with_a_new_boot_is_a_reboot_not_tampering():
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, 30 * MIN, "srv-reboot")
    _prove_boot(device, BOOT_A, now - 50 * MIN)
    _ingest(tenant, device, _shutdown_rows("rb", int((now - 31 * MIN).timestamp())))
    [shutdown] = _shutdowns(device)
    assert shutdown.summary["shutdown_boot_id"] == BOOT_A
    # Silent after the announced shutdown: a LOW "host desligado", not a HIGH silence.
    assert _run(tenant, now).opened == 1
    [episode] = _silenced_alerts(device)
    assert episode.severity == "low" and episode.title.startswith("Host desligado:")
    assert episode.summary["host_shutdown"] == "true" and episode.summary["shutdown_alert_id"] == str(shutdown.id)
    assert "adulteração" not in episode.title
    # The host comes back on another boot.
    _talk(device, now + 10 * MIN)
    _prove_boot(device, BOOT_B, now + 10 * MIN)
    result = _run(tenant, now + 11 * MIN)
    assert (result.returned, result.verified) == (1, 1)
    [shutdown] = _shutdowns(device)
    assert shutdown.summary["shutdown_state"] == "rebooted" and shutdown.summary["shutdown_boot_after"] == BOOT_B
    assert shutdown.status == "resolved" and shutdown.severity == "low"
    grace = get_settings().silence_return_grace_s
    assert _run(tenant, now + 11 * MIN + timedelta(seconds=grace + 5)).concluded == 1
    [episode] = _silenced_alerts(device)
    assert episode.status == "resolved" and episode.summary["outcome"] == "returned_clean"
    assert episode.summary["shutdown_check"] == "rebooted" and episode.summary["tamper_reported"] == "false"
    assert "reiniciou" in episode.resolution
    assert _high(device) == []


def test_a_forged_shutdown_the_host_never_rebooted_is_high():
    """Root ran ``systemctl start shutdown.target --no-block`` and cancelled it: the agent stopped with the shutdown
    flag, the host never went down, and the device comes back on the same kernel boot."""
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, 30 * MIN, "srv-forged")
    _prove_boot(device, BOOT_A, now - 50 * MIN)
    _ingest(tenant, device, _shutdown_rows("fg", int((now - 31 * MIN).timestamp())))
    _run(tenant, now)
    [episode] = _silenced_alerts(device)
    assert episode.severity == "low"
    _talk(device, now + 10 * MIN)
    _prove_boot(device, BOOT_A, now + 10 * MIN)
    assert _run(tenant, now + 11 * MIN).verified == 1
    [shutdown] = _shutdowns(device)
    assert (shutdown.severity, shutdown.status, shutdown.summary["shutdown_state"]) == ("high", "new", "forged")
    assert shutdown.title.startswith("Parada com desligamento forjado: o host não reiniciou")
    with session_scope() as db:
        [note] = db.execute(select(AlertNote.body).where(AlertNote.alert_id == shutdown.id)).scalars()
        [change] = db.execute(select(AlertHistory.change).where(AlertHistory.alert_id == shutdown.id)).scalars()
    assert "forjado" in note and change == {"host_shutdown": "forged", "severity": ["low", "high"]}
    grace = get_settings().silence_return_grace_s
    _run(tenant, now + 11 * MIN + timedelta(seconds=grace + 5))
    [episode] = _silenced_alerts(device)
    assert (episode.severity, episode.status) == ("high", "new")
    assert episode.summary["shutdown_check"] == "forged" and episode.summary["tamper_reported"] == "true"
    assert episode.title == "Sensor silenciado após desligamento forjado: o host não reiniciou"


def test_a_forged_shutdown_is_caught_even_without_a_silence():
    """The agent was started again within minutes (no silence episode): the boot check still runs."""
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, MIN, "srv-forged-fast")
    _prove_boot(device, BOOT_A, now - 20 * MIN)
    _ingest(tenant, device, _shutdown_rows("ff", int((now - 15 * MIN).timestamp())))
    _prove_boot(device, BOOT_A, now - MIN)
    assert _run(tenant, now).verified == 1
    assert _silenced_alerts(device) == []
    [shutdown] = _shutdowns(device)
    assert (shutdown.severity, shutdown.summary["shutdown_state"]) == ("high", "forged")


def test_a_host_that_stays_off_is_a_low_offline_episode_not_high():
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, 3 * 60 * MIN, "srv-off")
    _prove_boot(device, BOOT_A, now - 4 * 60 * MIN)
    _ingest(tenant, device, _shutdown_rows("off", int((now - (3 * 60 + 1) * MIN).timestamp())))
    assert _run(tenant, now).opened == 1
    for later in (now + 60 * MIN, now + 24 * 60 * MIN):
        _run(tenant, later)
    [episode] = _silenced_alerts(device)
    assert (episode.severity, episode.summary["silence_state"]) == ("low", "silenced")
    assert "desligamento anunciado" in episode.title
    [shutdown] = _shutdowns(device)
    assert shutdown.summary["shutdown_state"] == "pending" and shutdown.severity == "low"
    assert _high(device) == []


def test_an_unauthorized_stop_without_the_shutdown_flag_is_still_tampering():
    """FN guard: only the systemd shutdown flag changes anything; a plain unauthorized stop stays evidence, a new
    boot on the return does not excuse it, and a silence after it is not a "host desligado"."""
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, 70 * MIN, "nb-kill", is_server=False)
    _prove_boot(device, BOOT_A, now - 90 * MIN)
    _ingest(tenant, device, [_shutdown_stop("ks-1", int((now - 71 * MIN).timestamp()), "agentd", 4242, False)])
    _run(tenant, now)
    [episode] = _silenced_alerts(device)
    assert episode.severity == "medium" and "host_shutdown" not in episode.summary
    _talk(device, now + 5 * MIN)
    _prove_boot(device, BOOT_B, now + 5 * MIN)
    _run(tenant, now + 6 * MIN)
    _run(tenant, now + 6 * MIN + timedelta(seconds=get_settings().silence_return_grace_s + 5))
    [episode] = _silenced_alerts(device)
    assert (episode.severity, episode.status, episode.summary["tamper_reported"]) == ("high", "new", "true")
    assert "shutdown_check" not in episode.summary
    [stop] = _shutdowns(device)
    assert stop.severity == "critical"


def test_a_shutdown_whose_boot_cannot_be_checked_is_treated_as_unauthorized():
    """No proof of the kernel boot (no device identity): never silently dropped. The return waits one session
    lifetime for the proof, then the stop counts as unauthorized (HIGH) and so does the silence."""
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, 30 * MIN, "srv-no-proof")
    _ingest(tenant, device, _shutdown_rows("np", int((now - 31 * MIN).timestamp())))
    _run(tenant, now)
    [episode] = _silenced_alerts(device)
    assert episode.severity == "low"
    _talk(device, now + 10 * MIN)
    grace = get_settings().silence_return_grace_s
    back = now + 11 * MIN
    assert _run(tenant, back).verified == 0
    # The grace is over, but the shutdown is not checked yet: the silence is not concluded (nor resolved) early.
    assert _run(tenant, back + timedelta(seconds=grace + 5)).concluded == 0
    [shutdown] = _shutdowns(device)
    assert shutdown.summary["shutdown_state"] == "pending" and shutdown.summary["shutdown_back_at"]
    _talk(device, back + 2 * 60 * MIN)
    late = back + timedelta(seconds=get_settings().agent_session_ttl_s) + silence.SHUTDOWN_PROOF_SLACK + MIN
    result = _run(tenant, late)
    assert (result.verified, result.concluded) == (1, 1)
    [shutdown] = _shutdowns(device)
    assert (shutdown.severity, shutdown.summary["shutdown_state"]) == ("high", "unverified")
    [episode] = _silenced_alerts(device)
    assert (episode.severity, episode.status, episode.summary["shutdown_check"]) == ("high", "new", "unverified")


def test_a_late_shutdown_report_uses_the_boot_seen_before_the_silence():
    """The stops were journaled and arrive after the return, when the device already proved its new boot: the boot
    it proved before the silence (kept on the episode) is the one compared."""
    tenant = make_tenant()
    now = utc_now()
    device = _device(tenant, 30 * MIN, "srv-late")
    _prove_boot(device, BOOT_A, now - 50 * MIN)
    _run(tenant, now)
    [episode] = _silenced_alerts(device)
    assert episode.severity == "high" and episode.summary["boot_id_at_silence"] == BOOT_A
    _talk(device, now + 10 * MIN)
    _prove_boot(device, BOOT_B, now + 10 * MIN)
    _ingest(tenant, device, _shutdown_rows("lt", int((now - 31 * MIN).timestamp())))
    [shutdown] = _shutdowns(device)
    assert shutdown.summary["shutdown_boot_id"] == ""  # the proof on record is already the new boot
    _run(tenant, now + 11 * MIN)
    _run(tenant, now + 11 * MIN + timedelta(seconds=get_settings().silence_return_grace_s + 5))
    [shutdown] = _shutdowns(device)
    assert shutdown.summary["shutdown_state"] == "rebooted" and shutdown.summary["shutdown_boot_id"] == BOOT_A
    [episode] = _silenced_alerts(device)
    assert episode.status == "resolved" and episode.summary["shutdown_check"] == "rebooted"


def test_host_shutdown_evidence_rules():
    stop = {"host_shutdown": "true", "authorized": "false"}
    assert not silence.is_tamper_evidence("SENSOR-STOPPING", {**stop, "shutdown_state": "pending"})
    assert not silence.is_tamper_evidence("SENSOR-STOPPING", {**stop, "shutdown_state": "rebooted"})
    assert silence.is_tamper_evidence("SENSOR-STOPPING", {**stop, "shutdown_state": "forged"})
    assert silence.is_tamper_evidence("SENSOR-STOPPING", {**stop, "shutdown_state": "unverified"})
    assert silence.is_tamper_evidence("SENSOR-STOPPING", stop)  # stored before the check existed: as before
    signed_badly = {**stop, "shutdown_state": "rebooted", "device_signature": "invalid"}
    assert silence.is_tamper_evidence("SENSOR-STOPPING", signed_badly)
    assert silence.is_tamper_evidence("SENSOR-STOPPING", {"authorized": "false"})
