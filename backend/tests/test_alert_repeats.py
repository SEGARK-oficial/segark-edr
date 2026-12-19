"""Lab, 18/12/2026: each host's automatic agent update raised 14 alerts (7 ``systemctl`` x ``OEDR-LNX-0108`` and
``OEDR-LNX-0114``), 28 thousand per round on a fleet of 2 000.

* A burst of the same rule on one device from the same parent is one alert with its count and targets
  (openedr/alerts.py ``_fold_repeats``), and a real attack keeps alerting: another device, another parent, a higher
  severity, after the window, a closed alert.
* The installer's ``systemctl`` during an update the platform recorded is closed as it arrives, informational, with
  the reason (``_authorize_agent_update``); anything else (another rule, another ancestry, no update in progress, out
  of the window) is the normal alert.
* Detection exceptions narrowed by parent, ancestor and command line (openedr/detection_exceptions.py).
"""

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from openedr import alerts, detection_exceptions
from openedr.alerts import FeedRow
from openedr.db import session_scope
from openedr.models import (
    Action,
    AgentRelease,
    Alert,
    AlertHistory,
    DetectionException,
    Device,
    DeviceUpdateStatus,
)
from openedr.timeutil import utc_now
from tests import agent_rows
from tests.conftest import auth, login, make_tenant, make_user

BOOT = "5eed0b07"
INSTALLER = "/opt/sensor-spl.previous/bin/sensor-installer"
UNITS = (
    "sensor-responder",
    "sensor-fanotify",
    "sensor-ebpf",
    "sensor-agentd",
    "sensor-av",
    "sensor-updater",
    "sensor-netiso",
)
RULES = {
    "OEDR-LNX-0108": ("low", "Serviço de segurança ou de logs parado pelo gerenciador de serviços"),
    "OEDR-LNX-0114": ("medium", "Operação de ciclo de vida de serviço via systemctl"),
}


def _device(tenant: uuid.UUID, hostname: str = "rf-web01") -> uuid.UUID:
    with session_scope() as db:
        d = Device(tenant_id=tenant, hostname=hostname, last_seen_at=utc_now(), status_snapshot={})
        db.add(d)
        db.flush()
        return d.id


def _node(pid: int, ppid: int, exe: str, cmdline: str, tick: int = 4242) -> dict[str, Any]:
    return {"pid": pid, "ppid": ppid, "exe": exe, "cmdline": cmdline, "guid": f"{BOOT}:{pid}:{tick}", "uid": 0}


def _parent(exe: str = INSTALLER, pid: int = 7000) -> list[dict[str, Any]]:
    return [
        _node(pid, 1, exe, f"{exe} promote --payload /var/lib/sensor-spl/staged.tar.gz"),
        _node(1, 0, "/usr/lib/systemd/systemd", "/sbin/init"),
    ]


def _row(
    alert_id: str,
    policy: str,
    at: datetime,
    *,
    pid: int,
    cmdline: str,
    above: list[dict[str, Any]],
    severity: str | None = None,
) -> FeedRow:
    sev, name = RULES.get(policy, ("high", policy))
    row = agent_rows.detection(alert_id, pid, severity or sev, name=name, exe="/usr/bin/systemctl")["columns"]
    me = _node(pid, above[0]["pid"], "/usr/bin/systemctl", cmdline)
    row.update(
        policy_id=policy,
        name=name,
        cmdline=cmdline,
        ppid=str(above[0]["pid"]),
        parent_exe=above[0]["exe"],
        process_guid=me["guid"],
        parent_guid=above[0]["guid"],
        lineage=json.dumps([me, *above]),
        context_source="engine",
    )
    return FeedRow("detections", row, alert_id, at)


def _burst(prefix: str, at: datetime, above: list[dict[str, Any]] | None = None, verb: str = "restart") -> list:
    """The update's 7 ``systemctl`` x the 2 rules, one second apart (as the installer ran them)."""
    above = above or _parent()
    rows = []
    for i, unit in enumerate(UNITS):
        for policy in RULES:
            rows.append(
                _row(
                    f"{prefix}-{policy}-{i}",
                    policy,
                    at + timedelta(seconds=i),
                    pid=7100 + i,
                    cmdline=f"systemctl {verb} {unit}.service",
                    above=above,
                )
            )
    return rows


def _ingest(tenant: uuid.UUID, device: uuid.UUID, rows: list[FeedRow]) -> int:
    with session_scope() as db:
        return alerts.ingest(db, tenant, device, rows)


def _stored(device: uuid.UUID) -> list[Alert]:
    with session_scope() as db:
        rows = db.execute(select(Alert).where(Alert.device_id == device).order_by(Alert.first_seen)).scalars().all()
        for a in rows:
            db.expunge(a)
        return list(rows)


def _by_rule(device: uuid.UUID) -> dict[str, list[Alert]]:
    out: dict[str, list[Alert]] = {}
    for a in _stored(device):
        out.setdefault(a.policy_id, []).append(a)
    return out


def _release(version: str) -> None:
    with session_scope() as db:
        db.add(
            AgentRelease(
                version=version,
                arch="x86_64",
                sha256=uuid.uuid4().hex + uuid.uuid4().hex,
                size=1,
                manifest_sha256="0" * 64,
                installer_sha256="1" * 64,
                release_key="2" * 64,
                mode="systemd",
                contents={},
                channel="beta",
                source="github",
            )
        )


def _version() -> str:
    return f"3.3.0-dev.{uuid.uuid4().int % 10**6}"


def _status(tenant: uuid.UUID, device: uuid.UUID, **values: Any) -> None:
    with session_scope() as db:
        db.merge(DeviceUpdateStatus(device_id=device, tenant_id=tenant, **values))


# ------------------------------------------------------------------------------------------------ 1. grouping


def test_the_update_burst_is_one_alert_per_rule_with_its_count_and_targets():
    tenant = make_tenant()
    device = _device(tenant)
    t0 = utc_now() - timedelta(hours=1)  # no update recorded: the normal alerts, grouped
    assert _ingest(tenant, device, _burst("b", t0)) == 2
    by_rule = _by_rule(device)
    assert sorted(by_rule) == sorted(RULES)
    for policy, (severity, title) in RULES.items():
        [a] = by_rule[policy]
        assert (a.title, a.severity, a.status) == (title, severity, "new")
        s = a.summary
        assert s["occurrences"] == "7"
        assert s["repeat_targets"] == [f"systemctl restart {u}.service" for u in UNITS]
        assert s["repeat_targets_omitted"] == "0" and s["repeat_window_s"] == "600"
        assert (a.last_seen - a.first_seen) == timedelta(seconds=6)
        assert "update_authorized" not in s

    # The agent delivers the same rows again (a reset WAL): nothing counts twice.
    assert _ingest(tenant, device, _burst("b", t0)) == 0
    assert {a.summary["occurrences"] for a in _stored(device)} == {"7"}

    # One more within the window, in a later batch: the stored alert counts it.
    late = _row(
        "b-late",
        "OEDR-LNX-0114",
        t0 + timedelta(minutes=3),
        pid=7200,
        cmdline="systemctl stop x.service",
        above=_parent(),
    )
    assert _ingest(tenant, device, [late]) == 0
    [a] = _by_rule(device)["OEDR-LNX-0114"]
    assert a.summary["occurrences"] == "8" and a.summary["repeat_targets"][-1] == "systemctl stop x.service"
    assert a.last_seen == t0 + timedelta(minutes=3)
    assert _ingest(tenant, device, [late]) == 0  # its redelivery too
    assert _by_rule(device)["OEDR-LNX-0114"][0].summary["occurrences"] == "8"


def test_a_real_attack_keeps_alerting_beside_a_grouped_alert():
    tenant = make_tenant()
    device, other_device = _device(tenant), _device(tenant, "rf-db01")
    t0 = utc_now() - timedelta(hours=1)
    _ingest(tenant, device, _burst("g", t0))
    attacker = [_node(6666, 6600, "/tmp/.x/kworker", "/tmp/.x/kworker"), *_parent("/usr/sbin/sshd", 6600)]
    rows = [
        # the same rule, another parent (the intruder's shell): its own alert
        _row(
            "atk-1",
            "OEDR-LNX-0108",
            t0 + timedelta(seconds=30),
            pid=6700,
            cmdline="systemctl stop auditd",
            above=attacker,
        ),
        # the same rule and parent, but more severe than the grouped alert: its own alert...
        _row(
            "atk-2",
            "OEDR-LNX-0108",
            t0 + timedelta(seconds=40),
            pid=6701,
            cmdline="systemctl stop rsyslog",
            above=_parent(),
            severity="high",
        ),
        # ...that takes the next occurrences of that severity
        _row(
            "atk-3",
            "OEDR-LNX-0108",
            t0 + timedelta(seconds=50),
            pid=6702,
            cmdline="systemctl mask rsyslog",
            above=_parent(),
            severity="high",
        ),
        # after the window (10 min from the group's first occurrence): a new alert
        _row(
            "atk-4",
            "OEDR-LNX-0108",
            t0 + timedelta(minutes=11),
            pid=6703,
            cmdline="systemctl stop journald",
            above=_parent(),
        ),
    ]
    assert _ingest(tenant, device, rows) == 3
    alerts_0108 = _by_rule(device)["OEDR-LNX-0108"]
    got = sorted((a.severity, a.summary.get("occurrences", "1")) for a in alerts_0108)
    assert got == [("high", "2"), ("low", "1"), ("low", "1"), ("low", "7")]
    # the same burst on another device is that device's alert
    assert _ingest(tenant, other_device, _burst("g", t0)) == 2


def test_a_closed_alert_never_takes_a_new_occurrence():
    tenant = make_tenant()
    device = _device(tenant)
    t0 = utc_now() - timedelta(hours=1)
    _ingest(tenant, device, _burst("c", t0)[:2])
    with session_scope() as db:
        for a in db.execute(select(Alert).where(Alert.device_id == device)).scalars():
            a.status, a.closed_at = "resolved", utc_now()
    later = _row(
        "c-2", "OEDR-LNX-0108", t0 + timedelta(seconds=20), pid=7300, cmdline="systemctl stop auditd", above=_parent()
    )
    assert _ingest(tenant, device, [later]) == 1
    statuses = sorted(a.status for a in _by_rule(device)["OEDR-LNX-0108"])
    assert statuses == ["new", "resolved"]


@pytest.mark.parametrize(
    ("policy", "summary", "external_id", "foldable"),
    [
        ("OEDR-LNX-0108", {}, "a1", True),
        ("SENSOR-TAMPER-STOP", {}, "a1", False),
        ("SENSOR-STOPPING", {}, "a1", False),
        ("SENSOR-TAMPER-BLOCKED", {}, "a1", False),
        ("sensor-down", {}, "a1", False),
        ("RESPONSE:OEDR-LNX-0108", {}, "a1", False),
        ("openedr.ransomguard", {}, "ransomware:7", False),
        ("AV Alert Forwarding", {"threat_name": "EICAR"}, "a1", False),
    ],
)
def test_self_protection_malware_ransomware_and_responses_are_never_grouped(policy, summary, external_id, foldable):
    v = {"source": "detection", "policy_id": policy, "summary": summary, "external_id": external_id}
    assert alerts._repeat_foldable(v) is foldable


def test_tamper_alerts_keep_their_own_rule():
    tenant = make_tenant()
    device = _device(tenant)
    t0 = utc_now() - timedelta(hours=1)
    rows = []
    for i, unit in enumerate(("sensor-agentd", "sensor-ebpf")):
        r = _row(
            f"tp-{i}",
            "SENSOR-TAMPER-STOP",
            t0 + timedelta(seconds=i),
            pid=7400 + i,
            cmdline=f"systemctl stop {unit}",
            above=_parent("/bin/bash"),
            severity="high",
        )
        r.columns["details"] = f"categoria=unit operacao=stop alvo={unit}.service via=exec autorizado=false"
        rows.append(r)
    _ingest(tenant, device, rows)
    tamper = _by_rule(device)["SENSOR-TAMPER-STOP"]
    assert len(tamper) == 2 and all("repeat_targets" not in a.summary for a in tamper)


# ------------------------------------------------------------------------------------- 2. the agent's update


def test_the_installer_during_a_confirmed_update_is_closed_as_authorized():
    tenant = make_tenant()
    device = _device(tenant)
    version = _version()
    _release(version)
    now = utc_now()
    _status(tenant, device, installed_version=version, previous_version="3.3.0-dev.962", version_changed_at=now)
    assert _ingest(tenant, device, _burst("u", now - timedelta(minutes=2))) == 2
    for policy, (_, title) in RULES.items():
        [a] = _by_rule(device)[policy]
        assert (a.severity, a.status) == ("informational", "resolved")
        assert a.title == title + " (autorizado: atualização do agente)"
        assert a.summary["update_authorized"] == "version_confirmed"
        assert a.summary["update_installer"] == INSTALLER
        assert a.summary["occurrences"] == "7"
        assert a.resolution.startswith("Autorizado: atualização do agente emitida pela plataforma")


def test_an_update_now_or_an_announced_version_vouches_too_but_a_deferred_one_does_not():
    tenant = make_tenant()
    now = utc_now()
    # "Atualizar agora" sent a minute before
    d1 = _device(tenant, "un-1")
    with session_scope() as db:
        db.add(
            Action(
                tenant_id=tenant,
                device_id=d1,
                app_id="CORE",
                kind="UpdateNow",
                reason="atualizar",
                state="succeeded",
                created_at=now - timedelta(minutes=3),
                delivered_at=now - timedelta(minutes=2),
                expires_at=now + timedelta(hours=1),
            )
        )
    _ingest(tenant, d1, _burst("un", now - timedelta(minutes=1)))
    assert {a.summary.get("update_authorized") for a in _stored(d1)} == {"update_now"}
    # a published version announced as staged, nothing deferring it
    version = _version()
    _release(version)
    d2 = _device(tenant, "pv-1")
    _status(tenant, d2, installed_version="3.3.0-dev.962", pending_version=version, reported_at=now)
    _ingest(tenant, d2, _burst("pv", now - timedelta(minutes=1)))
    assert {a.summary.get("update_authorized") for a in _stored(d2)} == {"pending_version"}
    # the same, deferred to a maintenance window: no update running now
    d3 = _device(tenant, "pv-2")
    _status(
        tenant,
        d3,
        installed_version="3.3.0-dev.962",
        pending_version=version,
        product_deferred="window",
        reported_at=now,
    )
    _ingest(tenant, d3, _burst("pd", now - timedelta(minutes=1)))
    assert {a.severity for a in _stored(d3)} == {"low", "medium"}
    # a version the platform never published
    d4 = _device(tenant, "pv-3")
    _status(tenant, d4, installed_version="3.3.0-dev.962", pending_version="9.9.9-forged", reported_at=now)
    _ingest(tenant, d4, _burst("pf", now - timedelta(minutes=1)))
    assert {a.status for a in _stored(d4)} == {"new"}


@pytest.mark.parametrize(
    "case",
    ["no_update", "other_lineage", "lookalike_path", "out_of_window", "other_rule", "other_device"],
)
def test_without_the_installer_and_an_update_in_progress_the_alert_is_normal(case):
    tenant = make_tenant()
    device = _device(tenant)
    version = _version()
    _release(version)
    now = utc_now()
    target = device
    at = now - timedelta(minutes=1)
    above = _parent()
    if case != "no_update":
        _status(tenant, device, installed_version=version, previous_version="3.3.0-dev.962", version_changed_at=now)
    if case == "other_lineage":
        above = _parent("/bin/bash")
    elif case == "lookalike_path":
        above = _parent("/opt/sensor-spl.evil/bin/sensor-installer")
    elif case == "out_of_window":
        at = now - timedelta(hours=1)
    elif case == "other_device":
        target = _device(tenant, "rf-app01")
    policy = "OEDR-LNX-0199" if case == "other_rule" else "OEDR-LNX-0108"
    row = _row(f"n-{case}", policy, at, pid=7500, cmdline="systemctl stop rsyslog.service", above=above)
    _ingest(tenant, target, [row])
    [a] = _stored(target)
    assert a.status == "new" and "update_authorized" not in a.summary
    assert a.severity in ("low", "high")


def test_alerts_that_arrive_before_the_new_version_are_authorized_when_it_is_confirmed():
    from openedr.gateway.app import _store_update_status

    tenant = make_tenant()
    device = _device(tenant)
    version = _version()
    _release(version)
    now = utc_now()
    _status(tenant, device, installed_version="3.3.0-dev.962", reported_at=now - timedelta(minutes=30))
    _ingest(tenant, device, _burst("r", now - timedelta(minutes=2)))
    assert {a.status for a in _stored(device)} == {"new"}
    # an intruder's systemctl in the same minutes is never relabelled
    intruder = _row(
        "r-atk",
        "OEDR-LNX-0108",
        now - timedelta(minutes=1),
        pid=7600,
        cmdline="systemctl stop auditd",
        above=_parent("/bin/bash", 6000),
    )
    _ingest(tenant, device, [intruder])
    with session_scope() as db:
        _store_update_status(db, db.get(Device, device), {"agentVersion": version}, now)
    by_event = {a.event_id: a for a in _stored(device)}
    assert by_event["r-atk"].status == "new" and by_event["r-atk"].severity == "low"
    authorized = [a for a in by_event.values() if a.event_id != "r-atk"]
    assert len(authorized) == 2
    assert {(a.severity, a.status, a.summary["update_authorized"]) for a in authorized} == {
        ("informational", "resolved", "version_confirmed")
    }
    with session_scope() as db:
        actors = db.execute(
            select(AlertHistory.actor).where(AlertHistory.alert_id.in_([a.id for a in authorized]))
        ).scalars()
        assert set(actors) == {"system:agent-update"}


# ------------------------------------------------------------------------- 3. exceptions with conditions


def _summary(parent: str, cmdline: str, chain: list[str]) -> dict[str, Any]:
    return {
        "exe": "/usr/bin/systemctl",
        "parent_exe": parent,
        "cmdline": cmdline,
        "context": {"lineage": [{"exe": "/usr/bin/systemctl"}, *({"exe": e} for e in chain)]},
    }


def test_conditions_by_parent_ancestor_and_command_line():
    rule = detection_exceptions.Rule(
        uuid.uuid4(),
        "deployer",
        "OEDR-LNX-0114",
        None,
        None,
        parent_path="/opt/acme/bin/deployer",
        cmdline_pattern="systemctl restart acme-*.service",
    )
    ok = _summary("/opt/acme/bin/deployer", "systemctl restart acme-web.service", ["/opt/acme/bin/deployer"])
    assert detection_exceptions.match([rule], "OEDR-LNX-0114", ok) is rule
    # the attacker stopping the logs from the same parent, another command line: still alerts
    assert detection_exceptions.match([rule], "OEDR-LNX-0114", {**ok, "cmdline": "systemctl stop rsyslog"}) is None
    # another parent, same command line
    assert detection_exceptions.match([rule], "OEDR-LNX-0114", {**ok, "parent_exe": "/bin/bash"}) is None
    # another rule
    assert detection_exceptions.match([rule], "OEDR-LNX-0108", ok) is None
    anc = detection_exceptions.Rule(uuid.uuid4(), "acme", "OEDR-LNX-0108", None, None, ancestor_path="/opt/acme/*")
    deep = _summary("/bin/sh", "systemctl stop acme", ["/bin/sh", "/opt/acme/bin/deployer", "/sbin/init"])
    assert detection_exceptions.match([anc], "OEDR-LNX-0108", deep) is anc
    assert detection_exceptions.match([anc], "OEDR-LNX-0108", _summary("/bin/sh", "x", ["/bin/sh"])) is None
    # no lineage at all: an ancestor condition never matches
    assert detection_exceptions.match([anc], "OEDR-LNX-0108", {"exe": "/usr/bin/systemctl"}) is None


@pytest.mark.parametrize(
    ("pattern", "text", "matches"),
    [
        ("systemctl restart sensor-*.service", "systemctl restart sensor-av.service", True),
        ("systemctl restart sensor-*.service", "systemctl restart sensor-av.service; rm -rf /", False),
        ("systemctl * rsyslog*", "systemctl stop rsyslog.service", True),
        ("*rsyslog*", "systemctl stop rsyslog", True),
        ("a*b*c", "acb", False),
        ("exact cmd", "exact cmd", True),
        ("exact cmd", "exact cmd --more", False),
        ("x*", "", False),
    ],
)
def test_the_command_line_pattern_is_a_whole_line_glob(pattern, text, matches):
    assert detection_exceptions.cmdline_matches(pattern, text) is matches


def _admin(api) -> tuple[uuid.UUID, dict[str, str]]:
    tenant = make_tenant()
    _, admin = make_user(tenant, "admin")
    return tenant, auth(login(api, admin))


def _body(**extra: Any) -> dict[str, Any]:
    return {
        "name": "deployer acme",
        "reason": "O deployer interno reinicia os serviços da acme",
        "policy_id": "OEDR-LNX-0114",
        "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        **extra,
    }


def test_the_api_creates_and_audits_a_conditioned_exception_and_refuses_broad_ones(api, gw):
    tenant, headers = _admin(api)
    r = api.post(
        "/api/detection-exceptions",
        json=_body(parent_path="/opt/acme/bin/deployer", cmdline_pattern="systemctl restart acme-*.service"),
        headers=headers,
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["parent_path"], body["ancestor_path"], body["cmdline_pattern"], body["scope"]) == (
        "/opt/acme/bin/deployer",
        None,
        "systemctl restart acme-*.service",
        "tenant",
    )
    listed = api.get("/api/detection-exceptions", headers=headers).json()["items"]
    assert listed[0]["cmdline_pattern"] == "systemctl restart acme-*.service"
    from openedr.models import AuditEvent

    with session_scope() as db:
        event = db.execute(
            select(AuditEvent).where(AuditEvent.tenant_id == tenant, AuditEvent.action == "detection_exception.create")
        ).scalar_one()
        assert event.detail["parent_path"] == "/opt/acme/bin/deployer"
        assert event.detail["cmdline_pattern"] == "systemctl restart acme-*.service"
    for bad in (
        {"ancestor_path": "/*"},  # every process
        {"parent_path": "relative*x"},
        {"cmdline_pattern": "**"},
        {"cmdline_pattern": "a*"},
        {"cmdline_pattern": "line\nbreak"},
    ):
        r = api.post("/api/detection-exceptions", json=_body(**bad), headers=headers)
        assert r.status_code == 400, (bad, r.text)
    # a rule is always named; the agent's own alerts never
    r = api.post("/api/detection-exceptions", json=_body(policy_id="", parent_path="/opt/a/b"), headers=headers)
    assert r.status_code in (400, 422)
    r = api.post(
        "/api/detection-exceptions", json=_body(policy_id="SENSOR-TAMPER-STOP", parent_path="/opt/a/b"), headers=headers
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "protected_rule"


def test_a_conditioned_exception_closes_only_what_it_names_at_ingest():
    tenant = make_tenant()
    device = _device(tenant)
    with session_scope() as db:
        db.add(
            DetectionException(
                tenant_id=tenant,
                name="deployer acme",
                reason="O deployer interno reinicia os serviços",
                policy_id="OEDR-LNX-0108",
                parent_path="/opt/acme/bin/deployer",
                cmdline_pattern="systemctl stop acme-*.service",
                device_id=device,
                expires_at=utc_now() + timedelta(days=1),
            )
        )
    t0 = utc_now() - timedelta(hours=1)
    deployer = _parent("/opt/acme/bin/deployer", 8000)
    rows = [
        _row("dx-1", "OEDR-LNX-0108", t0, pid=8100, cmdline="systemctl stop acme-web.service", above=deployer),
        _row(
            "dx-2",
            "OEDR-LNX-0108",
            t0 + timedelta(seconds=1),
            pid=8101,
            cmdline="systemctl stop acme-db.service",
            above=deployer,
        ),
        # the same parent stopping the logs: not covered, alerts (and is not grouped under the closed one)
        _row(
            "dx-3",
            "OEDR-LNX-0108",
            t0 + timedelta(seconds=2),
            pid=8102,
            cmdline="systemctl stop rsyslog.service",
            above=deployer,
        ),
    ]
    assert _ingest(tenant, device, rows) == 2
    got = sorted((a.status, a.summary.get("occurrences", "1"), a.summary.get("cmdline")) for a in _stored(device))
    assert got == [
        ("false_positive", "2", "systemctl stop acme-web.service"),
        ("new", "1", "systemctl stop rsyslog.service"),
    ]
