"""The device's activity: the agent's own lifecycle notices, kept out of the alert queue (table ``device_activity``,
migration 0078; docs/features/atividade-do-agente.md).

Lab, 19/12/2026: every agent update left, per Linux host, 7 informational "alerts", all legitimate: the authorized
install window opened (twice: the sensor and the on-access each validate it) and closed, and four "Parada autorizada
do agente: <componente> por systemd (atualização publicada pela plataforma)". On a fleet of 2 000 hosts that is 14 000
items in the alert list per rollout, and they are the device's audit trail, not alerts.

What goes here instead of an alert (:func:`openedr.alerts.lifecycle_kind` decides, at ingest):

* ``install_window``: ``SENSOR-INSTALL-WINDOW`` sent informational with ``estado=aberta`` or ``estado=fechada`` (the
  agent validated the window itself: root's file, the installer alive with the same start time, in a
  ``sensor-promote``/``sensor-repair`` unit). ``summary.update_in_progress`` records whether the platform had an
  update of the agent in progress on the device then (``""`` when not: a repair the operator ran, or worth a look).
* ``authorized_stop``: ``SENSOR-STOPPING`` with ``authorized=true`` the PLATFORM confirmed (``authorization_check``
  ``platform_update``: an update it published; ``platform_token``: a maintenance window it signed).

Everything else stays an alert with its severity: an unauthorized stop, a stop only the host vouches for (MEDIUM
"autorizada localmente"), a stop during a host shutdown, the sensor down, any ``SENSOR-TAMPER-*``, a window in any
other state, and any notice whose device signature is invalid or made with another key.

The rows are written once (``ON CONFLICT DO NOTHING`` on the alert's own key) and read by the console
(``GET /api/devices/{id}/activity``) and the SIEM collector (``GET /api/integrations/v1/device-activity``). The agent's
row itself stays in the data lake (feed ``detections``) as before.
"""

import re
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr.models import Alert, DeviceActivity
from openedr.timeutil import iso, utc_now

INSTALL_WINDOW = "install_window"
AUTHORIZED_STOP = "authorized_stop"
KINDS = (INSTALL_WINDOW, AUTHORIZED_STOP)
MAX_PAGE = 200
# The ``details`` of the agent's window notice (17_sensor_wire/install_window.rs ``describe``): ``estado=aberta
# janela de instalação autorizada aberta: pid=66896 op=promote versão=3.3.0 unit=sensor-promote.service até=…``.
_WINDOW_FIELD = re.compile(r"(?<!\S)(estado|motivo|pid|op|versão|unit|até)=([A-Za-z0-9._+@:-]{1,128})")
_WINDOW_KEYS = {
    "estado": "state",
    "motivo": "reason",
    "pid": "installer_pid",
    "op": "operation",
    "versão": "version",
    "unit": "unit",
    "até": "until",
}
# What the console and the SIEM read of a stop (the anti-tamper fields the ingest parsed, openedr/alerts.py).
_STOP_KEYS = (
    "component",
    "authorized",
    "authorized_by",
    "authorization",
    "authorization_check",
    "device_signature",
    "requested_by_user",
    "requested_by_uid",
    "requested_by_pid",
    "requested_by_comm",
    "sender_comm",
    "via_systemd",
)


def window_fields(details: str) -> dict[str, str]:
    """The window's fields from the agent's ``details`` (``state`` ``aberta``/``fechada``, ``reason`` when closed,
    ``installer_pid``, ``operation``, ``version``, ``unit``, ``until`` in Unix seconds); absent keys are left out."""
    out: dict[str, str] = {}
    for key, value in _WINDOW_FIELD.findall(details or ""):
        out.setdefault(_WINDOW_KEYS[key], value)
    return out


def from_values(values: list[dict[str, Any]], kinds: list[str]) -> list[dict[str, Any]]:
    """The rows for the alert values the ingest diverted (``kinds[i]`` is the kind of ``values[i]``)."""
    now = utc_now()
    return [
        {
            "tenant_id": v["tenant_id"],
            "device_id": v["device_id"],
            "kind": kind,
            "source": v["source"],
            "external_id": v["external_id"],
            "policy_id": v["policy_id"],
            "title": v["title"],
            "summary": v["summary"],
            "event_id": v["event_id"],
            "observed_at": v["observed_at"],
            "created_at": now,
        }
        for v, kind in zip(values, kinds, strict=True)
    ]


def from_alert(alert: Alert, kind: str) -> dict[str, Any]:
    """The row for a stored alert that turned out to be a lifecycle notice (a stop confirmed after it was stored)."""
    return {
        "tenant_id": alert.tenant_id,
        "device_id": alert.device_id,
        "kind": kind,
        "source": alert.source,
        "external_id": alert.external_id,
        "policy_id": alert.policy_id,
        "title": alert.title,
        "summary": dict(alert.summary or {}),
        "event_id": alert.event_id,
        "alert_id": alert.id,
        "observed_at": alert.observed_at,
        "created_at": utc_now(),
    }


def record(db: Session, rows: list[dict[str, Any]]) -> int:
    """Write the notices once (a redelivery of the same agent event does nothing). Returns how many are new."""
    if not rows:
        return 0
    result = db.execute(
        pg_insert(DeviceActivity)
        .values(rows)
        .on_conflict_do_nothing(constraint="uq_device_activity_external")
        .returning(DeviceActivity.id)
    )
    return len(result.fetchall())


def view(row: DeviceActivity) -> dict[str, Any]:
    s = row.summary or {}
    out: dict[str, Any] = {
        "id": str(row.id),
        "device_id": str(row.device_id),
        "kind": row.kind,
        "policy_id": row.policy_id,
        "title": row.title,
        "observed_at": iso(row.observed_at),
        "created_at": iso(row.created_at),
        "source": row.source,
        "external_id": row.external_id,
        "event_id": row.event_id,
        "alert_id": str(row.alert_id) if row.alert_id else None,
        "details": str(s.get("details") or ""),
    }
    if row.kind == INSTALL_WINDOW:
        out["window"] = window_fields(str(s.get("details") or ""))
        out["update_in_progress"] = str(s.get("update_in_progress") or "")
    else:
        out["stop"] = {k: str(s.get(k) or "") for k in _STOP_KEYS}
    return out


def device_page(
    db: Session,
    tenant_id: uuid.UUID,
    device_id: uuid.UUID,
    limit: int,
    after: tuple[datetime, uuid.UUID] | None = None,
    kind: str | None = None,
) -> tuple[list[DeviceActivity], bool]:
    """The device's notices, newest first, after the keyset ``(observed_at, id)``. Returns the page and whether more
    follow."""
    stmt = select(DeviceActivity).where(DeviceActivity.tenant_id == tenant_id, DeviceActivity.device_id == device_id)
    if kind:
        stmt = stmt.where(DeviceActivity.kind == kind)
    if after is not None:
        at, last = after
        stmt = stmt.where(
            or_(
                DeviceActivity.observed_at < at,
                and_(DeviceActivity.observed_at == at, DeviceActivity.id < last),
            )
        )
    rows = list(
        db.execute(stmt.order_by(DeviceActivity.observed_at.desc(), DeviceActivity.id.desc()).limit(limit + 1))
        .scalars()
        .all()
    )
    return rows[:limit], len(rows) > limit
