"""Detection exceptions (docs/features/detection-exceptions.md): known-benign detections, closed as they arrive.

An administrator says "this rule, for this process (and/or this file), on this device / group / the whole
organisation, is a known false positive, until <date>, because <reason>". The platform keeps applying the agents'
rules; the matching alerts are still stored (search, timeline, audit) but are created already closed as
``false_positive`` with the exception named in the resolution and in ``summary.suppressed_by``. Nothing is dropped
and nothing changes on the agent, so an exception never blinds the sensor.

Guard rails:

* the agent's self-protection and anti-tamper alerts (``SENSOR-*``) are never matched: a stop, a silence or a
  tampering must always reach an analyst;
* an exception always expires (at most one year) and always names a rule (no "everything on this host");
* process and file paths are exact or end in ``*`` (a prefix): no other pattern syntax;
* every creation and removal is audited, and each exception counts how many detections it closed and when.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from openedr.models import DetectionException, Device
from openedr.timeutil import iso

MAX_VALIDITY = timedelta(days=365)
NAME_MAX = 120
REASON_MAX = 500
PATH_MAX = 1024
# The agent's self-protection and anti-tamper rules (alerts.py SENSOR_*): never closed by an exception.
PROTECTED_PREFIX = "SENSOR-"
# A rule id as the agent sends it (``RULE-LINUX-CONTAINER-MOUNT``, a signature name like ``SH/Base64Exec-A``):
# any single-line text up to the column size.
RULE_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,160}$")


def protected_rule(policy_id: str) -> bool:
    return policy_id.upper().startswith(PROTECTED_PREFIX)


def valid_path_pattern(value: str) -> bool:
    """Exact path, or a prefix ending in a single ``*``; no control characters, no other wildcards."""
    if not value or len(value) > PATH_MAX or any(ord(ch) < 32 for ch in value):
        return False
    body = value[:-1] if value.endswith("*") else value
    return "*" not in body and "?" not in body and "[" not in body


def path_matches(pattern: str | None, value: str | None) -> bool:
    if not pattern:
        return True  # no condition on this field
    text = (value or "").strip()
    if not text:
        return False
    return text.startswith(pattern[:-1]) if pattern.endswith("*") else text == pattern


def _process_of(summary: dict[str, Any]) -> str:
    return str(summary.get("exe") or summary.get("process_path") or "")


def _file_of(summary: dict[str, Any]) -> str:
    return str(summary.get("path") or summary.get("target_path") or summary.get("file_path") or "")


@dataclass(frozen=True)
class Rule:
    id: uuid.UUID
    name: str
    policy_id: str
    process_path: str | None
    file_path: str | None


def live_rules(db: Session, tenant_id: uuid.UUID, device: Device | None, now: datetime) -> list[Rule]:
    """The tenant's exceptions in force for this device (its own, its group's, the organisation's)."""
    scope = [DetectionException.device_id.is_(None) & DetectionException.group_name.is_(None)]
    if device is not None:
        scope.append(DetectionException.device_id == device.id)
        if device.group_name:
            scope.append(DetectionException.group_name == device.group_name)
    rows = db.execute(
        select(DetectionException).where(
            DetectionException.tenant_id == tenant_id,
            DetectionException.removed_at.is_(None),
            DetectionException.expires_at > now,
            or_(*scope),
        )
    ).scalars()
    return [Rule(r.id, r.name, r.policy_id, r.process_path, r.file_path) for r in rows]


def match(rules: list[Rule], policy_id: str, summary: dict[str, Any]) -> Rule | None:
    if protected_rule(policy_id):
        return None
    for rule in rules:
        if rule.policy_id != policy_id:
            continue
        if path_matches(rule.process_path, _process_of(summary)) and path_matches(rule.file_path, _file_of(summary)):
            return rule
    return None


def apply(db: Session, tenant_id: uuid.UUID, device_id: uuid.UUID, values: list[dict[str, Any]], now: datetime) -> int:
    """Closes, in place, the alert values an exception covers (before they are inserted) and counts the hits.

    Every value gets the same ``status`` / ``resolution`` / ``closed_at`` keys, so the batch insert stays one
    statement whatever matched."""
    for v in values:
        v.setdefault("status", "new")
        v.setdefault("resolution", None)
        v.setdefault("closed_at", None)
    rules = live_rules(db, tenant_id, db.get(Device, device_id), now)
    if not rules:
        return 0
    hits: dict[uuid.UUID, int] = {}
    for v in values:
        rule = match(rules, str(v.get("policy_id") or ""), v.get("summary") or {})
        if rule is None:
            continue
        v["status"] = "false_positive"
        v["closed_at"] = now
        v["resolution"] = f"Suprimida pela exceção «{rule.name}» (falso positivo conhecido)"
        v["summary"] = {**(v.get("summary") or {}), "suppressed_by": str(rule.id), "suppressed_name": rule.name}
        hits[rule.id] = hits.get(rule.id, 0) + 1
    for rule_id, n in hits.items():
        db.execute(
            update(DetectionException)
            .where(DetectionException.id == rule_id)
            .values(hits=DetectionException.hits + n, last_hit_at=now)
        )
    return sum(hits.values())


def view(row: DetectionException, hostname: str | None = None) -> dict[str, Any]:
    scope = "device" if row.device_id else "group" if row.group_name else "tenant"
    return {
        "id": str(row.id),
        "name": row.name,
        "reason": row.reason,
        "policy_id": row.policy_id,
        "process_path": row.process_path,
        "file_path": row.file_path,
        "scope": scope,
        "device_id": str(row.device_id) if row.device_id else None,
        "hostname": hostname,
        "group_name": row.group_name,
        "created_by": str(row.created_by) if row.created_by else None,
        "created_at": iso(row.created_at),
        "expires_at": iso(row.expires_at),
        "removed_at": iso(row.removed_at) if row.removed_at else None,
        "hits": row.hits,
        "last_hit_at": iso(row.last_hit_at) if row.last_hit_at else None,
        "source_alert_id": str(row.source_alert_id) if row.source_alert_id else None,
    }
