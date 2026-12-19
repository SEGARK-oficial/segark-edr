"""Detection exceptions (docs/features/detection-exceptions.md): known-benign detections, closed as they arrive.

An administrator says "this rule, for this process (and/or this file), on this device / group / the whole
organisation, is a known false positive, until <date>, because <reason>". The exception can also be narrowed by who
ran the process (its parent's path, or any ancestor's path in the lineage the agent sent) and by its command line
(a pattern with ``*`` wildcards): "``OEDR-LNX-0108`` for ``systemctl restart sensor-*.service`` under
``/opt/acme/bin/deployer``" instead of "``OEDR-LNX-0108`` for ``systemctl``", which would blind the rule.

The platform keeps applying the agents' rules; the matching alerts are still stored (search, timeline, audit) but are
created already closed as ``false_positive`` with the exception named in the resolution and in
``summary.suppressed_by``. Nothing is dropped and nothing changes on the agent, so an exception never blinds the
sensor.

Guard rails:

* the agent's self-protection and anti-tamper alerts (``SENSOR-*``) are never matched: a stop, a silence or a
  tampering must always reach an analyst;
* an exception always expires (at most one year) and always names a rule (no "everything on this host", and no
  "any rule under this parent": the parent, ancestor and command-line conditions only narrow the named rule);
* process, file, parent and ancestor paths are exact or end in ``*`` (a prefix): no other pattern syntax; a parent or
  ancestor prefix keeps at least :data:`MIN_PREFIX` characters (``/*`` would be every process);
* a command-line pattern matches the whole command line, ``*`` matches any run of characters (no regular
  expressions: matching is linear), and it keeps at least :data:`MIN_LITERAL` characters that are not ``*``;
* a condition the alert has no data for never matches (an alert without lineage is never covered by an ancestor
  condition);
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
CMDLINE_PATTERN_MAX = 512
MIN_PREFIX = 4  # characters before the ``*`` of a parent or ancestor prefix
MIN_LITERAL = 3  # characters of a command-line pattern that are not ``*``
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


def valid_lineage_pattern(value: str) -> bool:
    """A parent or ancestor path: :func:`valid_path_pattern`, and a prefix is never shorter than :data:`MIN_PREFIX`."""
    return valid_path_pattern(value) and (not value.endswith("*") or len(value) - 1 >= MIN_PREFIX)


def valid_cmdline_pattern(value: str) -> bool:
    """One line up to :data:`CMDLINE_PATTERN_MAX`, ``*`` as the only special character, :data:`MIN_LITERAL` others."""
    if not value or len(value) > CMDLINE_PATTERN_MAX or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    return len(value.replace("*", "").strip()) >= MIN_LITERAL


def cmdline_matches(pattern: str | None, value: str | None) -> bool:
    """The whole command line against ``pattern``: ``*`` = any run of characters (none included), the rest literal.
    Leftmost-first search for each literal piece: linear, no backtracking (a pattern is never a regular expression)."""
    if not pattern:
        return True
    text = (value or "").strip()
    if not text:
        return False
    parts = pattern.split("*")
    if len(parts) == 1:
        return text == pattern
    head, *middle, tail = parts
    if not text.startswith(head):
        return False
    pos = len(head)
    for piece in middle:
        if not piece:
            continue
        found = text.find(piece, pos)
        if found < 0:
            return False
        pos = found + len(piece)
    return len(text) - pos >= len(tail) and text.endswith(tail)


def _context(summary: dict[str, Any]) -> dict[str, Any]:
    ctx = summary.get("context")
    return ctx if isinstance(ctx, dict) else {}


def parent_of(summary: dict[str, Any]) -> str:
    """The parent's executable: the flat column, else the parsed context, else the lineage's second node."""
    parent = _context(summary).get("parent")
    chain = _context(summary).get("lineage")
    node = chain[1] if isinstance(chain, list) and len(chain) > 1 and isinstance(chain[1], dict) else {}
    return str(
        summary.get("parent_exe") or (parent.get("exe") if isinstance(parent, dict) else "") or node.get("exe") or ""
    ).strip()


def ancestors_of(summary: dict[str, Any]) -> list[str]:
    """Every ancestor's executable the alert knows: the parent, then the agent's lineage above the process."""
    out = [parent_of(summary)]
    chain = _context(summary).get("lineage")
    if isinstance(chain, list):
        out += [str(n.get("exe") or "").strip() for n in chain[1:] if isinstance(n, dict)]
    return [p for p in dict.fromkeys(out) if p]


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
    parent_path: str | None = None
    ancestor_path: str | None = None
    cmdline_pattern: str | None = None

    def covers(self, summary: dict[str, Any]) -> bool:
        """Every condition the exception sets holds for the alert (a condition left empty always holds)."""
        if not (
            path_matches(self.process_path, _process_of(summary)) and path_matches(self.file_path, _file_of(summary))
        ):
            return False
        if self.parent_path and not path_matches(self.parent_path, parent_of(summary)):
            return False
        if self.ancestor_path and not any(path_matches(self.ancestor_path, a) for a in ancestors_of(summary)):
            return False
        return cmdline_matches(self.cmdline_pattern, str(summary.get("cmdline") or ""))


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
    return [
        Rule(
            r.id,
            r.name,
            r.policy_id,
            r.process_path,
            r.file_path,
            r.parent_path,
            r.ancestor_path,
            r.cmdline_pattern,
        )
        for r in rows
    ]


def match(rules: list[Rule], policy_id: str, summary: dict[str, Any]) -> Rule | None:
    if protected_rule(policy_id):
        return None
    for rule in rules:
        if rule.policy_id != policy_id:
            continue
        if rule.covers(summary):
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
        "parent_path": row.parent_path,
        "ancestor_path": row.ancestor_path,
        "cmdline_pattern": row.cmdline_pattern,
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
