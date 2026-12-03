"""Device groups (migration 0042): the targets of policies, managed in the console.

* ``static``: the console adds and removes devices; membership is ``device.group_name`` (one static group per
  device; the enrollment token's group is where a new device lands). Removing a device
  from a group puts it back in ``default``.
* ``dynamic``: membership is computed from a rule (every condition present must hold): ``os`` (``linux`` or
  ``windows``), ``device_type`` (``server`` or ``workstation``), ``hostname`` (glob, case-insensitive: ``web-*``)
  and ``tag`` (``key`` or ``key:value``). A device can be in any number of dynamic groups.

A device's **type** (servers vs workstations, each with its own policies) is what its agent reports in
``isServer`` (``device.is_server``); a device that never reported it is a server on Linux (the Linux agent is a
server product and does not report it) and a workstation on Windows.
"""

import fnmatch
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from openedr.gateway.identity import TAG_KEY_RE
from openedr.models import Device, DeviceGroup
from openedr.timeutil import utc_now

DEFAULT_GROUP = "default"
GROUP_KINDS = ("static", "dynamic")


def device_type_of(device: Device) -> str:
    """``server`` or ``workstation`` (see the module docstring)."""
    if device.is_server is True:
        return "server"
    if device.is_server is False:
        return "workstation"
    return "workstation" if device.os == "windows" else "server"


def valid_group_name(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 128 or not value.isprintable():
        raise ValueError("group name must be 1-128 printable characters")
    return value


class GroupRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    os: Literal["linux", "windows"] | None = None
    device_type: Literal["server", "workstation"] | None = None
    hostname: str | None = Field(default=None, max_length=128)
    tag: str | None = Field(default=None, max_length=200)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or not value.isprintable() or " " in value:
            raise ValueError("hostname must be a glob without spaces (web-*, *.corp, db-??)")
        return value

    @field_validator("tag")
    @classmethod
    def _tag(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        key, sep, tag_value = value.partition(":")
        if not TAG_KEY_RE.match(key) or (sep and (not tag_value or not tag_value.isprintable())):
            raise ValueError("tag must be key or key:value (key [A-Za-z0-9_.-]{1,64})")
        return value

    @model_validator(mode="after")
    def _not_empty(self) -> "GroupRule":
        if not any(getattr(self, k) for k in ("os", "device_type", "hostname", "tag")):
            raise ValueError("a dynamic group needs at least one condition")
        return self


def normalise_rule(rule: Any) -> dict[str, Any]:
    """The stored rule (only the conditions present); raises ``ValueError`` with a readable reason."""
    try:
        model = GroupRule.model_validate(rule)
    except ValidationError as exc:
        raise ValueError("; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors()[:3])) from exc
    return model.model_dump(exclude_none=True)


def rule_matches(rule: dict[str, Any], device: Device) -> bool:
    if not rule:
        return False
    if rule.get("os") and device.os != rule["os"]:
        return False
    if rule.get("device_type") and device_type_of(device) != rule["device_type"]:
        return False
    if rule.get("hostname") and not fnmatch.fnmatchcase((device.hostname or "").lower(), rule["hostname"].lower()):
        return False
    if rule.get("tag"):
        tags = device.tags or {}
        key, sep, value = rule["tag"].partition(":")
        if key not in tags or (sep and str(tags[key]) != value):
            return False
    return True


def in_group(name: str, device: Device, dynamic: dict[str, dict[str, Any]]) -> bool:
    """Whether ``device`` is a member of the group ``name`` (``dynamic``: the tenant's dynamic group rules)."""
    rule = dynamic.get(name)
    if rule is not None:
        return rule_matches(rule, device)
    return name == (device.group_name or "")


def dynamic_rules(db: Session, tenant_id: uuid.UUID) -> dict[str, dict[str, Any]]:
    return {
        g.name: dict(g.rule or {})
        for g in db.execute(
            select(DeviceGroup).where(DeviceGroup.tenant_id == tenant_id, DeviceGroup.kind == "dynamic")
        ).scalars()
    }


def ensure_static_groups(db: Session, tenant_id: uuid.UUID) -> int:
    """Create a static group row for ``default`` and for every group name a device of the tenant uses (enrollment
    tokens and the device page set names freely). Inside the caller's transaction; returns how many were made."""
    known = set(db.execute(select(DeviceGroup.name).where(DeviceGroup.tenant_id == tenant_id)).scalars())
    used = set(
        db.execute(
            select(Device.group_name).where(Device.tenant_id == tenant_id, Device.group_name.is_not(None)).distinct()
        ).scalars()
    )
    missing = sorted(n for n in ({DEFAULT_GROUP} | used) if n and n not in known)
    now = utc_now()
    for name in missing:
        # Two requests may materialise the same name at once: the second one simply finds it there.
        db.execute(
            pg_insert(DeviceGroup)
            .values(id=uuid.uuid4(), tenant_id=tenant_id, name=name, kind="static", created_at=now, updated_at=now)
            .on_conflict_do_nothing(constraint="uq_device_group_tenant_name")
        )
    return len(missing)
