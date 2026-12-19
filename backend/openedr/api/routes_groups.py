"""Device groups: what policies target, managed in the console.

Static groups hold devices the administrator adds (``device.group_name``: one static group per device; removing a
device puts it back in ``default``). Dynamic groups compute their members from a rule (OS, device type, hostname
glob, tag). Every change that moves a device recompiles the affected manifests. See ``openedr/policy/groups.py``.
"""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit
from openedr.api.routes_devices import _online
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import (
    LIVE_HASH_STATES,
    Device,
    DeviceGroup,
    DevicePolicy,
    HashListEntry,
    Policy,
    PolicyAssignment,
    ReleaseRingGroup,
    User,
)
from openedr.policy.compiler import (
    ChunkCache,
    active_devices,
    compile_device,
    compile_tenant,
    load_blocklist,
    load_policies,
)
from openedr.policy.groups import (
    DEFAULT_GROUP,
    device_type_of,
    ensure_static_groups,
    in_group,
    normalise_rule,
    valid_group_name,
)
from openedr.timeutil import iso, utc_now

router = APIRouter(tags=["device-groups"])

MAX_MEMBERS_CHANGE = 1000
MAX_MEMBERS_SHOWN = 2000


class GroupCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    kind: Literal["static", "dynamic"] = "static"
    rule: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return valid_group_name(value)


class GroupPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    rule: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        return None if value is None else valid_group_name(value)


class MembersBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    add: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_MEMBERS_CHANGE)
    remove: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_MEMBERS_CHANGE)


# ------------------------------------------------------------------------------ helpers


def _group(db: Session, principal: Principal, group_id: uuid.UUID, lock: bool = False) -> DeviceGroup:
    query = select(DeviceGroup).where(DeviceGroup.id == group_id, DeviceGroup.tenant_id == principal.tenant_id)
    if lock:
        query = query.with_for_update()
    group = db.execute(query).scalar_one_or_none()
    if group is None:
        raise ApiError(404, "not_found", "device group not found")
    return group


def _rule(value: Any) -> dict[str, Any]:
    try:
        return normalise_rule(value)
    except ValueError as exc:
        raise ApiError(400, "invalid_rule", str(exc)) from exc


def _audit(
    db: Session, principal: Principal, request: Request, action: str, group: DeviceGroup, detail: dict[str, Any]
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device_group",
        target_id=str(group.id),
        ip=client_ip(request),
        detail={"name": group.name, "kind": group.kind, **detail},
    )


def _counts(members: list[Device]) -> dict[str, int]:
    return {
        "total": len(members),
        "linux": sum(1 for d in members if d.os != "windows"),
        "windows": sum(1 for d in members if d.os == "windows"),
        "servers": sum(1 for d in members if device_type_of(d) == "server"),
        "workstations": sum(1 for d in members if device_type_of(d) == "workstation"),
    }


def _targeting(db: Session, tenant_id: uuid.UUID) -> dict[str, list[dict[str, Any]]]:
    """Per group name, the non-archived policies that target it."""
    rows = db.execute(
        select(PolicyAssignment.target, Policy)
        .join(Policy, Policy.id == PolicyAssignment.policy_id)
        .where(
            PolicyAssignment.tenant_id == tenant_id,
            PolicyAssignment.scope == "group",
            Policy.archived_at.is_(None),
        )
        .order_by(Policy.type, Policy.device_type, Policy.priority)
    ).all()
    out: dict[str, list[dict[str, Any]]] = {}
    for name, p in rows:
        out.setdefault(name, []).append(
            {
                "id": str(p.id),
                "name": p.name,
                "type": p.type,
                "device_type": p.device_type,
                "priority": p.priority,
                "enabled": p.enabled,
            }
        )
    return out


def _usernames(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {u.id: u.username for u in db.execute(select(User).where(User.id.in_(wanted))).scalars()}


def _view(
    g: DeviceGroup,
    members: list[Device],
    policies: list[dict[str, Any]],
    names: dict[uuid.UUID, str],
) -> dict[str, Any]:
    return {
        "id": str(g.id),
        "name": g.name,
        "description": g.description,
        "kind": g.kind,
        "rule": g.rule,
        "is_default": g.name == DEFAULT_GROUP,
        "devices": _counts(members),
        "policies": policies,
        "created_at": iso(g.created_at),
        "updated_at": iso(g.updated_at),
        "updated_by": None if g.updated_by is None else {"id": str(g.updated_by), "username": names.get(g.updated_by)},
    }


def _members(group: DeviceGroup, devices: list[Device]) -> list[Device]:
    dynamic = {group.name: dict(group.rule or {})} if group.kind == "dynamic" else {}
    return [d for d in devices if in_group(group.name, d, dynamic)]


def _detail(db: Session, principal: Principal, group: DeviceGroup) -> dict[str, Any]:
    members = _members(group, active_devices(db, principal.tenant_id))
    names = _usernames(db, {group.updated_by})
    view = _view(group, members, _targeting(db, principal.tenant_id).get(group.name, []), names)
    view["members"] = [
        {
            "id": str(d.id),
            "hostname": d.hostname,
            "os": d.os,
            "os_name": d.os_name,
            "device_type": device_type_of(d),
            "online": _online(d),
            "last_seen_at": iso(d.last_seen_at),
        }
        for d in sorted(members, key=lambda d: (d.hostname.lower(), str(d.id)))[:MAX_MEMBERS_SHOWN]
    ]
    view["members_truncated"] = len(members) > MAX_MEMBERS_SHOWN
    return view


def _recompile(db: Session, tenant_id: uuid.UUID, devices: list[Device]) -> int:
    if not devices:
        return 0
    db.flush()
    loaded = load_policies(db, tenant_id)
    blocklist = load_blocklist(db, tenant_id)
    cache: ChunkCache = {}
    changed = 0
    for d in devices:
        previous = db.get(DevicePolicy, d.id)
        before = previous.desired_hash if previous is not None else None
        manifest = compile_device(db, d, loaded, cache, blocklist)
        if manifest is not None and manifest.desired_hash != before:
            changed += 1
    return changed


# ------------------------------------------------------------------------------ routes


@router.get("/device-groups")
def list_groups(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    if ensure_static_groups(db, principal.tenant_id):
        db.commit()
    groups = list(
        db.execute(
            select(DeviceGroup).where(DeviceGroup.tenant_id == principal.tenant_id).order_by(DeviceGroup.name)
        ).scalars()
    )
    devices = active_devices(db, principal.tenant_id)
    targeting = _targeting(db, principal.tenant_id)
    names = _usernames(db, {g.updated_by for g in groups})
    return {"items": [_view(g, _members(g, devices), targeting.get(g.name, []), names) for g in groups]}


@router.post("/device-groups", status_code=201)
def create_group(
    body: GroupCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ensure_static_groups(db, principal.tenant_id)
    rule = _rule(body.rule) if body.kind == "dynamic" else None
    if body.kind == "static" and body.rule is not None:
        raise ApiError(400, "invalid_rule", "a static group has no rule: add devices to it")
    now = utc_now()
    group = DeviceGroup(
        tenant_id=principal.tenant_id,
        name=body.name,
        description=body.description,
        kind=body.kind,
        rule=rule,
        created_by=principal.user.id,
        created_at=now,
        updated_by=principal.user.id,
        updated_at=now,
    )
    db.add(group)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "conflict", "a device group with this name exists") from exc
    _audit(db, principal, request, "device_group.create", group, {"rule": rule})
    db.commit()
    return _detail(db, principal, group)


@router.get("/device-groups/{group_id}")
def get_group(
    group_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return _detail(db, principal, _group(db, principal, group_id))


@router.patch("/device-groups/{group_id}")
def patch_group(
    group_id: uuid.UUID,
    body: GroupPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    group = _group(db, principal, group_id, lock=True)
    changes: dict[str, Any] = {}
    recompile = False
    if body.name is not None and body.name != group.name:
        if group.name == DEFAULT_GROUP:
            raise ApiError(409, "default_group", "the default group cannot be renamed")
        taken = db.execute(
            select(DeviceGroup.id).where(DeviceGroup.tenant_id == principal.tenant_id, DeviceGroup.name == body.name)
        ).scalar_one_or_none()
        used = db.execute(
            select(Device.id).where(Device.tenant_id == principal.tenant_id, Device.group_name == body.name).limit(1)
        ).scalar_one_or_none()
        if taken is not None or used is not None:
            raise ApiError(409, "conflict", "a device group with this name exists")
        old = group.name
        # Everything that names the group follows it: policy targets, members and the release ring mapping.
        db.execute(
            update(PolicyAssignment)
            .where(
                PolicyAssignment.tenant_id == principal.tenant_id,
                PolicyAssignment.scope == "group",
                PolicyAssignment.target == old,
            )
            .values(target=body.name)
        )
        # The "Restaurar e permitir" hashes allowed in the group (docs/features/quarentena.md) follow it too.
        db.execute(
            update(HashListEntry)
            .where(
                HashListEntry.tenant_id == principal.tenant_id,
                HashListEntry.scope == "group",
                HashListEntry.scope_target == old,
                HashListEntry.state.in_(LIVE_HASH_STATES),
            )
            .values(scope_target=body.name)
        )
        if group.kind == "static":
            db.execute(
                update(Device)
                .where(Device.tenant_id == principal.tenant_id, Device.group_name == old)
                .values(group_name=body.name)
            )
            db.execute(
                update(ReleaseRingGroup)
                .where(ReleaseRingGroup.tenant_id == principal.tenant_id, ReleaseRingGroup.group_name == old)
                .values(group_name=body.name)
            )
        group.name = body.name
        changes["name"] = {"before": old, "after": body.name}
    if "description" in body.model_fields_set and body.description != group.description:
        changes["description"] = body.description
        group.description = body.description
    if body.rule is not None:
        if group.kind != "dynamic":
            raise ApiError(400, "invalid_rule", "a static group has no rule: add devices to it")
        rule = _rule(body.rule)
        if rule != group.rule:
            changes["rule"] = {"before": group.rule, "after": rule}
            group.rule = rule
            recompile = True
    if not changes:
        return _detail(db, principal, group)
    group.updated_by = principal.user.id
    group.updated_at = utc_now()
    db.flush()
    changed = compile_tenant(db, principal.tenant_id) if recompile else 0
    _audit(db, principal, request, "device_group.update", group, {**changes, "devices_changed": changed})
    db.commit()
    return _detail(db, principal, group)


@router.post("/device-groups/{group_id}/members")
def change_members(
    group_id: uuid.UUID,
    body: MembersBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Add devices to a static group (moving them out of their current one) or remove them (back to
    ``default``)."""
    group = _group(db, principal, group_id, lock=True)
    if group.kind != "static":
        raise ApiError(400, "dynamic_group", "a dynamic group's members come from its rule")
    if set(body.add) & set(body.remove):
        raise ApiError(400, "invalid_request", "a device cannot be added and removed at once")
    if body.remove and group.name == DEFAULT_GROUP:
        raise ApiError(400, "default_group", "a device leaves the default group by joining another group")
    wanted = set(body.add) | set(body.remove)
    devices = {
        d.id: d
        for d in db.execute(
            select(Device)
            .where(Device.tenant_id == principal.tenant_id, Device.id.in_(wanted), Device.visible())
            .order_by(Device.id)
            .with_for_update()
        ).scalars()
    }
    missing = wanted - set(devices)
    if missing:
        raise ApiError(404, "not_found", f"{len(missing)} device(s) not found")
    if body.remove:
        ensure_static_groups(db, principal.tenant_id)  # "default" exists to receive them
    touched: list[Device] = []
    moves: list[dict[str, str]] = []
    for device_id in body.add:
        d = devices[device_id]
        if d.group_name != group.name:
            moves.append({"device": str(d.id), "hostname": d.hostname, "from": d.group_name, "to": group.name})
            d.group_name = group.name
            touched.append(d)
    for device_id in body.remove:
        d = devices[device_id]
        if d.group_name == group.name:
            moves.append({"device": str(d.id), "hostname": d.hostname, "from": group.name, "to": DEFAULT_GROUP})
            d.group_name = DEFAULT_GROUP
            touched.append(d)
    changed = 0
    if touched:
        group.updated_by = principal.user.id
        group.updated_at = utc_now()
        changed = _recompile(db, principal.tenant_id, [d for d in touched if d.state == "active"])
        _audit(db, principal, request, "device_group.members", group, {"moves": moves[:200], "moved": len(moves)})
    db.commit()
    return {**_detail(db, principal, group), "devices_changed": changed}


@router.delete("/device-groups/{group_id}")
def delete_group(
    group_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    group = _group(db, principal, group_id, lock=True)
    if group.name == DEFAULT_GROUP:
        raise ApiError(409, "default_group", "the default group cannot be deleted")
    policies = _targeting(db, principal.tenant_id).get(group.name, [])
    if policies:
        raise ApiError(
            409,
            "group_in_use",
            "policies target this group: remove it from "
            + ", ".join(p["name"] for p in policies[:10])
            + (" and others" if len(policies) > 10 else ""),
        )
    allowed = db.execute(
        select(HashListEntry.id).where(
            HashListEntry.tenant_id == principal.tenant_id,
            HashListEntry.scope == "group",
            HashListEntry.scope_target == group.name,
            HashListEntry.state.in_(LIVE_HASH_STATES),
        )
    ).first()
    if allowed is not None:
        raise ApiError(
            409,
            "group_in_use",
            "hashes of the Reputação allow list are allowed in this group (Restaurar e permitir): remove them first",
        )
    if group.kind == "static":
        ring = db.execute(
            select(ReleaseRingGroup.ring).where(
                ReleaseRingGroup.tenant_id == principal.tenant_id, ReleaseRingGroup.group_name == group.name
            )
        ).scalar_one_or_none()
        if ring is not None:
            raise ApiError(409, "group_in_use", f"the group is assigned to the release ring {ring!r}")
    moved = 0
    if group.kind == "static":
        ensure_static_groups(db, principal.tenant_id)
        members = list(
            db.execute(
                select(Device).where(Device.tenant_id == principal.tenant_id, Device.group_name == group.name)
            ).scalars()
        )
        for d in members:
            d.group_name = DEFAULT_GROUP
        moved = len(members)
    _audit(db, principal, request, "device_group.delete", group, {"moved_to_default": moved})
    db.delete(group)
    db.flush()
    db.commit()
    return {"deleted": True, "moved_to_default": moved}
