"""Policies: types with per-field metadata, server and workstation policies, ordered
first-match lists with a fixed base policy per type and device type, targets (device groups, devices, tags,
every device of the type), versions published by one administrator (a second, independent one only when the
tenant turns that on: ``policy_settings.require_second_approval``, R4-02), effective policy per device."""

import uuid
from dataclasses import replace
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import audit, second_approval
from openedr.api.routes_devices import presence, tenant_device
from openedr.api.security import Principal, current_principal, require_independent_approver, require_role
from openedr.db import get_db
from openedr.device_health import policy_enforcement
from openedr.gateway.identity import TAG_KEY_RE
from openedr.http import ApiError, client_ip
from openedr.models import (
    Device,
    DeviceGroup,
    DevicePolicy,
    DevicePresence,
    Policy,
    PolicyAssignment,
    PolicySettings,
    PolicyVersion,
    User,
)
from openedr.policy import pack, promotion
from openedr.policy.base import ensure_base_policies
from openedr.policy.compiler import (
    SENSOR_KINDS,
    WINDOWS_ONLY_KINDS,
    WINDOWS_SERVER_ONLY_KINDS,
    Resolved,
    _exec_gate_member,
    _ml_members,
    active_devices,
    announced_kinds,
    blocklist_chunk,
    compile_tenant,
    control_reduced,
    desired_chunks,
    device_allows,
    effective_breakdown,
    exec_gate_announced,
    exec_gate_effective,
    intel_prevention_on,
    load_blocklist,
    load_policies,
    ml_kinds_announced,
    prevention_opt_in,
    ransomguard_downgraded,
    ransomguard_safe,
    resolve_loaded,
    sensor_configured,
    with_hash_allows,
)
from openedr.policy.groups import device_type_of, ensure_static_groups, in_group
from openedr.policy.schemas import PolicyContentError, normalise
from openedr.policy.types import (
    DEVICE_TYPE_LABEL,
    DEVICE_TYPES,
    TYPE_CHUNKS,
    TYPE_DEVICE_TYPES,
    TYPE_LABEL,
    TYPE_ORDER,
    audit_diff,
    chunks_for,
    deviations,
    normalise_content,
    recommended,
    risky_changes,
    type_metadata,
)
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api", tags=["policies"])

PolicyTypeName = Literal[
    "threat_protection",
    "data_collection",
    "exclusions",
    "isolation",
    "file_integrity",
    "device_control",
    "firewall",
    "disk_encryption",
    "network_block",
]
DeviceTypeName = Literal["server", "workstation"]
MAX_TARGETS = 256


def _printable(value: str, what: str) -> str:
    value = value.strip()
    if not value or not value.isprintable():
        raise ValueError(f"{what} must be non-empty printable text")
    return value


class PolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    type: PolicyTypeName
    # Servers or workstations; absent = servers (API clients before 0042).
    device_type: DeviceTypeName = "server"
    description: str | None = Field(default=None, max_length=2000)
    clone_from: uuid.UUID | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _printable(value, "name")


class PolicyPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    enabled: bool | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        return None if value is None else _printable(value, "name")


class PolicyImpactInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: dict[str, Any]


class VersionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: dict[str, Any]
    note: str = Field(min_length=1, max_length=500)


class RejectBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, max_length=1000)


class TargetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["all", "device", "group", "tag"]
    value: str = Field(default="", max_length=200)


class TargetsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    targets: list[TargetIn] = Field(max_length=MAX_TARGETS)


class OrderBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: PolicyTypeName
    device_type: DeviceTypeName = "server"
    policy_ids: list[uuid.UUID] = Field(max_length=1000)


class SettingsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    require_second_approval: bool | None = None
    # API v1: refuse every write of the tenant's service accounts while on (openedr/service_principal.py).
    automation_paused: bool | None = None


# ------------------------------------------------------------------------------ helpers


def _content(policy_type: str, content: dict[str, Any]) -> dict[str, Any]:
    try:
        return normalise_content(policy_type, content)
    except PolicyContentError as exc:
        raise ApiError(400, "invalid_policy", str(exc)) from exc


def require_second_approval(db: Session, tenant_id: uuid.UUID) -> bool:
    """The tenant asks a second, independent administrator to approve risky publications (off by default)."""
    return second_approval.required(db, tenant_id)


def _touch(policy: Policy, principal: Principal) -> None:
    policy.updated_at = utc_now()
    policy.updated_by = principal.user.id


def _policy(db: Session, principal: Principal, policy_id: uuid.UUID, lock: bool = False) -> Policy:
    query = select(Policy).where(Policy.id == policy_id, Policy.tenant_id == principal.tenant_id)
    if lock:
        query = query.with_for_update()
    policy = db.execute(query).scalar_one_or_none()
    if policy is None:
        raise ApiError(404, "not_found", "policy not found")
    return policy


def _version(db: Session, policy: Policy, number: int) -> PolicyVersion:
    version = db.execute(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy.id, PolicyVersion.version == number)
        .with_for_update()
    ).scalar_one_or_none()
    if version is None:
        raise ApiError(404, "not_found", "version not found")
    return version


def _audit(
    db: Session,
    principal: Principal,
    request: Request,
    action: str,
    policy: Policy,
    detail: dict[str, Any] | None = None,
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="policy",
        target_id=str(policy.id),
        ip=client_ip(request),
        detail={"type": policy.type, "device_type": policy.device_type, **(detail or {})},
    )


def _published_content(db: Session, policy: Policy) -> dict[str, Any] | None:
    if policy.published_version is None:
        return None
    return db.execute(
        select(PolicyVersion.content).where(
            PolicyVersion.policy_id == policy.id, PolicyVersion.version == policy.published_version
        )
    ).scalar_one_or_none()


def _reference(db: Session, policy: Policy) -> dict[str, Any]:
    """What a version is compared with for risk: the policy's published content, else the base policy's."""
    content = _published_content(db, policy)
    if content is not None:
        return content
    base = db.execute(
        select(Policy).where(
            Policy.tenant_id == policy.tenant_id,
            Policy.type == policy.type,
            Policy.device_type == policy.device_type,
            Policy.is_base.is_(True),
        )
    ).scalar_one_or_none()
    base_content = _published_content(db, base) if base is not None else None
    return base_content if base_content is not None else recommended(policy.type)


def _usernames(db: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {u.id: u.username for u in db.execute(select(User).where(User.id.in_(wanted))).scalars()}


def _ref(names: dict[uuid.UUID, str], user_id: uuid.UUID | None) -> dict[str, Any] | None:
    return None if user_id is None else {"id": str(user_id), "username": names.get(user_id)}


def version_view(
    v: PolicyVersion, names: dict[uuid.UUID, str], changes: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    return {
        "version": v.version,
        "state": v.state,
        "note": v.note,
        "content": v.content,
        "created_by": _ref(names, v.created_by),
        "created_at": iso(v.created_at),
        "publish_requested_by": _ref(names, v.publish_requested_by),
        "publish_requested_at": iso(v.publish_requested_at),
        "approved_by": _ref(names, v.approved_by),
        "published_at": iso(v.published_at),
        "rejected_by": _ref(names, v.rejected_by),
        "rejected_at": iso(v.rejected_at),
        "reject_reason": v.reject_reason,
        "risky_changes": changes or [],
    }


def _open(v: PolicyVersion) -> bool:
    return v.state in ("draft", "pending_approval")


def _single_version_view(db: Session, policy: Policy, v: PolicyVersion) -> dict[str, Any]:
    names = _usernames(db, {v.created_by, v.publish_requested_by, v.approved_by, v.rejected_by})
    changes = risky_changes(policy.type, _reference(db, policy), v.content) if _open(v) else None
    return version_view(v, names, changes)


ALL_LABEL = {"server": "Todos os servidores", "workstation": "Todas as estações de trabalho"}


def _targets_view(
    db: Session, tenant_id: uuid.UUID, rows: list[PolicyAssignment], device_types: dict[uuid.UUID, str]
) -> dict[uuid.UUID, list[dict[str, Any]]]:
    """Each policy's targets with a display label; device targets also say the device's OS and type (a device of
    the other type never gets the policy), group targets the group's id and kind."""
    device_ids = set()
    for a in rows:
        if a.scope == "device":
            try:
                device_ids.add(uuid.UUID(a.target))
            except ValueError:
                continue
    devices: dict[str, Device] = {}
    if device_ids:
        devices = {
            str(d.id): d
            for d in db.execute(
                # A deleted device's target shows as its bare id, like one that no longer exists.
                select(Device).where(Device.tenant_id == tenant_id, Device.id.in_(device_ids), Device.visible())
            ).scalars()
        }
    groups = {g.name: g for g in db.execute(select(DeviceGroup).where(DeviceGroup.tenant_id == tenant_id)).scalars()}
    out: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for a in sorted(rows, key=lambda r: (r.scope, r.target)):
        view: dict[str, Any] = {"type": a.scope, "value": a.target}
        if a.scope == "all":
            view["label"] = ALL_LABEL.get(device_types.get(a.policy_id, "server"), "Todos os dispositivos")
        elif a.scope == "device":
            d = devices.get(a.target)
            view["label"] = d.hostname if d else a.target
            if d is not None:
                view.update(os=d.os, device_type=device_type_of(d))
        elif a.scope == "group":
            g = groups.get(a.target)
            view["label"] = f"Grupo {a.target}"
            view.update(group_id=str(g.id) if g else None, group_kind=g.kind if g else None)
        else:
            view["label"] = f"Tag {a.target}"
        out.setdefault(a.policy_id, []).append(view)
    return out


def _target_counts(targets: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "all": any(t["type"] == "all" for t in targets),
        "groups": sum(1 for t in targets if t["type"] == "group"),
        "devices": sum(1 for t in targets if t["type"] == "device"),
        "tags": sum(1 for t in targets if t["type"] == "tag"),
    }


def _summaries(db: Session, tenant_id: uuid.UUID, policies: list[Policy]) -> list[dict[str, Any]]:
    if not policies:
        return []
    ids = [p.id for p in policies]
    assignments = list(db.execute(select(PolicyAssignment).where(PolicyAssignment.policy_id.in_(ids))).scalars())
    targets = _targets_view(db, tenant_id, assignments, {p.id: p.device_type for p in policies})
    latest = dict(
        db.execute(
            select(PolicyVersion.policy_id, func.max(PolicyVersion.version))
            .where(PolicyVersion.policy_id.in_(ids))
            .group_by(PolicyVersion.policy_id)
        ).all()
    )
    pending = dict(
        db.execute(
            select(PolicyVersion.policy_id, func.max(PolicyVersion.version))
            .where(PolicyVersion.policy_id.in_(ids), PolicyVersion.state == "pending_approval")
            .group_by(PolicyVersion.policy_id)
        ).all()
    )
    published = dict(
        db.execute(
            select(PolicyVersion.policy_id, PolicyVersion.content)
            .join(Policy, Policy.id == PolicyVersion.policy_id)
            .where(PolicyVersion.policy_id.in_(ids), PolicyVersion.version == Policy.published_version)
        ).all()
    )
    counts = effective_breakdown(db, tenant_id)
    names = _usernames(db, {p.updated_by for p in policies} | {p.created_by for p in policies})
    zero = {"total": 0, "linux": 0, "windows": 0, "ransomguard_downgraded": 0, "control_reduced": 0}
    out = []
    for p in policies:
        devices = dict(zero) if p.archived_at is not None else dict(counts.get(p.id, zero))
        downgraded = devices.pop("ransomguard_downgraded", 0)
        reduced = devices.pop("control_reduced", 0)
        policy_targets = (
            [{"type": "all", "value": "", "label": ALL_LABEL[p.device_type]}] if p.is_base else targets.get(p.id, [])
        )
        out.append(
            {
                "id": str(p.id),
                "name": p.name,
                "type": p.type,
                "device_type": p.device_type,
                "device_type_label": DEVICE_TYPE_LABEL.get(p.device_type, p.device_type),
                "description": p.description,
                "is_base": p.is_base,
                "priority": None if p.is_base else p.priority,
                "enabled": p.enabled,
                "archived": p.archived_at is not None,
                "published_version": p.published_version,
                "latest_version": latest.get(p.id, 0),
                "pending_approval": pending.get(p.id),
                "targets": policy_targets,
                "target_counts": _target_counts(policy_targets),
                "device_count": devices["total"],
                "devices": devices,
                # Linux hosts that receive RansomGuard in audit instead of this policy's block: their agent does not
                # announce the safe engine (compiler.ransomguard_downgraded; contract ransomguard.md §1.1).
                "ransomguard_downgraded": downgraded,
                # Políticas de dispositivos e de criptografia: dispositivos que recebem a v1 reduzida porque o agente
                # não anuncia a v2 (compiler.control_reduced; docs/features/politicas-de-controle.md §1).
                "reduced_version_devices": reduced,
                "deviations": deviations(p.type, published.get(p.id)),
                "created_by": _ref(names, p.created_by),
                "created_at": iso(p.created_at),
                "updated_by": _ref(names, p.updated_by),
                "updated_at": iso(p.updated_at),
            }
        )
    return out


def _ordered(
    db: Session,
    tenant_id: uuid.UUID,
    policy_type: str | None,
    include_archived: bool,
    device_type: str | None = None,
) -> list[Policy]:
    query = select(Policy).where(Policy.tenant_id == tenant_id)
    if policy_type:
        query = query.where(Policy.type == policy_type)
    if device_type:
        query = query.where(Policy.device_type == device_type)
    if not include_archived:
        query = query.where(Policy.archived_at.is_(None))
    rows = list(db.execute(query).scalars())
    order = {t: i for i, t in enumerate(TYPE_ORDER)}
    kinds = {d: i for i, d in enumerate(DEVICE_TYPES)}
    rows.sort(
        key=lambda p: (
            order.get(p.type, 9),
            kinds.get(p.device_type, 9),
            p.archived_at is not None,
            p.is_base,
            p.priority,
            p.created_at,
            str(p.id),
        )
    )
    return rows


def policy_detail(db: Session, policy: Policy) -> dict[str, Any]:
    view = _summaries(db, policy.tenant_id, [policy])[0]
    versions = list(
        db.execute(
            select(PolicyVersion).where(PolicyVersion.policy_id == policy.id).order_by(PolicyVersion.version)
        ).scalars()
    )
    names = _usernames(
        db, {u for v in versions for u in (v.created_by, v.publish_requested_by, v.approved_by, v.rejected_by)}
    )
    reference = _reference(db, policy)
    view["versions"] = [
        version_view(v, names, risky_changes(policy.type, reference, v.content) if _open(v) else None) for v in versions
    ]
    return view


def _densify(db: Session, tenant_id: uuid.UUID, policy_type: str, device_type: str) -> None:
    rows = db.execute(
        select(Policy)
        .where(
            Policy.tenant_id == tenant_id,
            Policy.type == policy_type,
            Policy.device_type == device_type,
            Policy.is_base.is_(False),
            Policy.archived_at.is_(None),
        )
        .order_by(Policy.priority, Policy.created_at, Policy.id)
        .with_for_update()
    ).scalars()
    for i, p in enumerate(rows, start=1):
        if p.priority != i:
            p.priority = i


def _publish(
    db: Session, policy: Policy, version: PolicyVersion, approver: uuid.UUID | None, actor: uuid.UUID | None
) -> int:
    now = utc_now()
    for other in db.execute(
        select(PolicyVersion).where(PolicyVersion.policy_id == policy.id, PolicyVersion.state == "published")
    ).scalars():
        other.state = "superseded"
    version.state = "published"
    version.published_at = now
    version.approved_by = approver
    policy.published_version = version.version
    policy.updated_at = now
    policy.updated_by = actor
    db.flush()
    return compile_tenant(db, policy.tenant_id)


def _require_mutable(policy: Policy) -> None:
    if policy.archived_at is not None:
        raise ApiError(409, "archived", "policy is archived")


# ------------------------------------------------------------------------------ metadata


@router.get("/policy-types")
def policy_types(_: Principal = Depends(current_principal)) -> dict[str, Any]:
    return type_metadata()


@router.get("/policy-types/scheduled-queries")
def scheduled_query_catalog(_: Principal = Depends(current_principal)) -> dict[str, Any]:
    return pack.catalog()


@router.get("/policy-targets")
def policy_targets(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    """What a policy can target: the tenant's device groups (with their members per OS and device type) and the
    tags in use."""
    if ensure_static_groups(db, principal.tenant_id):
        db.commit()
    devices = active_devices(db, principal.tenant_id)
    rows = list(
        db.execute(
            select(DeviceGroup).where(DeviceGroup.tenant_id == principal.tenant_id).order_by(DeviceGroup.name)
        ).scalars()
    )
    dynamic = {g.name: dict(g.rule or {}) for g in rows if g.kind == "dynamic"}
    groups = []
    for g in rows:
        members = [d for d in devices if in_group(g.name, d, dynamic)]
        groups.append(
            {
                "id": str(g.id),
                "name": g.name,
                "kind": g.kind,
                "devices": len(members),
                "servers": sum(1 for d in members if device_type_of(d) == "server"),
                "workstations": sum(1 for d in members if device_type_of(d) == "workstation"),
            }
        )
    tags: dict[tuple[str, str], int] = {}
    for device in devices:
        for key, value in (device.tags or {}).items():
            tags[(key, str(value))] = tags.get((key, str(value)), 0) + 1
    return {
        "groups": groups,
        "tags": [{"key": k, "value": v, "devices": c} for (k, v), c in sorted(tags.items())],
    }


# ------------------------------------------------------------------------------ settings


def _settings_view(db: Session, tenant_id: uuid.UUID) -> dict[str, Any]:
    row = db.get(PolicySettings, tenant_id)
    names = _usernames(db, {row.updated_by} if row else set())
    return {
        "require_second_approval": bool(row and row.require_second_approval),
        "automation_paused": bool(row and row.automation_paused),
        "updated_by": _ref(names, row.updated_by) if row else None,
        "updated_at": iso(row.updated_at) if row else None,
    }


@router.get("/policy-settings")
def get_policy_settings(
    principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return _settings_view(db, principal.tenant_id)


@router.put("/policy-settings")
def put_policy_settings(
    body: SettingsBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Turn the second-administrator approval on (regulated customers) or off (the default), and pause or resume
    the writes of the service accounts (API v1, ``automation_paused``). Each field is optional; audited when it
    changes. Versions already waiting stay waiting and, with the approval off, any administrator can publish them."""
    row = db.get(PolicySettings, principal.tenant_id, with_for_update=True)
    before = {
        "require_second_approval": bool(row and row.require_second_approval),
        "automation_paused": bool(row and row.automation_paused),
    }
    if row is None:
        row = PolicySettings(tenant_id=principal.tenant_id, require_second_approval=False, automation_paused=False)
        db.add(row)
    if body.require_second_approval is not None:
        row.require_second_approval = body.require_second_approval
    if body.automation_paused is not None:
        row.automation_paused = body.automation_paused
    row.updated_by = principal.user.id
    row.updated_at = utc_now()
    db.flush()
    after = {"require_second_approval": row.require_second_approval, "automation_paused": row.automation_paused}
    changed = {k: {"before": before[k], "after": bool(after[k])} for k in before if before[k] != bool(after[k])}
    if changed:
        audit.record(
            db,
            action="policy.settings",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=principal.tenant_id,
            target_type="policy_settings",
            target_id=str(principal.tenant_id),
            ip=client_ip(request),
            detail=changed,
        )
    db.commit()
    return _settings_view(db, principal.tenant_id)


# ------------------------------------------------------------------------------ policies


@router.get("/policies")
def list_policies(
    type: PolicyTypeName | None = None,
    device_type: DeviceTypeName | None = None,
    include_archived: bool = False,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ensure_base_policies(db, principal.tenant_id):
        db.commit()
    return {
        "items": _summaries(
            db, principal.tenant_id, _ordered(db, principal.tenant_id, type, include_archived, device_type)
        )
    }


@router.post("/policies", status_code=201)
def create_policy(
    body: PolicyCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.device_type not in TYPE_DEVICE_TYPES[body.type]:
        raise ApiError(
            400, "invalid_policy", f"{body.type} policies exist only for {', '.join(TYPE_DEVICE_TYPES[body.type])}"
        )
    ensure_base_policies(db, principal.tenant_id)
    note = "Versão inicial com os valores recomendados"
    content = recommended(body.type)
    demoted: list[dict[str, Any]] = []
    if body.clone_from is not None:
        source = _policy(db, principal, body.clone_from)
        if source.type != body.type:
            raise ApiError(400, "invalid_policy", "clone_from must be a policy of the same type")
        latest = db.execute(
            select(PolicyVersion)
            .where(PolicyVersion.policy_id == source.id)
            .order_by(PolicyVersion.version.desc())
            .limit(1)
        ).scalar_one()
        if source.published_version is not None:
            content = _published_content(db, source) or latest.content
            note = f"Cópia de {source.name} v{source.published_version}"[:500]
        else:
            content = latest.content
            note = f"Cópia de {source.name} v{latest.version}"[:500]
        if body.type == "threat_protection":
            # A copy never carries a promotion: the shadow evidence and the audited decision belong to the source
            # policy and its devices. Rules in alert go back to shadow and lose the response permission; the copy is
            # promoted on its own measurement (the same rule as ``_require_no_promotion`` for a new version).
            content, demoted = promotion.without_promotions(content)
            rules_back = sum(1 for d in demoted if d["rule"])
            if rules_back:
                tail = (
                    f"{rules_back} regra(s) comportamental(is) em alerta voltaram à sombra (a promoção não é copiada)"
                )
                note = f"{note}; {tail}"[:500]
    content = _content(body.type, content)
    db.execute(
        select(Policy.id)
        .where(
            Policy.tenant_id == principal.tenant_id,
            Policy.type == body.type,
            Policy.device_type == body.device_type,
            Policy.is_base.is_(False),
        )
        .with_for_update()
    ).all()
    top = db.execute(
        select(func.max(Policy.priority)).where(
            Policy.tenant_id == principal.tenant_id,
            Policy.type == body.type,
            Policy.device_type == body.device_type,
            Policy.is_base.is_(False),
            Policy.archived_at.is_(None),
        )
    ).scalar_one()
    policy = Policy(
        tenant_id=principal.tenant_id,
        name=body.name,
        type=body.type,
        device_type=body.device_type,
        description=body.description,
        priority=(top or 0) + 1,
        enabled=True,
        is_base=False,
        created_by=principal.user.id,
        updated_by=principal.user.id,
    )
    db.add(policy)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "conflict", "a policy with this name exists") from exc
    if body.type == "threat_protection":
        # Second barrier, whatever the first version comes from: relative to what is in force for a policy with
        # nothing published (the base policy), version 1 raises nothing that only a promotion may raise.
        in_force = _reference(db, policy).get("behavior")
        raised = promotion.elevations([in_force], in_force, content.get("behavior"))
        if raised:
            db.rollback()
            raise ApiError(
                409,
                "promotion_required",
                "a new policy never starts with a promoted rule (alert or response permission): " + "; ".join(raised),
            )
    db.add(
        PolicyVersion(
            policy_id=policy.id,
            tenant_id=principal.tenant_id,
            version=1,
            content=content,
            note=note,
            created_by=principal.user.id,
        )
    )
    db.flush()
    _audit(
        db,
        principal,
        request,
        "policy.create",
        policy,
        {
            "clone_from": str(body.clone_from) if body.clone_from else None,
            "priority": policy.priority,
            "promotions_not_copied": demoted,
        },
    )
    db.commit()
    return {**policy_detail(db, policy), "promotions_not_copied": demoted}


@router.post("/policies/order")
def order_policies(
    body: OrderBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = list(
        db.execute(
            select(Policy)
            .where(
                Policy.tenant_id == principal.tenant_id,
                Policy.type == body.type,
                Policy.device_type == body.device_type,
                Policy.is_base.is_(False),
                Policy.archived_at.is_(None),
            )
            .with_for_update()
        ).scalars()
    )
    by_id = {p.id: p for p in rows}
    if len(set(body.policy_ids)) != len(body.policy_ids) or set(body.policy_ids) != set(by_id):
        raise ApiError(
            400,
            "invalid_request",
            "policy_ids must list every active non-base policy of the type and device type exactly once (the base "
            "policy is always last)",
        )
    before = [str(p.id) for p in sorted(rows, key=lambda p: (p.priority, p.created_at, str(p.id)))]
    for priority, policy_id in enumerate(body.policy_ids, start=1):
        if by_id[policy_id].priority != priority:
            by_id[policy_id].priority = priority
            _touch(by_id[policy_id], principal)
    db.flush()
    changed = compile_tenant(db, principal.tenant_id)
    audit.record(
        db,
        action="policy.order",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="policy_type",
        target_id=body.type,
        ip=client_ip(request),
        detail={
            "device_type": body.device_type,
            "before": before,
            "after": [str(i) for i in body.policy_ids],
            "devices_changed": changed,
        },
    )
    db.commit()
    return {
        "items": _summaries(
            db, principal.tenant_id, _ordered(db, principal.tenant_id, body.type, False, body.device_type)
        ),
        "devices_changed": changed,
    }


@router.get("/policies/{policy_id}")
def get_policy(
    policy_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return policy_detail(db, _policy(db, principal, policy_id))


@router.patch("/policies/{policy_id}")
def patch_policy(
    policy_id: uuid.UUID,
    body: PolicyPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id, lock=True)
    _require_mutable(policy)
    changes: dict[str, Any] = {}
    if body.enabled is not None and body.enabled != policy.enabled:
        if policy.is_base:
            raise ApiError(409, "base_policy", "the base policy is always enabled")
        changes["enabled"] = body.enabled
        policy.enabled = body.enabled
    if body.name is not None and body.name != policy.name:
        changes["name"] = body.name
        policy.name = body.name
    if "description" in body.model_fields_set and body.description != policy.description:
        changes["description"] = body.description
        policy.description = body.description
    if not changes:
        return policy_detail(db, policy)
    _touch(policy, principal)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(409, "conflict", "a policy with this name exists") from exc
    changed = compile_tenant(db, principal.tenant_id) if "enabled" in changes else 0
    _audit(db, principal, request, "policy.update", policy, {**changes, "devices_changed": changed})
    db.commit()
    return policy_detail(db, policy)


@router.post("/policies/{policy_id}/impact")
def policy_impact(
    policy_id: uuid.UUID,
    body: PolicyImpactInput,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Resolve the candidate against the existing precedence without saving or signing a version."""
    policy = _policy(db, principal, policy_id)
    _require_mutable(policy)
    content = _content(policy.type, body.content)
    loaded = load_policies(db, principal.tenant_id)
    loaded[policy.type] = [
        replace(item, content=content, published_version=-1) if item.id == policy.id else item
        for item in loaded[policy.type]
    ]
    presence_rows = {
        item.device_id: item
        for item in db.scalars(select(DevicePresence).where(DevicePresence.tenant_id == principal.tenant_id))
    }
    counts = {
        "total": 0,
        "linux": 0,
        "windows": 0,
        "offline": 0,
        "no_policy_chunks": 0,
        "ransomguard_audit": 0,
        # "N dispositivos recebem a versão reduzida" (politicas-de-controle.md §1): os alvos que recebem a v1.
        "device_control_v1": 0,
        "disk_encryption_v1": 0,
    }
    expected = set(TYPE_CHUNKS[policy.type])
    for device in active_devices(db, principal.tenant_id):
        resolved = resolve_loaded(loaded, device)
        candidate = resolved.get(policy.type)
        if candidate is None or candidate.policy_id != policy.id:
            continue
        counts["total"] += 1
        counts["windows" if device.os == "windows" else "linux"] += 1
        if not presence(device, presence_rows.get(device.id))[0]:
            counts["offline"] += 1
        if not expected.intersection(announced_kinds(device)):
            counts["no_policy_chunks"] += 1
        if policy.type == "threat_protection" and ransomguard_downgraded(device, resolved):
            counts["ransomguard_audit"] += 1
        if policy.type in ("device_control", "disk_encryption") and control_reduced(device, resolved).get(policy.type):
            counts[f"{policy.type}_v1"] += 1
    return {"devices": counts}


def _require_no_promotion(db: Session, policy: Policy, content: dict[str, Any]) -> None:
    """A version written here never promotes a behavioural rule: ``alert`` (from absent/off/shadow, or in a rule
    version never promoted) and a rule's response permission come only from the promotion flow
    (``routes_behavior_policy.promotion_apply``, which writes its version itself, after the shadow evidence, the
    platform checks and the audited decision). The comparison is with what the policy already holds (the published
    content and the latest version not rejected), never with anything the request says, so the body cannot claim a
    promotion. Lowering a mode, the kill-switch and every other change stay free (``promotion.elevations``)."""
    if policy.type != "threat_protection":
        return
    in_force = _reference(db, policy).get("behavior")
    latest = db.execute(
        select(PolicyVersion.content, PolicyVersion.state)
        .where(PolicyVersion.policy_id == policy.id)
        .order_by(PolicyVersion.version.desc())
        .limit(1)
    ).one_or_none()
    trusted = [in_force]
    if latest is not None and latest.state != "rejected" and isinstance(latest.content, dict):
        trusted.append(latest.content.get("behavior"))
    raised = promotion.elevations(trusted, in_force, content.get("behavior"))
    if raised:
        raise ApiError(
            409,
            "promotion_required",
            "a rule goes to alert, or gains a response permission, only through the behavioural promotion "
            f"(POST /api/policies/{policy.id}/behavior/promotion, from the shadow measurement; the response after the "
            "promotion is published): " + "; ".join(raised),
        )


@router.post("/policies/{policy_id}/versions", status_code=201)
def create_version(
    policy_id: uuid.UUID,
    body: VersionCreate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id, lock=True)
    _require_mutable(policy)
    content = _content(policy.type, body.content)
    _require_no_promotion(db, policy, content)
    latest = db.execute(
        select(func.max(PolicyVersion.version)).where(PolicyVersion.policy_id == policy.id)
    ).scalar_one()
    version = PolicyVersion(
        policy_id=policy.id,
        tenant_id=principal.tenant_id,
        version=(latest or 0) + 1,
        content=content,
        note=body.note,
        created_by=principal.user.id,
    )
    db.add(version)
    _touch(policy, principal)
    db.flush()
    _audit(db, principal, request, "policy.version_create", policy, {"version": version.version})
    db.commit()
    return _single_version_view(db, policy, version)


@router.get("/policies/{policy_id}/versions/{number}/chunks")
def version_chunks(
    policy_id: uuid.UUID,
    number: int,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id)
    version = db.execute(
        select(PolicyVersion).where(PolicyVersion.policy_id == policy.id, PolicyVersion.version == number)
    ).scalar_one_or_none()
    if version is None:
        raise ApiError(404, "not_found", "version not found")
    raw = chunks_for(policy.type, version.content, f"openedr policy {policy.id} v{version.version}")
    return {"chunks": {kind: normalise(kind, content) for kind, content in raw.items()}}


@router.post("/policies/{policy_id}/versions/{number}/publish")
def publish_version(
    policy_id: uuid.UUID,
    number: int,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Publish a version (a superseded one: roll back to it). One administrator is enough by default; the
    risky changes are recorded in the audit trail with the diff. When the tenant requires a second administrator,
    a version with risky changes waits in ``pending_approval`` instead."""
    policy = _policy(db, principal, policy_id, lock=True)
    _require_mutable(policy)
    version = _version(db, policy, number)
    if version.state == "rejected":
        raise ApiError(
            409, "rejected_version", "a rejected version cannot be published again; create a new version instead"
        )
    second = require_second_approval(db, principal.tenant_id)
    publishable = ("draft", "superseded") if second else ("draft", "superseded", "pending_approval")
    if version.state not in publishable:
        raise ApiError(409, "invalid_state", f"version is {version.state}")
    if second:
        waiting = db.execute(
            select(PolicyVersion.version).where(
                PolicyVersion.policy_id == policy.id, PolicyVersion.state == "pending_approval"
            )
        ).scalar()
        if waiting is not None:
            raise ApiError(
                409, "pending_approval", f"version {waiting} is waiting for approval; approve or reject it first"
            )
    reference = _reference(db, policy)
    changes = risky_changes(policy.type, reference, version.content)
    version.publish_requested_by = principal.user.id
    version.publish_requested_at = utc_now()
    risky = [".".join(c["path"]) for c in changes]
    if changes and second:
        version.state = "pending_approval"
        _touch(policy, principal)
        db.flush()
        _audit(db, principal, request, "policy.publish_requested", policy, {"version": number, "risky_changes": risky})
        db.commit()
        return {**_single_version_view(db, policy, version), "approval_required": True, "devices_changed": 0}
    diff = audit_diff(policy.type, reference, version.content)
    rollback = version.state == "superseded"
    changed = _publish(db, policy, version, approver=None, actor=principal.user.id)
    _audit(
        db,
        principal,
        request,
        "policy.publish",
        policy,
        {"version": number, "devices_changed": changed, "diff": diff, "risky_changes": risky, "rollback": rollback},
    )
    db.commit()
    return {**_single_version_view(db, policy, version), "approval_required": False, "devices_changed": changed}


def _platform_authored(policy: Policy, version: PolicyVersion) -> bool:
    """The base policy's first version (policy/base.py, migration 0012): recommended values the platform
    wrote, with no author. A user's version always has an author until that account is deleted."""
    return policy.is_base and version.version == 1 and version.created_by is None


@router.post("/policies/{policy_id}/versions/{number}/approve")
def approve_version(
    policy_id: uuid.UUID,
    number: int,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id, lock=True)
    _require_mutable(policy)
    version = _version(db, policy, number)
    if version.state != "pending_approval":
        raise ApiError(409, "invalid_state", f"version is {version.state}")
    # R4-02: independent of the author AND of whoever asked for the publication. Version 1 of a base
    # policy was written by the platform (no author account): only the requester is checked then.
    if not _platform_authored(policy, version):
        require_independent_approver(db, principal.user, version.created_by, version.created_at)
    require_independent_approver(
        db, principal.user, version.publish_requested_by, version.publish_requested_at or version.created_at
    )
    diff = audit_diff(policy.type, _reference(db, policy), version.content)
    changed = _publish(db, policy, version, approver=principal.user.id, actor=principal.user.id)
    _audit(
        db,
        principal,
        request,
        "policy.publish_approved",
        policy,
        {"version": number, "devices_changed": changed, "diff": diff},
    )
    db.commit()
    return {**_single_version_view(db, policy, version), "approval_required": False, "devices_changed": changed}


@router.post("/policies/{policy_id}/versions/{number}/reject")
def reject_version(
    policy_id: uuid.UUID,
    number: int,
    request: Request,
    body: RejectBody | None = None,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id, lock=True)
    version = _version(db, policy, number)
    if version.state != "pending_approval":
        raise ApiError(409, "invalid_state", f"version is {version.state}")
    version.state = "rejected"
    version.rejected_by = principal.user.id
    version.rejected_at = utc_now()
    version.reject_reason = body.reason if body else None
    _touch(policy, principal)
    db.flush()
    _audit(
        db, principal, request, "policy.publish_rejected", policy, {"version": number, "reason": version.reject_reason}
    )
    db.commit()
    return _single_version_view(db, policy, version)


def _canonical_target(db: Session, principal: Principal, target: TargetIn) -> tuple[str, str]:
    value = target.value.strip()
    if target.type == "all":
        return "all", ""
    if target.type == "device":
        try:
            device = tenant_device(db, principal, uuid.UUID(value))
        except ValueError as exc:
            raise ApiError(400, "invalid_request", "device target must be a device id") from exc
        return "device", str(device.id)  # canonical form: the compiler matches it literally (R2-06)
    if target.type == "group":
        if not value or len(value) > 128 or not value.isprintable():
            raise ApiError(400, "invalid_request", "group target must be a group name (1-128 printable characters)")
        known = db.execute(
            select(DeviceGroup.id).where(DeviceGroup.tenant_id == principal.tenant_id, DeviceGroup.name == value)
        ).scalar_one_or_none()
        if known is None:
            raise ApiError(400, "unknown_group", f"no device group named {value!r}: create it first")
        return "group", value
    key, sep, tag_value = value.partition(":")
    if not TAG_KEY_RE.match(key) or (sep and (not tag_value or len(tag_value) > 128 or not tag_value.isprintable())):
        raise ApiError(400, "invalid_request", "tag target must be key or key:value (key [A-Za-z0-9_.-]{1,64})")
    return "tag", value


@router.put("/policies/{policy_id}/targets")
def set_targets(
    policy_id: uuid.UUID,
    body: TargetsBody,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id, lock=True)
    _require_mutable(policy)
    if policy.is_base:
        raise ApiError(409, "base_policy", "the base policy applies to every device of its type; its targets are fixed")
    ensure_static_groups(db, principal.tenant_id)
    wanted = sorted({_canonical_target(db, principal, t) for t in body.targets})
    current = list(db.execute(select(PolicyAssignment).where(PolicyAssignment.policy_id == policy.id)).scalars())
    before = sorted((a.scope, a.target) for a in current)
    changed = 0
    if before != wanted:
        keep = set(wanted)
        for a in current:
            if (a.scope, a.target) not in keep:
                db.delete(a)
        have = {(a.scope, a.target) for a in current}
        for scope, target in wanted:
            if (scope, target) not in have:
                db.add(
                    PolicyAssignment(
                        tenant_id=principal.tenant_id,
                        policy_id=policy.id,
                        scope=scope,
                        target=target,
                        created_by=principal.user.id,
                    )
                )
        _touch(policy, principal)
        db.flush()
        changed = compile_tenant(db, principal.tenant_id)
    _audit(
        db,
        principal,
        request,
        "policy.targets",
        policy,
        {
            "before": [f"{s}:{t}" for s, t in before],
            "after": [f"{s}:{t}" for s, t in wanted],
            "devices_changed": changed,
        },
    )
    db.commit()
    return {**policy_detail(db, policy), "devices_changed": changed}


@router.post("/policies/{policy_id}/archive")
def archive_policy(
    policy_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _policy(db, principal, policy_id, lock=True)
    if policy.is_base:
        raise ApiError(409, "base_policy", "the base policy cannot be archived")
    changed = 0
    if policy.archived_at is None:
        policy.archived_at = utc_now()
        _touch(policy, principal)
        db.flush()
        _densify(db, principal.tenant_id, policy.type, policy.device_type)
        db.flush()
        changed = compile_tenant(db, principal.tenant_id)
        _audit(db, principal, request, "policy.archive", policy, {"devices_changed": changed})
        db.commit()
    return {**policy_detail(db, policy), "devices_changed": changed}


# ------------------------------------------------------------------------------ per device

_BASE_WHY = {
    "server": "Política base dos servidores: nenhuma outra política deste tipo se aplica",
    "workstation": "Política base das estações de trabalho: nenhuma outra política deste tipo se aplica",
}


def _why_code(r: Resolved | None) -> str:
    """``base``, ``group``, ``device`` (assigned directly), ``all`` (every device of the type), ``tag`` or ``none``."""
    if r is None:
        return "none"
    if r.is_base or r.matched is None:
        return "base"
    return r.matched[0]


def _ml_elf_view(device: Device, resolved: dict[str, Resolved]) -> dict[str, Any] | None:
    if device.os == "windows":
        return None
    r = resolved.get("threat_protection")
    stored = r.content.get("antimalware") if r is not None and isinstance(r.content, dict) else None
    ml = stored.get("ml") if isinstance(stored, dict) else None
    elf = ml.get("elf") if isinstance(ml, dict) else None
    policy_mode = elf.get("mode", "off") if isinstance(elf, dict) else "off"
    announced = "elf" in ml_kinds_announced(device)
    sent = _ml_members(stored, ("elf",), prevention_opt_in(r.content if r is not None else None)).get("elf")
    return {
        "policy_mode": policy_mode,
        "sent_mode": (sent or {}).get("mode", "off") if announced else None,
        "announced": announced,
        "downgraded": announced and policy_mode == "block" and (sent or {}).get("mode") != "block",
    }


def _exec_gate_view(device: Device, resolved: dict[str, Resolved]) -> dict[str, Any] | None:
    """The exec gate (agent PR D, docs/contratos/exec-elf-novo.md) as the agent applies it: the policy's mode, the
    effective mode (``auto`` follows the prevention acceptance; blocking modes alert without it), whether the agent
    announces it and whether the key goes in its chunk (only when it differs from the default)."""
    if device.os == "windows":
        return None
    r = resolved.get("threat_protection")
    stored = r.content.get("antimalware") if r is not None and isinstance(r.content, dict) else None
    gate = stored.get("exec_gate") if isinstance(stored, dict) else None
    policy_mode = gate.get("mode", "auto") if isinstance(gate, dict) else "auto"
    announced = exec_gate_announced(device)
    opt_in = prevention_opt_in(r.content if r is not None else None)
    return {
        "policy_mode": policy_mode,
        "effective_mode": exec_gate_effective(policy_mode, opt_in) if announced else None,
        "announced": announced,
        "sent": announced and _exec_gate_member(stored) is not None,
        "on_timeout": gate.get("on_timeout", "allow") if isinstance(gate, dict) else "allow",
    }


def _why(r: Resolved | None, device_type: str = "server") -> str:
    """Why this policy applies, in the console's words ("via grupo X", "atribuída diretamente", "política base")."""
    code = _why_code(r)
    if code == "none":
        return "Nenhuma política publicada deste tipo"
    if code == "base":
        return _BASE_WHY.get(device_type, _BASE_WHY["server"])
    assert r is not None and r.matched is not None
    target = r.matched[1]
    if code == "device":
        return "Atribuída diretamente a este dispositivo"
    if code == "group":
        return f'Via grupo "{target}"'
    if code == "all":
        return ALL_LABEL.get(device_type, "Todos os dispositivos")
    return f'Via tag "{target}"'


def _manifest_view(manifest: DevicePolicy | None) -> dict[str, Any] | None:
    if manifest is None:
        return None
    return {
        "status": manifest.status,
        "rev": manifest.rev,
        "seq": manifest.seq,
        "signed_at": iso(manifest.signed_at),
        "error": manifest.error,
        "chunks": manifest.chunks,
    }


def _sync(
    desired_rev: str | None, applied: dict[str, Any], enforcement: dict[str, list[str]] | None, kinds: set[str]
) -> tuple[str, list[str]]:
    """``pending`` (the agent has not reported the signed revision), ``received_not_enforced`` (it verified and
    persisted it but does not impose ``kinds`` on this system: the Windows agent's ``enforcedKinds``,
    device_health.policy_enforcement) or ``in_sync``; and the kinds not imposed."""
    if desired_rev is None or applied.get("revApplied") != desired_rev:
        return "pending", []
    if enforcement is None:
        return "in_sync", []
    missing = sorted(k for k in kinds if k not in enforcement["enforced"])
    return ("received_not_enforced", missing) if missing else ("in_sync", [])


def _enforcement_view(enforcement: dict[str, list[str]] | None, not_enforced: list[str]) -> dict[str, Any] | None:
    if enforcement is None:
        return None
    return {
        "enforced_kinds": enforcement["enforced"],
        "stored_kinds": enforcement["stored"],
        "not_enforced": not_enforced,
    }


def _applied_view(applied: dict[str, Any]) -> dict[str, Any]:
    return {
        "rev": applied.get("revApplied"),
        "has_error": applied.get("hasError"),
        "rollbacks": applied.get("rollbacks"),
        "last_check": applied.get("lastCheck"),
    }


@router.get("/devices/{device_id}/effective-policies")
def effective_policies(
    device_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    device: Device = tenant_device(db, principal, device_id)
    if ensure_base_policies(db, principal.tenant_id):
        db.commit()
    device_type = device_type_of(device)
    resolved = resolve_loaded(load_policies(db, device.tenant_id), device)
    manifest = db.get(DevicePolicy, device.id)
    applied = (device.status_snapshot or {}).get("policy", {})
    desired_rev = manifest.rev if manifest is not None and manifest.status == "signed" else None
    manifest_kinds = {c["kind"] for c in (manifest.chunks if manifest else [])}
    enforcement = policy_enforcement(device.status_snapshot or {}, device.os)
    sync_state, not_enforced = _sync(desired_rev, applied, enforcement, manifest_kinds)
    in_sync = sync_state == "in_sync"
    announced = [k.strip() for k in str(applied.get("chunkKinds", "") or "").split(",") if k.strip()]
    sendable = set(announced_kinds(device))
    rg_downgraded = ransomguard_downgraded(device, resolved)
    blocklist = load_blocklist(db, device.tenant_id)
    hash_allows = device_allows(blocklist, device)
    merged = with_hash_allows(resolved, hash_allows)  # what the device receives in allowlists and av_blocklist
    wanted = desired_chunks(merged, blocklist)
    block_stats = blocklist_chunk(blocklist, merged)[1]
    types = []
    for policy_type in TYPE_ORDER:
        r = resolved.get(policy_type)
        produced = set(chunks_for(policy_type, r.content).keys()) if r is not None else set()
        type_kinds = {k for k in TYPE_CHUNKS[policy_type] if k in produced and k in manifest_kinds}
        type_state, type_missing = _sync(desired_rev, applied, enforcement, type_kinds)
        types.append(
            {
                "type": policy_type,
                "label": TYPE_LABEL[policy_type],
                "policy": None if r is None else {"id": str(r.policy_id), "name": r.policy_name, "is_base": r.is_base},
                "version": None if r is None else r.version,
                "why": _why(r, device_type),
                "why_code": _why_code(r),
                "matched_target": None
                if r is None or r.matched is None
                else {"type": r.matched[0], "value": r.matched[1]},
                "chunks": [k for k in TYPE_CHUNKS[policy_type] if k in produced and k in manifest_kinds],
                "skipped": [] if r is None else [{"id": str(i), "name": n, "reason": why} for i, n, why in r.skipped],
                "desired_rev": desired_rev,
                "applied_rev": applied.get("revApplied"),
                "in_sync": type_state == "in_sync",
                "sync_state": type_state,
                "not_enforced": type_missing,
            }
        )
    return {
        "device_id": str(device.id),
        "hostname": device.hostname,
        # Which policies count for this device: server or workstation (reported isServer; see policy/groups.py).
        "device_type": device_type,
        "device_type_label": DEVICE_TYPE_LABEL[device_type],
        "os": device.os,
        "group": device.group_name,
        "types": types,
        "manifest": _manifest_view(manifest),
        "applied": _applied_view(applied),
        "in_sync": in_sync,
        "sync_state": sync_state,
        "enforcement": _enforcement_view(enforcement, not_enforced),
        "announced_kinds": announced,
        # A Windows-only kind is not "missing" on another OS (nor a server-only one on a workstation): that agent
        # never receives it.
        "not_announced": sorted(
            k
            for k in wanted
            if k not in sendable
            and (device.os == "windows" or k not in WINDOWS_ONLY_KINDS)
            and (device.is_server is True or k not in WINDOWS_SERVER_ONLY_KINDS)
        ),
        # av_blocklist (docs/features/reputation.md): block entries sent, left out because this device's
        # exclusions policy allows the hash, and left out over 10 000 entries / 1 MiB (the oldest). Of those sent,
        # ``from_intel_feed`` came from the SEGARK global feed (its threat protection policy applies
        # ``intel_prevention``); ``intel_feed_excepted``: feed entries left out by the tenant's allow entries.
        # "Restaurar e permitir" (docs/features/quarentena.md): hashes of the Reputação allow list that also travel
        # in this device's signed allowlists.sha256_allow (their scope covers it), on top of its exclusions policy.
        "hash_allows": list(hash_allows),
        "blocklist": {
            "entries": block_stats.entries,
            "excluded_by_allowlist": block_stats.excluded_by_allowlist,
            "capped": block_stats.capped,
            "from_intel_feed": block_stats.from_intel_feed,
            "intel_feed_excepted": block_stats.intel_feed_excepted,
            "intel_prevention": intel_prevention_on(resolved),
        },
        # ML de ELF (Linux): o modo da política, o que o agente recebe (``block`` sem o aceite de prevenção vai
        # ``alert``) e se o agente anuncia o ML pela política. Sem o anúncio o agente não recebe nada (ML desligado).
        "ml_elf": _ml_elf_view(device, resolved),
        "exec_gate": _exec_gate_view(device, resolved),
        # RansomGuard block withheld from a Linux agent without the safe engine (contract ransomguard.md §1.1): the
        # policy asks for block, the host receives audit without rollback until its agent is updated.
        "ransomguard": {
            "safe_engine": ransomguard_safe(device),
            "downgraded": rg_downgraded,
        },
        # Kept back on purpose (not an agent limitation): the host has no eBPF sensor configured.
        "withheld": [
            {"kind": k, "reason": "sensor_not_configured"}
            for k in sorted(wanted)
            if k in SENSOR_KINDS and k in announced and not sensor_configured(device)
        ],
    }


@router.get("/devices/{device_id}/policy")
def device_policy(
    device_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Desired vs applied manifest (kept for the device page); ``effective`` is keyed by policy type."""
    device: Device = tenant_device(db, principal, device_id)
    effective = resolve_loaded(load_policies(db, device.tenant_id), device)
    manifest = db.get(DevicePolicy, device.id)
    applied = (device.status_snapshot or {}).get("policy", {})
    desired_rev = manifest.rev if manifest and manifest.status == "signed" else None
    enforcement = policy_enforcement(device.status_snapshot or {}, device.os)
    kinds = {c["kind"] for c in (manifest.chunks if manifest else [])}
    sync_state, not_enforced = _sync(desired_rev, applied, enforcement, kinds)
    return {
        "effective": {
            policy_type: {
                "policy_id": str(r.policy_id),
                "policy": r.policy_name,
                "version": r.version,
                "scope": _why(r, device_type_of(device)),
            }
            for policy_type, r in effective.items()
        },
        "announced_kinds": applied.get("chunkKinds", ""),
        "desired": _manifest_view(manifest),
        "applied": _applied_view(applied),
        "in_sync": sync_state == "in_sync",
        "sync_state": sync_state,
        "enforcement": _enforcement_view(enforcement, not_enforced),
    }


# Device groups live with the policies they are targeted by (one router, included by the app).
from openedr.api import routes_groups  # noqa: E402

router.include_router(routes_groups.router)
