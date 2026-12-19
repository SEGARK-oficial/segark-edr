"""Service accounts: the SIEM collector (read-only, ``/api/integrations/v1``) and the principals of the API v1
(``/api/v1``, docs/features/api-v1.md), with revocable, rotatable credentials."""

import uuid
from datetime import datetime, timedelta
from ipaddress import ip_network
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from openedr import audit, deletion, device_activity, search, service_principal
from openedr.api.paging import decode_cursor, encode_cursor, parse_time, time_range
from openedr.api.routes_alerts import alert_view
from openedr.api.routes_search import _event_view
from openedr.api.security import Principal, require_role
from openedr.credentials import hash_credential, new_credential
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import (
    ROLE_RANK,
    Alert,
    Device,
    DeviceActivity,
    DeviceGroup,
    Role,
    ServiceAccount,
    Tenant,
    User,
)
from openedr.service_principal import SCOPE_ROLE, Scope
from openedr.siem_export import detection_view
from openedr.timeutil import iso, utc_now

management = APIRouter(prefix="/api/service-accounts", tags=["service accounts"])
collector = APIRouter(prefix="/api/integrations/v1", tags=["SIEM"])
Feed = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_.:/-]{1,128}$")]
Network = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
MaxRole = Annotated[str, StringConstraints(pattern=r"^(viewer|analyst|responder)$")]
MAX_ACCOUNTS = 100


class AccountCreate(BaseModel):
    name: Name
    scopes: list[Scope] = Field(min_length=1, max_length=len(service_principal.SCOPES))
    feeds: list[Feed] = Field(default_factory=list, max_length=30)
    ip_allowlist: list[Network] = Field(default_factory=list, max_length=20)
    expires_in_days: int = Field(default=90, ge=1, le=365)
    # API v1 (docs/features/api-v1.md). None: the least role the scopes need.
    max_role: MaxRole | None = None
    device_group_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    action_cap_per_hour: int = Field(default=20, ge=0, le=1000)


class AccountPatch(BaseModel):
    name: Name | None = None
    ip_allowlist: list[Network] | None = Field(default=None, max_length=20)
    # Groups: null in the body = every device; leave the field out to keep it.
    device_group_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    action_cap_per_hour: int | None = Field(default=None, ge=0, le=1000)
    # A new validity counted from now (1..365 days).
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class Rotate(BaseModel):
    # How long the previous secret keeps working (0 = revoke it at once).
    overlap_hours: int = Field(default=24, ge=0, le=int(service_principal.MAX_ROTATION_OVERLAP.total_seconds() // 3600))


def view(row: ServiceAccount) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "name": row.name,
        "scopes": row.scopes,
        "feeds": row.feeds,
        "ip_allowlist": row.ip_allowlist,
        "max_role": row.max_role,
        "device_group_ids": row.device_group_ids,
        "action_cap_per_hour": row.action_cap_per_hour,
        "created_at": iso(row.created_at),
        "expires_at": iso(row.expires_at),
        "revoked_at": iso(row.revoked_at),
        "last_used_at": iso(row.last_used_at),
        "last_used_ip": row.last_used_ip,
        "previous_expires_at": iso(row.previous_expires_at) if row.previous_token_hash else None,
    }


def _networks(values: list[str]) -> list[str]:
    try:
        return sorted({str(ip_network(value)) for value in values})
    except ValueError as exc:
        raise ApiError(400, "invalid_service_network", "use valid IP addresses or CIDR networks") from exc


def _groups(db: Session, tenant_id: uuid.UUID, ids: list[uuid.UUID] | None) -> list[str] | None:
    if ids is None:
        return None
    wanted = sorted({str(i) for i in ids})
    found = set(
        db.scalars(
            select(DeviceGroup.id).where(
                DeviceGroup.tenant_id == tenant_id, DeviceGroup.id.in_([uuid.UUID(i) for i in wanted])
            )
        ).all()
    )
    if len(found) != len(wanted):
        raise ApiError(400, "invalid_device_group", "every device group must exist in this organization")
    return wanted


def _account(db: Session, principal: Principal, account_id: uuid.UUID) -> ServiceAccount:
    row = db.scalar(
        select(ServiceAccount)
        .where(ServiceAccount.id == account_id, ServiceAccount.tenant_id == principal.tenant_id)
        .with_for_update()
    )
    if row is None:
        raise ApiError(404, "not_found", "service account not found")
    return row


def _record(
    db: Session, request: Request, principal: Principal, action: str, row: ServiceAccount, **detail: Any
) -> None:
    audit.record(
        db,
        action=action,
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="service_account",
        target_id=str(row.id),
        ip=client_ip(request),
        detail=detail or None,
    )


@management.get("")
def list_accounts(
    principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    rows = db.scalars(
        select(ServiceAccount)
        .where(ServiceAccount.tenant_id == principal.tenant_id)
        .order_by(
            and_(ServiceAccount.revoked_at.is_(None), ServiceAccount.expires_at > utc_now()).desc(),
            ServiceAccount.created_at.desc(),
            ServiceAccount.id.desc(),
        )
        .limit(MAX_ACCOUNTS)
    ).all()
    return {"items": [view(row) for row in rows]}


@management.post("", status_code=201)
def create_account(
    body: AccountCreate,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ("events:read" in body.scopes) != bool(body.feeds):
        raise ApiError(400, "invalid_service_scope", "events:read requires an explicit list of feeds")
    scopes = sorted(set(body.scopes))
    needed = service_principal.required_role(scopes)
    role = Role(body.max_role) if body.max_role else needed
    if ROLE_RANK[role] < ROLE_RANK[needed]:
        lacking = sorted(s for s in scopes if ROLE_RANK[SCOPE_ROLE[s]] > ROLE_RANK[role])
        raise ApiError(400, "invalid_service_role", f"max_role {role.value} cannot use {', '.join(lacking)}")
    networks = _networks(body.ip_allowlist)
    db.execute(select(Tenant.id).where(Tenant.id == principal.tenant_id).with_for_update())
    groups = _groups(db, principal.tenant_id, body.device_group_ids)
    now = utc_now()
    active = db.scalars(
        select(ServiceAccount.id)
        .where(
            ServiceAccount.tenant_id == principal.tenant_id,
            ServiceAccount.revoked_at.is_(None),
            ServiceAccount.expires_at > now,
        )
        .limit(MAX_ACCOUNTS)
    ).all()
    if len(active) >= MAX_ACCOUNTS:
        raise ApiError(409, "service_account_limit", "revoke an active service account before creating another")
    token = new_credential("oedrsvc")
    account_id = uuid.uuid4()
    # The shadow user: the account's id, its role, no usable password (openedr/service_principal.py).
    db.add(
        User(
            id=account_id,
            tenant_id=principal.tenant_id,
            username=service_principal.shadow_username(principal.tenant.slug, account_id),
            full_name=f"API: {body.name}",
            role=role.value,
            password_hash=service_principal.SHADOW_PASSWORD,
            must_change_password=False,
            is_service=True,
            created_by=principal.user.id,
            credential_issued_by=principal.user.id,
            created_at=now,
        )
    )
    db.flush()
    row = ServiceAccount(
        id=account_id,
        tenant_id=principal.tenant_id,
        user_id=account_id,
        name=body.name,
        scopes=scopes,
        feeds=sorted(set(body.feeds)),
        ip_allowlist=networks,
        max_role=role.value,
        device_group_ids=groups,
        action_cap_per_hour=body.action_cap_per_hour,
        token_hash=hash_credential(token),
        created_at=now,
        expires_at=now + timedelta(days=body.expires_in_days),
    )
    db.add(row)
    db.flush()
    _record(
        db,
        request,
        principal,
        "service_account.create",
        row,
        scopes=row.scopes,
        feeds=row.feeds,
        expires_at=iso(row.expires_at),
        ip_allowlist=networks,
        max_role=row.max_role,
        device_group_ids=groups,
        action_cap_per_hour=row.action_cap_per_hour,
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"account": view(row), "token": token}


@management.patch("/{account_id}")
def patch_account(
    account_id: uuid.UUID,
    body: AccountPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Name, networks, device groups, hourly cap and a new validity. Scopes and role are fixed at creation: a
    different power is a different account (create it, move the connector, revoke this one)."""
    row = _account(db, principal, account_id)
    if row.revoked_at is not None:
        raise ApiError(409, "invalid_state", "the service account is revoked")
    fields = body.model_fields_set
    changes: dict[str, Any] = {}
    if "name" in fields and body.name and body.name != row.name:
        changes["name"] = {"before": row.name, "after": body.name}
        row.name = body.name
        user = db.get(User, row.user_id)
        if user is not None:
            user.full_name = f"API: {body.name}"
    if "ip_allowlist" in fields and body.ip_allowlist is not None:
        networks = _networks(body.ip_allowlist)
        if networks != row.ip_allowlist:
            changes["ip_allowlist"] = {"before": row.ip_allowlist, "after": networks}
            row.ip_allowlist = networks
    if "device_group_ids" in fields:
        groups = _groups(db, principal.tenant_id, body.device_group_ids)
        if groups != row.device_group_ids:
            changes["device_group_ids"] = {"before": row.device_group_ids, "after": groups}
            row.device_group_ids = groups
    cap = body.action_cap_per_hour
    if "action_cap_per_hour" in fields and cap is not None and cap != row.action_cap_per_hour:
        changes["action_cap_per_hour"] = {"before": row.action_cap_per_hour, "after": cap}
        row.action_cap_per_hour = cap
    if "expires_in_days" in fields and body.expires_in_days is not None:
        expires = utc_now() + timedelta(days=body.expires_in_days)
        changes["expires_at"] = {"before": iso(row.expires_at), "after": iso(expires)}
        row.expires_at = expires
    if changes:
        row.updated_at = utc_now()
        _record(db, request, principal, "service_account.update", row, **changes)
        db.commit()
    return view(row)


@management.post("/{account_id}/rotate")
def rotate_account(
    account_id: uuid.UUID,
    body: Rotate,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """A new secret, shown once. The previous one keeps working for ``overlap_hours`` (default 24 h, at most 7
    days) so the connector can be switched without downtime; a third secret never coexists."""
    row = _account(db, principal, account_id)
    now = utc_now()
    if row.revoked_at is not None or row.expires_at <= now:
        raise ApiError(409, "invalid_state", "only a live service account can be rotated")
    token = new_credential("oedrsvc")
    overlap = timedelta(hours=body.overlap_hours)
    if overlap:
        row.previous_token_hash, row.previous_expires_at = row.token_hash, now + overlap
    else:
        row.previous_token_hash, row.previous_expires_at = None, None
    row.token_hash = hash_credential(token)
    row.updated_at = now
    _record(
        db,
        request,
        principal,
        "service_account.rotate",
        row,
        previous_valid_until=iso(row.previous_expires_at) if overlap else None,
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"account": view(row), "token": token}


@management.post("/{account_id}/revoke")
def revoke_account(
    account_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    row = _account(db, principal, account_id)
    if row.revoked_at is None:
        row.revoked_at = utc_now()
        _record(db, request, principal, "service_account.revoke", row)
        db.commit()
    return view(row)


def require_service(scope: Scope):
    """The SIEM collector: the account's current (or, during a rotation, previous) secret and the scope."""

    def authorize(request: Request, db: Session = Depends(get_db)) -> ServiceAccount:
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        row = service_principal.lookup(db, token) if scheme.lower() == "bearer" else None
        if row is None:
            raise ApiError(
                401, "unauthorized", "valid service credential required", headers={"WWW-Authenticate": "Bearer"}
            )
        if scope not in row.scopes:
            raise ApiError(403, "forbidden", "service account scope denied")
        service_principal.check_network(request, row)
        service_principal.touch(db, request, row)
        return row

    return authorize


alerts_service = require_service("alerts:read")
events_service = require_service("events:read")


def position(cursor: str | None, binding: str, start: datetime, end: datetime) -> tuple[datetime, str] | None:
    after = decode_cursor(cursor, 5)
    if not after:
        return None
    at = parse_time(after[3], "cursor")
    if after[:3] != [binding, iso(start), iso(end)] or at is None or not start <= at < end:
        raise ApiError(400, "invalid_cursor", "cursor does not belong to this window and feed")
    return at, after[4]


def _devices(db: Session, tenant_id: uuid.UUID, device_ids: set[str]) -> dict[str, tuple[str | None, str | None]]:
    """Hostname and platform (``linux`` | ``windows``) of the page's devices, tenant-scoped."""
    ids = []
    for value in device_ids:
        try:
            ids.append(uuid.UUID(value))
        except ValueError:
            continue
    if not ids:
        return {}
    rows = db.execute(
        select(Device.id, Device.hostname, Device.os).where(Device.tenant_id == tenant_id, Device.id.in_(ids))
    )
    return {str(i): (hostname, os) for i, hostname, os in rows}


def export_read(db: Session, request: Request, row: ServiceAccount, detail: dict[str, Any]) -> None:
    audit.record(
        db,
        action="integration.read",
        actor_type="service_account",
        actor_id=str(row.id),
        tenant_id=row.tenant_id,
        ip=client_ip(request),
        detail=detail,
    )
    db.commit()


@collector.get("/alerts")
def collect_alerts(
    request: Request,
    response: Response,
    from_: Annotated[str, Query(alias="from")],
    to: str,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    cursor: Annotated[str | None, Query(max_length=1200)] = None,
    account: ServiceAccount = Depends(alerts_service),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    start, end = time_range(from_, to)
    stmt = (
        select(Alert, Device.hostname, Device.os)
        .join(Device, and_(Device.id == Alert.device_id, Device.tenant_id == Alert.tenant_id))
        .where(Alert.tenant_id == account.tenant_id, Alert.updated_at >= start, Alert.updated_at < end)
    )
    if after := position(cursor, "alerts", start, end):
        try:
            last_id = uuid.UUID(after[1])
        except ValueError as exc:
            raise ApiError(400, "invalid_cursor", "invalid alert id") from exc
        stmt = stmt.where(or_(Alert.updated_at > after[0], and_(Alert.updated_at == after[0], Alert.id > last_id)))
    # Deleted alerts never leave (openedr.models hides them); an alert whose case is deleted shows no case.
    records = db.execute(stmt.order_by(Alert.updated_at, Alert.id).limit(limit + 1)).all()
    gone_cases = deletion.deleted_case_ids(db, [r[0].case_id for r in records[:limit]])
    items = []
    for alert, hostname, os in records[:limit]:
        data = alert_view(alert, hostname, os, case_deleted=alert.case_id in gone_cases)
        items.append(
            {
                key: data[key]
                for key in (
                    "id",
                    "device_id",
                    "hostname",
                    "device_os",
                    "title",
                    "severity",
                    "source",
                    "status",
                    "policy_id",
                    "mitre",
                    "observed_at",
                    "first_seen",
                    "last_seen",
                    # Added after the first release (additive, same order of the page): the case, the lifecycle
                    # and the ids that join the alert to its data lake row and to the agent's own alert id.
                    "case_id",
                    "category",
                    "resolution",
                    "closed_at",
                    "external_id",
                    "group_key",
                    "event_id",
                )
            }
            | {
                "created_at": iso(alert.created_at),
                "updated_at": iso(alert.updated_at),
                "detection": detection_view(alert),
            }
        )
    next_cursor = None
    if len(records) > limit:
        last = records[limit - 1][0]
        next_cursor = encode_cursor("alerts", iso(start), iso(end), iso(last.updated_at), str(last.id))
    export_read(db, request, account, {"scope": "alerts:read", "count": len(items)})
    response.headers["Cache-Control"] = "no-store"
    return {"items": items, "next_cursor": next_cursor}


@collector.get("/device-activity")
def collect_device_activity(
    request: Request,
    response: Response,
    from_: Annotated[str, Query(alias="from")],
    to: str,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    cursor: Annotated[str | None, Query(max_length=1200)] = None,
    account: ServiceAccount = Depends(alerts_service),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The agent's lifecycle notices (openedr/device_activity.py: the install window and the stops the platform
    confirmed), which are not alerts since migration 0078. Written once: ordered by ``created_at`` (when the platform
    recorded it), then ``id``; the same scope as the alerts (``alerts:read``)."""
    start, end = time_range(from_, to)
    stmt = (
        select(DeviceActivity, Device.hostname, Device.os)
        .join(Device, and_(Device.id == DeviceActivity.device_id, Device.tenant_id == DeviceActivity.tenant_id))
        .where(
            DeviceActivity.tenant_id == account.tenant_id,
            DeviceActivity.created_at >= start,
            DeviceActivity.created_at < end,
        )
    )
    if after := position(cursor, "device-activity", start, end):
        try:
            last_id = uuid.UUID(after[1])
        except ValueError as exc:
            raise ApiError(400, "invalid_cursor", "invalid activity id") from exc
        stmt = stmt.where(
            or_(
                DeviceActivity.created_at > after[0],
                and_(DeviceActivity.created_at == after[0], DeviceActivity.id > last_id),
            )
        )
    records = db.execute(stmt.order_by(DeviceActivity.created_at, DeviceActivity.id).limit(limit + 1)).all()
    items = [
        device_activity.view(row) | {"hostname": hostname, "device_os": os} for row, hostname, os in records[:limit]
    ]
    next_cursor = None
    if len(records) > limit:
        last = records[limit - 1][0]
        next_cursor = encode_cursor("device-activity", iso(start), iso(end), iso(last.created_at), str(last.id))
    export_read(db, request, account, {"scope": "alerts:read", "feed": "device-activity", "count": len(items)})
    response.headers["Cache-Control"] = "no-store"
    return {"items": items, "next_cursor": next_cursor}


@collector.get("/events")
def collect_events(
    request: Request,
    response: Response,
    feed: Feed,
    from_: Annotated[str, Query(alias="from")],
    to: str,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    cursor: Annotated[str | None, Query(max_length=1200)] = None,
    account: ServiceAccount = Depends(events_service),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if feed not in account.feeds:
        raise ApiError(403, "forbidden", "feed is outside the service account allowlist")
    start, end = time_range(from_, to, limit=timedelta(days=1))
    binding = f"events:{feed}"
    after = position(cursor, binding, start, end)
    items, next_position = search.collect_events(str(account.tenant_id), feed, start, end, limit, after)
    devices = _devices(db, account.tenant_id, {item["device_id"] for item in items})
    hosts = {key: hostname for key, (hostname, _) in devices.items()}
    export_read(db, request, account, {"scope": "events:read", "feed": feed, "count": len(items)})
    response.headers["Cache-Control"] = "no-store"
    return {
        "items": [
            _event_view(item, hosts) | {"device_os": devices.get(item["device_id"], (None, None))[1]} for item in items
        ],
        "next_cursor": encode_cursor(binding, iso(start), iso(end), *next_position) if next_position else None,
    }
