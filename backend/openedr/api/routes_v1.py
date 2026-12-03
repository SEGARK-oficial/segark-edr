"""Public API v1 (docs/features/api-v1.md): what a SOAR, a ticketing system or a script needs, with a service
account's ``oedrsvc_`` bearer (openedr/service_principal.py).

Every route is a console route **mounted again** under ``/api/v1`` with the scope it needs, so validation, roles,
tenant isolation and audit are the console's own. Only the response actions have a v1 wrapper: the
``Idempotency-Key`` and the automation guardrails (device groups, protected devices, the hourly cap, the tenant's
pause). The contract is additive: a field may be added, never removed or renamed; a breaking change is ``/api/v2``.

``GET /api/v1/openapi.json`` (public, every environment) describes exactly these routes."""

import hashlib
import json
import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from openedr import service_principal
from openedr.api import routes_alerts, routes_cases, routes_devices, routes_search
from openedr.api.routes_devices import ActionCreate, tenant_device
from openedr.api.security import Principal, current_principal, require_scope
from openedr.db import get_db
from openedr.http import ApiError
from openedr.models import Action, ActionState, ApiIdempotency, Device, DeviceGroup, ServiceAccount
from openedr.policy.groups import dynamic_rules, in_group
from openedr.service_principal import CAPPED_SCOPES, KIND_SCOPE, PROTECTED_TAG
from openedr.timeutil import iso, utc_now

PREFIX = "/api/v1"
VERSION = "1.0.0"
IDEMPOTENCY_TTL = timedelta(hours=24)
router = APIRouter(prefix=PREFIX)


def _mirror(source: APIRouter, method: str, path: str, scope: str, tag: str, summary: str) -> None:
    """Mount the console route ``method path`` at ``/api/v1…`` behind ``scope``."""
    for route in source.routes:
        if isinstance(route, APIRoute) and route.path == path and method in route.methods:
            router.add_api_route(
                path.removeprefix("/api"),
                route.endpoint,
                methods=[method],
                status_code=route.status_code,
                dependencies=[Depends(require_scope(scope))],
                tags=[tag],
                summary=summary,
                name=f"v1_{route.name}",
            )
            return
    raise LookupError(f"no console route {method} {path}")


# ------------------------------------------------------------------------------ alerts
_mirror(routes_alerts.router, "GET", "/api/alerts", "alerts:read", "alerts", "List alerts (filters, cursor)")
_mirror(routes_alerts.router, "POST", "/api/alerts/bulk", "alerts:write", "alerts", "Update up to 500 alerts")
_mirror(routes_alerts.router, "GET", "/api/alerts/{alert_id}", "alerts:read", "alerts", "One alert with its detection")
_mirror(
    routes_alerts.router, "PATCH", "/api/alerts/{alert_id}", "alerts:write", "alerts", "Status, assignee, resolution"
)
_mirror(routes_alerts.router, "POST", "/api/alerts/{alert_id}/notes", "alerts:write", "alerts", "Add a note")
# ------------------------------------------------------------------------------ cases
_mirror(routes_cases.router, "GET", "/api/cases", "cases:read", "cases", "List cases")
_mirror(routes_cases.router, "POST", "/api/cases", "cases:write", "cases", "Open a case")
_mirror(routes_cases.router, "GET", "/api/cases/{case_id}", "cases:read", "cases", "One case")
_mirror(routes_cases.router, "POST", "/api/cases/{case_id}/alerts", "cases:write", "cases", "Link an alert")
_mirror(
    routes_cases.router, "DELETE", "/api/cases/{case_id}/alerts/{alert_id}", "cases:write", "cases", "Unlink an alert"
)
_mirror(routes_cases.router, "GET", "/api/cases/{case_id}/notes", "cases:read", "cases", "The case's notes")
_mirror(routes_cases.router, "POST", "/api/cases/{case_id}/notes", "cases:write", "cases", "Add a note")
_mirror(routes_cases.router, "PUT", "/api/cases/{case_id}/assignee", "cases:write", "cases", "Assign the case")
_mirror(routes_cases.router, "PUT", "/api/cases/{case_id}/priority", "cases:write", "cases", "Change the priority")
_mirror(routes_cases.router, "POST", "/api/cases/{case_id}/close", "cases:write", "cases", "Close the case")
_mirror(routes_cases.router, "POST", "/api/cases/{case_id}/reopen", "cases:write", "cases", "Reopen the case")
# ------------------------------------------------------------------------------ devices
_mirror(
    routes_devices.router, "GET", "/api/devices", "devices:read", "devices", "List devices (hostname, ip, user lookups)"
)
_mirror(routes_devices.router, "GET", "/api/devices/{device_id}", "devices:read", "devices", "One device")
# ------------------------------------------------------------------------------ actions (reads)
_mirror(routes_devices.router, "GET", "/api/actions", "actions:read", "actions", "List response actions")
_mirror(
    routes_devices.router, "GET", "/api/actions/{action_id}", "actions:read", "actions", "One action and its events"
)
_mirror(
    routes_search.router,
    "GET",
    "/api/actions/{action_id}/result",
    "actions:read",
    "actions",
    "What the agent returned",
)


# ------------------------------------------------------------------------------ actions (writes)


def _scope_of(app_id: str, kind: str) -> str:
    scope = KIND_SCOPE.get((app_id, kind))
    if scope is None:
        raise ApiError(400, "unsupported_action", f"{app_id}/{kind} is not available in the API v1")
    return scope


def _require(principal: Principal, scope: str) -> None:
    account = principal.service_account
    if account is not None and scope not in account.scopes:
        raise ApiError(403, "scope_denied", f"this service account lacks the scope {scope}")


def _guard(db: Session, principal: Principal, account: ServiceAccount, device: Device, body: ActionCreate) -> None:
    """The automation guardrails of a service account (a console session is judged by its role only)."""
    if service_principal.automation_paused(db, principal.tenant_id):
        raise ApiError(423, "automation_paused", "the organization paused every write of its service accounts")
    if account.device_group_ids is not None:
        names = db.scalars(
            select(DeviceGroup.name).where(
                DeviceGroup.tenant_id == principal.tenant_id,
                DeviceGroup.id.in_([uuid.UUID(i) for i in account.device_group_ids]),
            )
        ).all()
        rules = dynamic_rules(db, principal.tenant_id)
        if not any(in_group(name, device, rules) for name in names):
            raise ApiError(403, "device_out_of_scope", "the device is outside the groups of this service account")
    scope = KIND_SCOPE[(body.app_id, body.kind)]
    if scope not in CAPPED_SCOPES:
        return
    releasing = body.app_id == "ISOLATION" and body.payload.get("enabled") is False
    key, value = PROTECTED_TAG
    if not releasing and str((device.tags or {}).get(key, "")).lower() == value:
        raise ApiError(403, "protected_device", f"the device is tagged {key}={value}: automation never acts on it")
    capped = [k for k, s in KIND_SCOPE.items() if s in CAPPED_SCOPES]
    since = utc_now() - timedelta(hours=1)
    recent = db.execute(
        select(func.count(), func.min(Action.created_at)).where(
            Action.tenant_id == principal.tenant_id,
            Action.requested_by == principal.user.id,
            Action.created_at > since,
            func.concat(Action.app_id, "/", Action.kind).in_([f"{a}/{k}" for a, k in capped]),
        )
    ).one()
    if recent[0] >= account.action_cap_per_hour:
        wait = (
            60 if recent[1] is None else max(1, int((recent[1] + timedelta(hours=1) - utc_now()).total_seconds()) + 1)
        )
        raise ApiError(
            429,
            "action_cap_reached",
            f"this service account already sent {recent[0]} containment or remediation actions in the last hour "
            f"(cap {account.action_cap_per_hour})",
            headers={"Retry-After": str(wait)},
        )


def _request_hash(device_id: uuid.UUID, body: ActionCreate) -> str:
    canonical = json.dumps({"device_id": str(device_id), **body.model_dump(mode="json")}, sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _replay(db: Session, principal: Principal, row: ApiIdempotency, digest: str, response: Response) -> dict[str, Any]:
    if row.request_hash != digest:
        raise ApiError(409, "idempotency_conflict", "this Idempotency-Key was used with a different request")
    if row.action_id is None:
        raise ApiError(409, "idempotency_in_progress", "a request with this Idempotency-Key is still being processed")
    response.status_code = 200
    response.headers["Idempotent-Replayed"] = "true"
    return routes_devices.get_action(row.action_id, principal, db)


@router.post("/devices/{device_id}/actions", status_code=201, tags=["actions"], summary="Send a response action")
def create_action(
    device_id: uuid.UUID,
    body: ActionCreate,
    request: Request,
    response: Response,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=128)],
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The console's action, with an ``Idempotency-Key`` (the same key and request within 24 h return the action
    already made, ``Idempotent-Replayed: true``) and the automation guardrails. 201 when the action is queued for
    the agent, 202 when it waits for a second administrator (the tenant requires one; a service account never
    approves)."""
    _require(principal, _scope_of(body.app_id, body.kind))
    digest = _request_hash(device_id, body)
    existing = db.scalar(
        select(ApiIdempotency).where(ApiIdempotency.user_id == principal.user.id, ApiIdempotency.key == idempotency_key)
    )
    if existing is not None and utc_now() - existing.created_at < IDEMPOTENCY_TTL:
        return _replay(db, principal, existing, digest, response)
    if existing is not None:  # expired: the key may be used again
        db.delete(existing)
        db.flush()
    if principal.service_account is not None:
        _guard(db, principal, principal.service_account, tenant_device(db, principal, device_id), body)
    reservation = ApiIdempotency(
        tenant_id=principal.tenant_id, user_id=principal.user.id, key=idempotency_key, request_hash=digest
    )
    db.add(reservation)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        row = db.scalar(
            select(ApiIdempotency).where(
                ApiIdempotency.user_id == principal.user.id, ApiIdempotency.key == idempotency_key
            )
        )
        if row is None:
            raise ApiError(409, "idempotency_in_progress", "retry with the same Idempotency-Key") from None
        return _replay(db, principal, row, digest, response)
    # The console's own route: validation, roles, the tenant's second approval, the case link and the audit.
    created = routes_devices.create_action(device_id, body, request, principal, db)
    reservation.action_id = uuid.UUID(created["id"])
    db.commit()
    if created["state"] == ActionState.REQUESTED.value:
        response.status_code = 202
    return created


@router.post("/actions/{action_id}/cancel", tags=["actions"], summary="Cancel an action not yet delivered")
def cancel_action(
    action_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = db.scalar(select(Action).where(Action.id == action_id, Action.tenant_id == principal.tenant_id))
    if action is None:
        raise ApiError(404, "not_found", "action not found")
    _require(principal, _scope_of(action.app_id, action.kind))
    if principal.service_account is not None and service_principal.automation_paused(db, principal.tenant_id):
        raise ApiError(423, "automation_paused", "the organization paused every write of its service accounts")
    return routes_devices.cancel_action(action_id, request, principal, db)


# ------------------------------------------------------------------------------ me


@router.get("/me", tags=["account"], summary="The calling service account (health check of a connector)")
def me(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    account = principal.service_account
    if account is None:
        return {"type": "user", "id": str(principal.user.id), "role": principal.user.role}
    return {
        "type": "service_account",
        "id": str(account.id),
        "name": account.name,
        "scopes": account.scopes,
        "max_role": account.max_role,
        "device_group_ids": account.device_group_ids,
        "action_cap_per_hour": account.action_cap_per_hour,
        "expires_at": iso(account.expires_at),
        "automation_paused": service_principal.automation_paused(db, principal.tenant_id),
    }


# ------------------------------------------------------------------------------ OpenAPI


def openapi_schema() -> dict[str, Any]:
    """The v1 contract only (never the console's internal routes), with the bearer scheme."""
    schema = get_openapi(
        title="SEGARK EDR API",
        version=VERSION,
        description=(
            "API pública v1 para SOAR e integrações. Autenticação: `Authorization: Bearer oedrsvc_…` de uma conta de "
            "serviço (Administração › Integrações). Documentação: docs/features/api-v1.md."
        ),
        routes=router.routes,
    )
    schema.setdefault("components", {}).setdefault("securitySchemes", {})["serviceToken"] = {
        "type": "http",
        "scheme": "bearer",
        "description": "Token da conta de serviço (oedrsvc_…)",
    }
    schema["security"] = [{"serviceToken": []}]
    return schema


public = APIRouter()


@public.get(f"{PREFIX}/openapi.json", include_in_schema=False)
def openapi_v1() -> dict[str, Any]:
    return openapi_schema()
