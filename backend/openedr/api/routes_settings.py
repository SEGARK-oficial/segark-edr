"""Console Configurações: the tenant security settings (openedr/tenant_settings.py) and a read-only summary of
what the installation enforces for every tenant (deploy/.env, data lake retention)."""

from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from openedr import audit, tenant_settings
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import Tenant
from openedr.settings import get_settings

router = APIRouter(prefix="/api", tags=["settings"])

# How long the data lake keeps each kind of data (ClickHouse TTLs, backend/datalake/migrations): fixed per
# installation. Alerts and the audit chain live in PostgreSQL and do not expire.
RETENTION_DAYS = {
    "telemetry": 90,  # events, ev_process/network/dns/file/auth/container (0001, 0003, 0004)
    "detections": 365,  # ev_detection, ev_av, ioc, ev_secpolicy (0003, 0004)
    "fim": 365,  # ev_fim (0007)
    "audit_anchor": 400,  # audit_anchor (0005)
}


def server_view() -> dict[str, Any]:
    s = get_settings()
    return {
        "password_min_length": 12,  # api.security.check_password_policy
        "password_min_classes": 3,
        "login_max_failures": s.login_max_failures,
        "login_lockout_minutes": s.login_lockout_s // 60,
        "access_token_minutes": s.console_access_ttl_s // 60,
        "session_ceiling_hours": s.console_refresh_ttl_s // 3600,
        "reputation_enabled": s.reputation_enabled,
        "reputation_fleet_verdicts": s.reputation_fleet_verdicts,
        "reputation_fleet_min_devices": s.reputation_fleet_min_devices,
        "intel_enabled": s.intel_enabled,
        "push_enabled": s.push_enabled,
        "tls_pins": len(s.spki_pins),
        "agent_release_auto_promote": s.agent_release_auto_promote,
        "content_rings_auto": s.content_rings_auto,
        "content_rollback_enabled": s.content_rollback_enabled,
        "retention_days": RETENTION_DAYS,
    }


def settings_view(db: Session, tenant: Tenant) -> dict[str, Any]:
    return {"settings": tenant_settings.view(db, tenant), "server": server_view()}


@router.get("/settings")
def get_tenant_settings(
    principal: Principal = Depends(require_role("analyst")), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return settings_view(db, principal.tenant)


class SettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    changes: dict[str, Any] = Field(default_factory=dict)
    reset: list[str] = Field(default_factory=list, max_length=16)
    # Required (10+ characters) when a change weakens a setting below its recommended value.
    reason: str | None = Field(default=None, max_length=500)


@router.patch("/settings")
def patch_tenant_settings(
    body: SettingsPatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if len(body.changes) > 16:
        raise ApiError(400, "invalid_value", "too many settings in one change")
    tenant = db.get(Tenant, principal.tenant_id, with_for_update=True)
    if tenant is None:
        raise ApiError(404, "not_found", "tenant not found")
    try:
        done = tenant_settings.apply(db, tenant, principal.user.id, body.changes, body.reset, body.reason)
    except tenant_settings.SettingError as exc:
        db.rollback()
        raise ApiError(400, exc.code, str(exc)) from exc
    if done:
        audit.record(
            db,
            action="tenant.settings",
            actor_type="user",
            actor_id=str(principal.user.id),
            tenant_id=tenant.id,
            target_type="tenant",
            target_id=str(tenant.id),
            ip=client_ip(request),
            detail={"changes": done, "reason": (body.reason or "").strip() or None},
        )
    db.commit()
    return settings_view(db, tenant)
