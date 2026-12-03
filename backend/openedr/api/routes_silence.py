"""Sensor silenced: the tenant's thresholds (docs/features/sensor-silenciado.md, openedr/silence.py).

* ``GET /api/settings/sensor-silence`` (any role): the effective values, the platform defaults and which ones the
  tenant overrides.
* ``PUT /api/settings/sensor-silence`` (admin): ``enabled``, ``server_after_s`` and ``workstation_after_s``
  (120 s to 7 days), ``workstation_severity`` (critical/high/medium/low); ``null`` goes back to the platform
  default (``OPENEDR_SILENCE_*``). Audited (``tenant.sensor_silence``). Servers are always ``high``.
"""

from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from openedr import audit, silence
from openedr.api.security import Principal, current_principal, require_role
from openedr.db import get_db
from openedr.http import ApiError, client_ip
from openedr.models import Tenant
from openedr.settings import get_settings

router = APIRouter(prefix="/api/settings", tags=["settings"])

MIN_AFTER_S = 120
MAX_AFTER_S = 7 * 86400


class SilenceSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    server_after_s: int | None = Field(default=None, ge=MIN_AFTER_S, le=MAX_AFTER_S)
    workstation_after_s: int | None = Field(default=None, ge=MIN_AFTER_S, le=MAX_AFTER_S)
    workstation_severity: Literal["critical", "high", "medium", "low"] | None = None


def settings_view(tenant: Tenant) -> dict[str, Any]:
    s = get_settings()
    effective = silence.tenant_config(tenant, s)
    return {
        "enabled": effective.enabled,
        "server_after_s": effective.server_after_s,
        "workstation_after_s": effective.workstation_after_s,
        "server_severity": "high",
        "workstation_severity": effective.workstation_severity,
        "overrides": {
            "server_after_s": tenant.silence_server_after_s,
            "workstation_after_s": tenant.silence_workstation_after_s,
            "workstation_severity": tenant.silence_workstation_severity,
        },
        "defaults": {
            "server_after_s": s.silence_server_after_s,
            "workstation_after_s": s.silence_workstation_after_s,
            "workstation_severity": s.silence_workstation_severity,
        },
    }


@router.get("/sensor-silence")
def get_silence_settings(
    principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    tenant = db.get(Tenant, principal.tenant_id)
    if tenant is None:
        raise ApiError(404, "not_found", "tenant not found")
    return settings_view(tenant)


@router.put("/sensor-silence")
def put_silence_settings(
    body: SilenceSettings,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tenant = db.get(Tenant, principal.tenant_id, with_for_update=True)
    if tenant is None:
        raise ApiError(404, "not_found", "tenant not found")
    tenant.silence_enabled = body.enabled
    tenant.silence_server_after_s = body.server_after_s
    tenant.silence_workstation_after_s = body.workstation_after_s
    tenant.silence_workstation_severity = body.workstation_severity
    audit.record(
        db,
        action="tenant.sensor_silence",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=tenant.id,
        target_type="tenant",
        target_id=str(tenant.id),
        ip=client_ip(request),
        detail=body.model_dump(),
    )
    db.commit()
    return settings_view(tenant)
