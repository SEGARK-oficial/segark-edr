"""Tenant security settings (console Configurações › Segurança da organização; migration 0044).

Each setting has a secure default in code. A row in ``tenant_setting`` means a tenant administrator (or a
platform administrator) chose a value explicitly; without a row the tenant follows the default, so a later,
stricter default reaches every tenant that never chose, and never overrides one that did.

``mfa_min_role`` keeps its enforced value in ``tenant.mfa_min_role`` (read on every request by
``api.security``); its row here only records that the value was an explicit choice.

Weakening a setting below its recommended value needs a reason, which goes to the audit chain
(``tenant.settings``) with the old and new values.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from openedr.models import Tenant, TenantSetting
from openedr.settings import get_settings
from openedr.timeutil import iso, utc_now

MFA_ROLES = ("viewer", "analyst", "responder", "admin")


@dataclass(frozen=True)
class Spec:
    key: str
    default: Any
    # Values a tenant administrator may choose (in order: most to least protective).
    choices: tuple[Any, ...]

    def weaker(self, value: Any) -> bool:
        """``value`` protects less than the recommended default."""
        return self.choices.index(value) > self.choices.index(self.default)


# Defaults are the recommended (secure) values. Choices ordered from the most to the least protective.
SPECS: dict[str, Spec] = {
    # Every console user must enroll a second factor (old default: administrators only).
    "mfa_min_role": Spec("mfa_min_role", "viewer", MFA_ROLES),
    # A console session not used for this long ends (old default: none, only the 12 h maximum). 0 = no limit.
    "session_idle_minutes": Spec("session_idle_minutes", 30, (30, 60, 120, 240, 0)),
    # A console session ends this long after the login, used or not (old default: 12 h).
    "session_max_hours": Spec("session_max_hours", 8, (1, 4, 8, 12)),
    # The longest validity of a new agent enrollment token (old default: 365 days).
    "enrollment_token_max_days": Spec("enrollment_token_max_days", 90, (7, 30, 90, 180, 365)),
}


class SettingError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _rows(db: Session, tenant_id: uuid.UUID) -> dict[str, TenantSetting]:
    return {r.key: r for r in db.execute(select(TenantSetting).where(TenantSetting.tenant_id == tenant_id)).scalars()}


def _stored(tenant: Tenant, key: str, rows: dict[str, TenantSetting]) -> Any:
    if key == "mfa_min_role":
        return tenant.mfa_min_role
    row = rows.get(key)
    return row.value if row is not None else SPECS[key].default


def value(db: Session, tenant_id: uuid.UUID, key: str) -> Any:
    """The effective value of one setting for a tenant (the default when never set)."""
    if key == "mfa_min_role":
        tenant = db.get(Tenant, tenant_id)
        return tenant.mfa_min_role if tenant else SPECS[key].default
    row = db.get(TenantSetting, (tenant_id, key))
    return row.value if row is not None else SPECS[key].default


def view(db: Session, tenant: Tenant) -> list[dict[str, Any]]:
    rows = _rows(db, tenant.id)
    out = []
    for key, spec in SPECS.items():
        current = _stored(tenant, key, rows)
        row = rows.get(key)
        # A value outside the choices (MFA optional, set by a platform administrator) counts as weaker.
        weaker = current not in spec.choices or spec.weaker(current)
        out.append(
            {
                "key": key,
                "value": current,
                "default": spec.default,
                "recommended": spec.default,
                "choices": list(spec.choices),
                "explicit": row is not None,
                "weaker_than_recommended": weaker,
                "updated_at": iso(row.updated_at) if row is not None else None,
                "updated_by": str(row.updated_by) if row is not None and row.updated_by else None,
            }
        )
    return out


def _validate(key: str, raw: Any) -> Any:
    spec = SPECS.get(key)
    if spec is None:
        raise SettingError("unknown_setting", f"unknown setting {key}")
    if key == "mfa_min_role":
        if raw not in MFA_ROLES:
            # Optional MFA is a platform administrator's decision (POST /api/tenants/{id}/mfa-policy).
            raise SettingError("invalid_value", "mfa_min_role must be one of viewer, analyst, responder, admin")
        return raw
    if isinstance(raw, bool) or not isinstance(raw, int) or raw not in spec.choices:
        raise SettingError("invalid_value", f"{key} must be one of {', '.join(str(c) for c in spec.choices)}")
    return raw


def mark_explicit(db: Session, tenant_id: uuid.UUID, key: str, stored: Any, by: uuid.UUID | None) -> None:
    now = utc_now()
    db.execute(
        insert(TenantSetting)
        .values(tenant_id=tenant_id, key=key, value=stored, updated_by=by, updated_at=now)
        .on_conflict_do_update(
            index_elements=[TenantSetting.tenant_id, TenantSetting.key],
            set_={"value": stored, "updated_by": by, "updated_at": now},
        )
    )


def apply(
    db: Session,
    tenant: Tenant,
    by: uuid.UUID,
    changes: dict[str, Any],
    reset: list[str],
    reason: str | None,
) -> list[dict[str, Any]]:
    """Validates and applies explicit values and resets to the default. Returns the list of
    ``{key, old, new, explicit}`` that changed. Raises SettingError (nothing applied) on any invalid entry."""
    rows = _rows(db, tenant.id)
    plan: list[tuple[str, Any, bool]] = []  # key, new value, explicit
    for key, raw in changes.items():
        plan.append((key, _validate(key, raw), True))
    for key in reset:
        if key not in SPECS:
            raise SettingError("unknown_setting", f"unknown setting {key}")
        if key in changes:
            raise SettingError("invalid_value", f"{key} is both changed and reset")
        plan.append((key, SPECS[key].default, False))
    weakening = [k for k, v, _ in plan if SPECS[k].weaker(v) and _stored(tenant, k, rows) != v]
    if weakening and (reason is None or len(reason.strip()) < 10):
        raise SettingError(
            "reason_required",
            f"weakening {', '.join(weakening)} below the recommended value needs a reason (10+ characters)",
        )
    done = []
    for key, new, explicit in plan:
        old = _stored(tenant, key, rows)
        was_explicit = key in rows
        if old == new and was_explicit == explicit:
            continue
        if key == "mfa_min_role":
            tenant.mfa_min_role = new
        if explicit:
            mark_explicit(db, tenant.id, key, new, by)
        elif was_explicit:
            db.execute(delete(TenantSetting).where(TenantSetting.tenant_id == tenant.id, TenantSetting.key == key))
        done.append({"key": key, "old": old, "new": new, "explicit": explicit})
    return done


# ------------------------------------------------------------------------------ enforcement helpers


def session_max_seconds(db: Session, tenant_id: uuid.UUID) -> int:
    """The lifetime of a new console session: the tenant's maximum, never above the server's ceiling."""
    hours = value(db, tenant_id, "session_max_hours")
    return min(get_settings().console_refresh_ttl_s, int(hours) * 3600)


def session_idle_expired(db: Session, tenant_id: uuid.UUID, last_use: datetime, now: datetime) -> bool:
    """The session was not refreshed within the tenant's inactivity limit. The console refreshes when its
    15-minute access token runs out and it makes a call, so a session in use refreshes well inside the limit."""
    minutes = int(value(db, tenant_id, "session_idle_minutes") or 0)
    return minutes > 0 and (now - last_use).total_seconds() > minutes * 60


def enrollment_token_days(db: Session, tenant_id: uuid.UUID, requested: int) -> int:
    return min(requested, int(value(db, tenant_id, "enrollment_token_max_days")))
