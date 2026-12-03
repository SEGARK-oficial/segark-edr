"""Base policies: one per tenant, type and device type (servers, workstations), created with the recommended
(secure) values and published.

They always apply last, to every device of their device type, and can be edited (versioned, audited; a second
administrator only when the tenant requires one) but not archived, disabled, retargeted or reordered. Created at
tenant creation and bootstrap, by migrations 0012/0042 for the tenants that existed before, and lazily (idempotent)
when a tenant reads its policies. File integrity (FIM) exists for servers only (``types.TYPE_DEVICE_TYPES``).
"""

import uuid

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from openedr import audit
from openedr.models import Policy, PolicyVersion
from openedr.policy.types import DEVICE_TYPE_LABEL, TYPE_DEVICE_TYPES, TYPE_LABEL, TYPE_ORDER, recommended
from openedr.timeutil import utc_now

BASE_PAIRS: tuple[tuple[str, str], ...] = tuple((t, d) for t in TYPE_ORDER for d in TYPE_DEVICE_TYPES[t])
BASE_NAME = {(t, d): f"Política base — {TYPE_LABEL[t]} ({DEVICE_TYPE_LABEL[d]})" for t, d in BASE_PAIRS}
BASE_DESCRIPTION = {
    "server": "Aplica-se a todos os servidores quando nenhuma outra política do tipo se aplica.",
    "workstation": "Aplica-se a todas as estações de trabalho quando nenhuma outra política do tipo se aplica.",
}
BASE_NOTE = "Valores recomendados (padrões seguros)"


def ensure_base_policies(db: Session, tenant_id: uuid.UUID) -> int:
    """Create the missing base policies of a tenant (inside the caller's transaction)."""
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"openedr-policy-base:{tenant_id}"})
    existing = set(
        db.execute(
            select(Policy.type, Policy.device_type).where(Policy.tenant_id == tenant_id, Policy.is_base.is_(True))
        ).all()
    )
    missing = [pair for pair in BASE_PAIRS if pair not in existing]
    if not missing:
        return 0
    names = set(db.execute(select(Policy.name).where(Policy.tenant_id == tenant_id)).scalars())
    now = utc_now()
    for policy_type, device_type in missing:
        name, n = BASE_NAME[(policy_type, device_type)], 2
        while name in names:
            name, n = f"{BASE_NAME[(policy_type, device_type)]} ({n})", n + 1
        names.add(name)
        policy = Policy(
            tenant_id=tenant_id,
            name=name,
            type=policy_type,
            device_type=device_type,
            description=BASE_DESCRIPTION[device_type],
            priority=0,
            enabled=True,
            is_base=True,
            published_version=1,
            created_at=now,
            updated_at=now,
        )
        db.add(policy)
        db.flush()
        db.add(
            PolicyVersion(
                policy_id=policy.id,
                tenant_id=tenant_id,
                version=1,
                content=recommended(policy_type),
                state="published",
                note=BASE_NOTE,
                created_at=now,
                published_at=now,
            )
        )
        audit.record(
            db,
            action="policy.base_create",
            actor_type="system",
            actor_id="platform",
            tenant_id=tenant_id,
            target_type="policy",
            target_id=str(policy.id),
            detail={"type": policy_type, "device_type": device_type, "version": 1},
        )
    db.flush()
    return len(missing)
