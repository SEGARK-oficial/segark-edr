"""Display names of console users, for the views that would otherwise show a bare id."""

import uuid
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.models import User


def user_names(db: Session, tenant_id: uuid.UUID, ids: Iterable[uuid.UUID | str | None]) -> dict[str, str]:
    """``{str(user id): name}`` for the users of this tenant among ``ids`` (one query).

    Ids that are not users of the tenant (another tenant's operator, a device, free text in an audit
    actor) are simply absent: the caller keeps showing the id. Never reaches across tenants.
    """
    wanted: set[uuid.UUID] = set()
    for value in ids:
        if value is None:
            continue
        try:
            wanted.add(value if isinstance(value, uuid.UUID) else uuid.UUID(str(value)))
        except ValueError:
            continue
    if not wanted:
        return {}
    rows = db.execute(
        select(User.id, User.full_name, User.username).where(User.tenant_id == tenant_id, User.id.in_(wanted))
    )
    return {str(row.id): row.full_name or row.username for row in rows}
