"""The tenant's optional second-administrator approval (``policy_settings.require_second_approval``).

Off by default (market practice: the roles decide who may do what, and every change is audited). On, for regulated
customers, it gates in one place what would otherwise run on one person's word:

* publishing a risky policy version (``routes_policies``, R4-02);
* the response actions marked in ``actions.CATALOG`` (quarantine restore/delete, ``RansomwareRelease``,
  ``RunCommands``): they wait in ``requested`` for an independent administrator, and the signer refuses to sign
  them without one (``signer/src/actions.rs``, which reads the same column);
* an entry in the reputation allow list (``routes_reputation``), which blinds the engine on every host.

The platform's own downgrade of the agent (``release_rings``) keeps its four eyes regardless: it protects the
update chain, not a tenant's daily work."""

import uuid

from sqlalchemy.orm import Session

from openedr.models import PolicySettings


def required(db: Session, tenant_id: uuid.UUID) -> bool:
    """True when the tenant asks a second, independent administrator to approve (no row = off)."""
    row = db.get(PolicySettings, tenant_id)
    return bool(row and row.require_second_approval)
