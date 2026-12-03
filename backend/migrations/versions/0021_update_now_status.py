"""update status: ``productDeferred`` and ``updateNow`` of the ``<update>`` element (Onda 4)

Revision ID: 0021
Revises: 0020
Create Date: 2026-10-23 21:00:00.000000

Agent contract §8.6 (docs/features/updates.md §5.1): two optional attributes, stored with the rest of the
device's last ``<update>`` and shown on the console's update card:

* ``product_deferred``: why the last run left the product (the agent version) alone: ``window`` (the host's
  local window), ``paused`` or ``scheduled`` (the policy's ``updating`` chunk); NULL = it did not;
* ``update_now``: the last "Atualizar agora" (``UpdateNow``, §11.2) as the agent reports it: ``pending``,
  ``done``, ``coalesced``, ``paused`` or ``expired``; NULL = none, or an agent that does not send it.

Downgrade: the columns are dropped.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("device_update_status", sa.Column("product_deferred", sa.String(length=16), nullable=True))
    op.add_column("device_update_status", sa.Column("update_now", sa.String(length=16), nullable=True))


def downgrade() -> None:
    op.drop_column("device_update_status", "update_now")
    op.drop_column("device_update_status", "product_deferred")
