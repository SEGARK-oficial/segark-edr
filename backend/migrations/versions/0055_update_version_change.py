"""When the agent version of a device changed (``device_update_status.previous_version`` / ``version_changed_at``)

Revision ID: 0055
Revises: 0054
Create Date: 2026-11-22 01:00:00.000000

An agent that updates itself stops its components through the installer (``autorizacao=promote``), comes back with the
new version and reports it in its next status. The stop alert and that status reach the platform in either order, so
the platform needs to know *when* the installed version changed to vouch for the stop (``alerts.confirm_authorization``
and ``alerts.confirm_update_stops``). Before this, nothing recorded the change: an update stop was never confirmed and
every self-update left MEDIUM "autorizada localmente (não verificada)" alerts.

Nothing is back-filled: the columns fill as the devices report their next version change.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0055"
down_revision: str | None = "0054"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("device_update_status", sa.Column("previous_version", sa.String(64), nullable=True))
    op.add_column("device_update_status", sa.Column("version_changed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("device_update_status", "version_changed_at")
    op.drop_column("device_update_status", "previous_version")
