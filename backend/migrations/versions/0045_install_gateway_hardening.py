"""install and gateway hardening (security review of 11/2026)

Revision ID: 0045
Revises: 0044
Create Date: 2026-11-11 12:00:00.000000

* ``install_grant.allowed_sha256``: the payload SHA-256s the grant's install plan selected; the payload route
  serves nothing else. Existing grants stay NULL (the plan is recomputed for them, so installs in flight keep
  working).
* ``enrollment_token.allow_agent_group``: whether the agent may choose its group. New tokens: false. Tokens that
  exist now and fix no group keep the old behavior (true), so no enrolled fleet changes where it lands.
* ``tenant.require_pop``: refuse the session refresh of keyless (legacy) devices. Default false.
* ``device.last_ip``: the source address of the device's last request (package routes tell a known host from a
  stranger by it; a partial index serves the lookup). ``device.deregister_requested_at``: the agent asked to
  deregister without a proof the platform can verify; an administrator confirms.

Nothing is rewritten except the one backfill above. Downgrade drops the columns and the indexes.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0045"
down_revision: str | None = "0044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("install_grant", sa.Column("allowed_sha256", postgresql.JSONB(), nullable=True))
    op.add_column(
        "enrollment_token",
        sa.Column("allow_agent_group", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.execute("UPDATE enrollment_token SET allow_agent_group = true WHERE group_name IS NULL")
    op.add_column("tenant", sa.Column("require_pop", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("device", sa.Column("last_ip", sa.String(64), nullable=True))
    op.add_column("device", sa.Column("deregister_requested_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_device_last_ip", "device", ["last_ip"], postgresql_where=sa.text("state = 'active'"))
    op.create_index(
        "ix_device_deregister_requested",
        "device",
        ["tenant_id"],
        postgresql_where=sa.text("deregister_requested_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_device_deregister_requested", table_name="device")
    op.drop_index("ix_device_last_ip", table_name="device")
    op.drop_column("device", "deregister_requested_at")
    op.drop_column("device", "last_ip")
    op.drop_column("tenant", "require_pop")
    op.drop_column("enrollment_token", "allow_agent_group")
    op.drop_column("install_grant", "allowed_sha256")
