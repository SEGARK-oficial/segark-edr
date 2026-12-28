"""Optional connected license validation and acknowledged usage reports.

Existing deployments stay offline. NULL means no explicit mode has been chosen.
"""

import sqlalchemy as sa
from alembic import op

revision = "0087"
down_revision = "0086"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("platform_license", sa.Column("sync_enabled", sa.Boolean()))
    op.add_column("platform_license", sa.Column("sync_lease", sa.Uuid()))
    op.add_column("platform_license", sa.Column("sync_pending_seq", sa.Integer()))
    op.add_column("platform_license", sa.Column("sync_error", sa.String(32)))
    op.add_column("platform_license", sa.Column("sync_failures", sa.Integer(), nullable=False, server_default="0"))
    for col in ("sync_next_at", "sync_validated_at", "sync_sent_at"):
        op.add_column("platform_license", sa.Column(col, sa.DateTime(timezone=True)))
    op.execute("UPDATE platform_license SET sync_enabled = false WHERE token IS NOT NULL")


def downgrade() -> None:
    for col in (
        "sync_lease",
        "sync_pending_seq",
        "sync_error",
        "sync_failures",
        "sync_next_at",
        "sync_validated_at",
        "sync_sent_at",
        "sync_enabled",
    ):
        op.drop_column("platform_license", col)
