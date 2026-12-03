"""Private, expiring file staging for signed DownloadFile response actions."""

import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "staged_file",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", sa.UUID(), sa.ForeignKey("device.id", ondelete="SET NULL")),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("action_id", sa.UUID(), sa.ForeignKey("action.id", ondelete="SET NULL"), unique=True),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("state in ('receiving','stored','claimed','failed','expired')", name="ck_staged_file_state"),
        sa.CheckConstraint("size_bytes >= 0 AND size_bytes <= 67108864", name="ck_staged_file_size"),
    )
    op.create_index("ix_staged_file_expiry", "staged_file", ["expires_at"])


def downgrade() -> None:
    op.drop_table("staged_file")
