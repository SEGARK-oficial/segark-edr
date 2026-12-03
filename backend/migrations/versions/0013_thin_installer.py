"""thin installer: agent releases and single-use install grants

Revision ID: 0013
Revises: 0012
Create Date: 2026-10-22 08:00:00.000000

The lead re-chains the platform UX migrations (0012-0016) at merge time; each one only depends on
the contract tables of 0011.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_release",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("arch", sa.String(length=16), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("installer_sha256", sa.String(length=64), nullable=False),
        sa.Column("release_key", sa.String(length=64), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("contents", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("uploaded_by", sa.UUID(), nullable=True),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("withdrawn_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("withdrawn_by", sa.UUID(), nullable=True),
        sa.CheckConstraint("arch in ('x86_64','aarch64')", name="ck_agent_release_arch"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["withdrawn_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("sha256"),
        sa.UniqueConstraint("version", "arch", name="uq_agent_release_version_arch"),
    )
    op.create_index(op.f("ix_agent_release_uploaded_at"), "agent_release", ["uploaded_at"], unique=False)
    op.create_table(
        "install_grant",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("link_id", sa.UUID(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("device_id", sa.UUID(), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["link_id"], ["install_link.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index(op.f("ix_install_grant_link_id"), "install_grant", ["link_id"], unique=False)
    op.create_index(op.f("ix_install_grant_tenant_id"), "install_grant", ["tenant_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_install_grant_tenant_id"), table_name="install_grant")
    op.drop_index(op.f("ix_install_grant_link_id"), table_name="install_grant")
    op.drop_table("install_grant")
    op.drop_index(op.f("ix_agent_release_uploaded_at"), table_name="agent_release")
    op.drop_table("agent_release")
