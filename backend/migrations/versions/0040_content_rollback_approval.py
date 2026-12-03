"""content rollback needs a platform administrator's approval (K3, security review A1)

Revision ID: 0040
Revises: 0039
Create Date: 2026-11-05 12:00:00.000000

``content_rollback_request``: the content job no longer withdraws a pack and suppresses its rules platform-wide by
itself. It pauses the slot's track and opens one request per pack, which a platform administrator confirms
(withdraw + suppress, as before) or dismisses (the track resumes). No data changes.

Downgrade: the table is dropped (pending requests are lost; the old job then acts on its own again).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0040"
down_revision: str | None = "0039"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "content_rollback_request",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("pack_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("slot", sa.String(length=32), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("hosts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("tenants", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("offending", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("decision_reason", sa.String(length=256), nullable=False, server_default=""),
        sa.CheckConstraint("status in ('pending','confirmed','dismissed')", name="ck_content_rollback_request_status"),
        sa.ForeignKeyConstraint(["pack_id"], ["av_content_pack.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["decided_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_content_rollback_request_pack_id", "content_rollback_request", ["pack_id"], unique=True)


def downgrade() -> None:
    op.drop_table("content_rollback_request")
