"""agent release channels, per-arch selection and the release importer state

Revision ID: 0014
Revises: 0013
Create Date: 2026-10-22 18:00:00.000000

* ``agent_release`` gains its channel (stable|beta), where it came from (upload|github|index, with a
  reference: repository and tag, or URL), the vendor's signed publication date and its promotion.
  Releases uploaded before this revision were active candidates already: they become stable, promoted
  at their upload time.
* ``agent_release_selection``: per architecture, which release install scripts use (channel, mode
  latest | n_minus_1 | pinned, the pinned release, and whether new imports are promoted automatically).
* ``agent_release_sync``: one row. The importer service (``python -m openedr.release_sync``) takes a lease
  on it so a single instance runs, and records each run's outcome; the console asks for a run by setting
  ``requested_at``. It never stores the source token.

Self-contained (only depends on 0013's ``agent_release``): the integration lead may re-chain it.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("agent_release", sa.Column("channel", sa.String(length=16), server_default="stable", nullable=False))
    op.add_column("agent_release", sa.Column("source", sa.String(length=16), server_default="upload", nullable=False))
    op.add_column("agent_release", sa.Column("source_ref", sa.String(length=512), nullable=True))
    op.add_column("agent_release", sa.Column("published_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("agent_release", sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("agent_release", sa.Column("promoted_by", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_agent_release_promoted_by", "agent_release", "app_user", ["promoted_by"], ["id"], ondelete="SET NULL"
    )
    op.create_check_constraint("ck_agent_release_channel", "agent_release", "channel in ('stable','beta')")
    op.create_check_constraint("ck_agent_release_source", "agent_release", "source in ('upload','github','index')")
    op.execute("UPDATE agent_release SET promoted_at = uploaded_at, promoted_by = uploaded_by")
    op.create_index("ix_agent_release_arch_channel", "agent_release", ["arch", "channel"], unique=False)

    op.create_table(
        "agent_release_selection",
        sa.Column("arch", sa.String(length=16), nullable=False),
        sa.Column("channel", sa.String(length=16), server_default="stable", nullable=False),
        sa.Column("mode", sa.String(length=16), server_default="latest", nullable=False),
        sa.Column("release_id", sa.UUID(), nullable=True),
        sa.Column("auto_promote", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("arch in ('x86_64','aarch64')", name="ck_agent_release_selection_arch"),
        sa.CheckConstraint("channel in ('stable','beta')", name="ck_agent_release_selection_channel"),
        sa.CheckConstraint("mode in ('latest','n_minus_1','pinned')", name="ck_agent_release_selection_mode"),
        sa.ForeignKeyConstraint(["release_id"], ["agent_release.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("arch"),
    )

    op.create_table(
        "agent_release_sync",
        sa.Column("id", sa.SmallInteger(), server_default="1", nullable=False),
        sa.Column("lease_owner", sa.String(length=128), nullable=True),
        sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source", sa.String(length=16), nullable=True),
        sa.Column("source_name", sa.String(length=256), nullable=True),
        sa.Column("interval_s", sa.Integer(), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_by", sa.UUID(), nullable=True),
        sa.Column("last_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_outcome", sa.String(length=16), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("last_counts", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("last_rejections", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("rejected", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.CheckConstraint("id = 1", name="ck_agent_release_sync_singleton"),
        sa.ForeignKeyConstraint(["requested_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.execute("INSERT INTO agent_release_sync (id) VALUES (1)")


def downgrade() -> None:
    op.drop_table("agent_release_sync")
    op.drop_table("agent_release_selection")
    op.drop_index("ix_agent_release_arch_channel", table_name="agent_release")
    op.drop_constraint("ck_agent_release_source", "agent_release", type_="check")
    op.drop_constraint("ck_agent_release_channel", "agent_release", type_="check")
    op.drop_constraint("fk_agent_release_promoted_by", "agent_release", type_="foreignkey")
    for column in ("promoted_by", "promoted_at", "published_at", "source_ref", "source", "channel"):
        op.drop_column("agent_release", column)
