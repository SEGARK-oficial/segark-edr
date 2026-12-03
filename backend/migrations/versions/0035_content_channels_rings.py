"""AV content by origin (K3): kill-switch entries and content rings.

* ``av_suppression``: the AV kill-switch (agent docs/contratos/canais-conteudo-av.md §7), compiled per device into
  the ``av_suppress`` chunk. ``tenant_id`` NULL = every tenant (platform administrator, content auto-rollback).
* ``content_ring_state``: per (release ring, content slot) the highest pack the ring's catalogs offer
  (openedr/content_rings.py). Every ring starts at the newest pack of each slot stored now, so the upgrade
  changes nothing a host receives; only packs imported from now on go ring by ring.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0035"
down_revision: str | None = "0034"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "av_suppression",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("kind", sa.String(length=8), nullable=False),
        sa.Column("value", sa.String(length=160), nullable=False),
        sa.Column("reason", sa.String(length=256), nullable=False, server_default=""),
        sa.Column("source", sa.String(length=16), nullable=False, server_default="manual"),
        sa.Column("pack_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("kind in ('rule','hash')", name="ck_av_suppression_kind"),
        sa.CheckConstraint("source in ('manual','auto_rollback')", name="ck_av_suppression_source"),
        sa.CheckConstraint(
            "(kind = 'hash' AND value ~ '^[0-9a-f]{64}$') OR (kind = 'rule' AND value ~ '^[A-Za-z0-9_.:-]{1,160}$')",
            name="ck_av_suppression_value",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["pack_id"], ["av_content_pack.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["removed_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_av_suppression_tenant_id", "av_suppression", ["tenant_id"])
    op.execute(
        "CREATE UNIQUE INDEX uq_av_suppression_live ON av_suppression "
        "(coalesce(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), kind, value) WHERE removed_at IS NULL"
    )
    op.create_table(
        "content_ring_state",
        sa.Column("ring", sa.String(length=32), nullable=False),
        sa.Column("slot", sa.String(length=32), nullable=False),
        sa.Column("pack_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("pinned", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.ForeignKeyConstraint(["ring"], ["release_ring.name"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["pack_id"], ["av_content_pack.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("ring", "slot"),
    )
    # No regression on upgrade: every ring starts where the single-ring catalog was (the newest pack of each slot).
    op.execute(
        """
        INSERT INTO content_ring_state (ring, slot, pack_id, since, pinned, updated_at)
        SELECT r.name, p.slot, p.id, now(), false, now()
        FROM release_ring r
        CROSS JOIN (
            SELECT DISTINCT ON (slot) id, slot FROM (
                SELECT id, sequence,
                       CASE channel WHEN 'signatures' THEN 'signatures-authored'
                                    WHEN 'hashes' THEN 'hashes-authored' ELSE channel END AS slot
                FROM av_content_pack WHERE withdrawn_at IS NULL
            ) q ORDER BY slot, sequence DESC
        ) p
        """
    )


def downgrade() -> None:
    op.drop_table("content_ring_state")
    op.execute("DROP INDEX IF EXISTS uq_av_suppression_live")
    op.drop_table("av_suppression")
