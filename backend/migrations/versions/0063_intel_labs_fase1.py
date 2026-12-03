"""SEGARK Labs phase 1: automatic sample collection and retrospective correlation (docs/features/intel-sharing.md)

Revision ID: 0063
Revises: 0062
Create Date: 2026-11-28 22:00:00.000000

Contracts C2 and C6 of ``segark-labs`` ``docs/contratos/fase1.md``:

* ``intel_auto_collect``: one row per automatic sample request the exporter queued (``UploadSafestoreFile`` or
  ``UploadFile`` with ``purpose: "sample"``), with the alert, the device, the action and how it ended. The rows of
  the last hour are the per-tenant and per-device quotas; a hash already requested, collected or refused is not
  asked for again;
* ``intel_reputation_cache.watch_until``: a sample's hash is fetched again after its verdict expires until then (a
  late verdict of the Labs reaches the platform even when no agent looks the hash up again);
* ``intel_reputation_cache.retro_pending_at``: the hash became ``known`` and the exporter still has to open the
  retrospective alerts on the devices that saw it before (cleared when done).

Additive only: nothing existing reads the new table or columns, and the downgrade drops them.

Numbering: 0063 was the next free revision on main when this was written; a branch merged meanwhile with another
0063 must be renumbered (``down_revision``) before the merge, never both kept.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_auto_collect",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", sa.Uuid(), sa.ForeignKey("alert.id", ondelete="SET NULL")),
        sa.Column("action_id", sa.Uuid(), sa.ForeignKey("action.id", ondelete="SET NULL")),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("error", sa.String(200)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("state in ('requested','collected','refused','failed')", name="ck_intel_auto_collect_state"),
        sa.CheckConstraint("kind in ('UploadFile','UploadSafestoreFile')", name="ck_intel_auto_collect_kind"),
    )
    op.create_index("ix_intel_auto_collect_tenant_sha", "intel_auto_collect", ["tenant_id", "sha256"])
    op.create_index("ix_intel_auto_collect_tenant_created", "intel_auto_collect", ["tenant_id", "created_at"])
    op.create_index(
        "ix_intel_auto_collect_open",
        "intel_auto_collect",
        ["tenant_id"],
        postgresql_where=sa.text("state = 'requested'"),
    )
    op.add_column("intel_reputation_cache", sa.Column("watch_until", sa.DateTime(timezone=True)))
    op.add_column("intel_reputation_cache", sa.Column("retro_pending_at", sa.DateTime(timezone=True)))
    op.create_index(
        "ix_intel_reputation_cache_retro",
        "intel_reputation_cache",
        ["retro_pending_at"],
        postgresql_where=sa.text("retro_pending_at IS NOT NULL"),
    )
    op.create_index(
        "ix_intel_reputation_cache_watch",
        "intel_reputation_cache",
        ["expires_at"],
        postgresql_where=sa.text("watch_until IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_intel_reputation_cache_watch", table_name="intel_reputation_cache")
    op.drop_index("ix_intel_reputation_cache_retro", table_name="intel_reputation_cache")
    op.drop_column("intel_reputation_cache", "retro_pending_at")
    op.drop_column("intel_reputation_cache", "watch_until")
    op.drop_index("ix_intel_auto_collect_open", table_name="intel_auto_collect")
    op.drop_index("ix_intel_auto_collect_tenant_created", table_name="intel_auto_collect")
    op.drop_index("ix_intel_auto_collect_tenant_sha", table_name="intel_auto_collect")
    op.drop_table("intel_auto_collect")
