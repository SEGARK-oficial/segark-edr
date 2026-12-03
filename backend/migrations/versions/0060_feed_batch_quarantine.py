"""Feed batches that fail: attempts per batch and quarantine (Fase 0, defects F2/F3 of 2026-11-26)

Revision ID: 0060
Revises: 0059
Create Date: 2026-11-26 20:00:00.000000

``feed_batch_attempt``: a batch not accepted yet, with the receive time all its attempts use (a clamped row keeps its
key) and the count of failures that are not a storage outage. ``feed_quarantine``: a batch acknowledged with a 2xx
without being completed (its own content fails, or it failed ``feed_poison_max_attempts`` times), with its body for a
replay. Both are written by the gateway (``openedr_app``) and pruned by the API's housekeeping loop.

Numbering: 0060 was the next free revision on main when this was written; a branch merged meanwhile with another
0060 must be renumbered (``down_revision``) before the merge, never both kept.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0060"
down_revision: str | None = "0059"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "feed_batch_attempt",
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("batch_id", sa.BigInteger(), primary_key=True),
        sa.Column("body_sha256", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("first_received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.String(512), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_feed_batch_attempt_last_attempt_at", "feed_batch_attempt", ["last_attempt_at"])
    op.create_table(
        "feed_quarantine",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("batch_id", sa.BigInteger(), nullable=False),
        sa.Column("body_sha256", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(16), nullable=False),
        sa.Column("stage", sa.String(16), nullable=False),
        sa.Column("error", sa.String(512), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("content_encoding", sa.String(16), nullable=True),
        sa.Column("body", sa.LargeBinary(), nullable=False),
        sa.Column("quarantined_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("device_id", "batch_id", "body_sha256", name="uq_feed_quarantine"),
    )
    op.create_index("ix_feed_quarantine_tenant_id", "feed_quarantine", ["tenant_id"])
    op.create_index("ix_feed_quarantine_quarantined_at", "feed_quarantine", ["quarantined_at"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON feed_batch_attempt TO openedr_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON feed_quarantine TO openedr_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE feed_quarantine_id_seq TO openedr_app")


def downgrade() -> None:
    op.drop_table("feed_quarantine")
    op.drop_table("feed_batch_attempt")
