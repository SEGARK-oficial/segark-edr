"""Intelligence sharing with SEGARK (contract K7, docs/features/intel-sharing.md).

* ``intel_sharing``: the tenant's consent (level 0..3, terms version, who accepted and when, revocation) and
  the exporter's state (cursor, last export, erasure at the intel);
* ``intel_export``: the signed batches (the id is the ``batch_id``; a retry resends the same bytes);
* ``intel_submission``: level 3, "send for analysis" from an alert;
* ``intel_reputation_cache``: global verdicts the exporter fetched (the agent lookup only reads them).

New tables only: nothing existing changes, and a tenant without a row is level 0 (nothing is sent).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0037"
down_revision: str | None = "0036"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_sharing",
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("level", sa.SmallInteger(), nullable=False),
        sa.Column("terms_version", sa.String(length=32), nullable=True),
        sa.Column("accepted_by", sa.UUID(), nullable=True),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.UUID(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("export_cursor", sa.DateTime(timezone=True), nullable=True),
        sa.Column("declared_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_export_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_export_error", sa.String(length=500), nullable=True),
        sa.Column("erasure_state", sa.String(length=16), nullable=False),
        sa.Column("erasure_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("erasure_done_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("erasure_error", sa.String(length=500), nullable=True),
        sa.CheckConstraint("level between 0 and 3", name="ck_intel_sharing_level"),
        sa.CheckConstraint("erasure_state in ('none','pending','done','failed')", name="ck_intel_sharing_erasure"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.ForeignKeyConstraint(["accepted_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["revoked_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("tenant_id"),
    )
    op.create_table(
        "intel_export",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=True),
        sa.Column("level", sa.SmallInteger(), nullable=False),
        sa.Column("records", sa.Integer(), nullable=False),
        sa.Column("sample_sha256", sa.String(length=64), nullable=True),
        sa.Column("file_transfer_id", sa.UUID(), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("signature", sa.String(length=128), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.CheckConstraint("kind in ('metadata','sample')", name="ck_intel_export_kind"),
        sa.CheckConstraint("state in ('pending','sent','failed','discarded')", name="ck_intel_export_state"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.ForeignKeyConstraint(["file_transfer_id"], ["file_transfer.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_intel_export_tenant_state", "intel_export", ["tenant_id", "state", "created_at"])
    op.create_index(
        "uq_intel_export_sample",
        "intel_export",
        ["tenant_id", "sample_sha256"],
        unique=True,
        postgresql_where=sa.text("kind = 'sample' AND state <> 'discarded'"),
    )
    op.create_table(
        "intel_submission",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("alert_id", sa.UUID(), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("file_transfer_id", sa.UUID(), nullable=True),
        sa.Column("requested_by", sa.UUID(), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("export_id", sa.UUID(), nullable=True),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.CheckConstraint("state in ('queued','sent','failed','discarded')", name="ck_intel_submission_state"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.ForeignKeyConstraint(["alert_id"], ["alert.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["file_transfer_id"], ["file_transfer.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["requested_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["export_id"], ["intel_export.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "sha256", name="uq_intel_submission_sha"),
    )
    op.create_table(
        "intel_reputation_cache",
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=True),
        sa.Column("category", sa.String(length=16), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.CheckConstraint("state in ('pending','ok','error')", name="ck_intel_reputation_cache_state"),
        sa.PrimaryKeyConstraint("sha256"),
    )
    op.create_index(
        "ix_intel_reputation_cache_pending",
        "intel_reputation_cache",
        ["requested_at"],
        postgresql_where=sa.text("state <> 'ok'"),
    )


def downgrade() -> None:
    op.drop_index("ix_intel_reputation_cache_pending", table_name="intel_reputation_cache")
    op.drop_table("intel_reputation_cache")
    op.drop_table("intel_submission")
    op.drop_index("uq_intel_export_sample", table_name="intel_export")
    op.drop_index("ix_intel_export_tenant_state", table_name="intel_export")
    op.drop_table("intel_export")
    op.drop_table("intel_sharing")
