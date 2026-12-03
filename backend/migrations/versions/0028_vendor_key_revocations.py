"""Append-only tenant supplier-key revocations, delivered through signed device policy."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0028"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "vendor_key_revocation",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("tenant_id", sa.UUID(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("created_by", sa.UUID(), sa.ForeignKey("app_user.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_vendor_key_revocation"),
        sa.CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="ck_vendor_key_fingerprint"),
        sa.CheckConstraint("length(reason) BETWEEN 8 AND 512", name="ck_vendor_key_reason"),
    )
    # The application cannot restore trust by editing/deleting a revocation. Operator DB ownership
    # remains necessary for disaster recovery / tenant erasure, just as for the audit trail.
    op.execute("REVOKE UPDATE, DELETE ON vendor_key_revocation FROM openedr_app")


def downgrade() -> None:
    op.drop_table("vendor_key_revocation")
