"""Deletion: no second administrator, a deleted detection leaves its case (docs/features/exclusao.md)

Revision ID: 0062
Revises: 0061
Create Date: 2026-11-27 12:00:00.000000

The product owner's decisions on the logical delete of 0061:

* a deletion never waits for a second administrator: ``deletion_request`` goes away (a request still pending when
  this runs is dropped: nothing was deleted by it, and the administrator can delete the item again);
* a deleted detection leaves its case: ``alert.left_case_id`` keeps the case it left (also when its case is
  deleted), so a restore links it back while it is still free; ``ON DELETE SET NULL`` when that case is purged;
* a case whose last detection is deleted is deleted with it: ``investigation_case.deleted_with_last_detection``
  says so, and restoring that detection restores the case.

A detection deleted under 0061 kept ``case_id``: it is moved to ``left_case_id`` here, so every deleted detection
follows the same rule.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("ix_deletion_request_tenant", table_name="deletion_request")
    op.drop_index("uq_deletion_request_pending", table_name="deletion_request")
    op.drop_table("deletion_request")
    op.add_column(
        "alert",
        sa.Column(
            "left_case_id",
            sa.Uuid(),
            sa.ForeignKey("investigation_case.id", ondelete="SET NULL", name="fk_alert_left_case_id"),
            nullable=True,
        ),
    )
    op.create_index(
        "ix_alert_left_case", "alert", ["left_case_id"], postgresql_where=sa.text("left_case_id IS NOT NULL")
    )
    op.add_column(
        "investigation_case",
        sa.Column("deleted_with_last_detection", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.execute(
        "UPDATE alert SET left_case_id = case_id, case_id = NULL WHERE deleted_at IS NOT NULL AND case_id IS NOT NULL"
    )


def downgrade() -> None:
    op.execute("UPDATE alert SET case_id = left_case_id WHERE deleted_at IS NOT NULL AND left_case_id IS NOT NULL")
    op.drop_column("investigation_case", "deleted_with_last_detection")
    op.drop_index("ix_alert_left_case", table_name="alert")
    op.drop_column("alert", "left_case_id")
    op.create_table(
        "deletion_request",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(300), nullable=False, server_default=""),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("requested_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL"), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("decided_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL"), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.CheckConstraint("kind in ('alert','case','device')", name="ck_deletion_request_kind"),
        sa.CheckConstraint("state in ('pending','approved','rejected','cancelled')", name="ck_deletion_request_state"),
        sa.CheckConstraint("length(reason) BETWEEN 4 AND 500", name="ck_deletion_request_reason"),
    )
    op.create_index(
        "uq_deletion_request_pending",
        "deletion_request",
        ["kind", "target_id"],
        unique=True,
        postgresql_where=sa.text("state = 'pending'"),
    )
    op.create_index("ix_deletion_request_tenant", "deletion_request", ["tenant_id", "state", "requested_at"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON deletion_request TO openedr_app")
