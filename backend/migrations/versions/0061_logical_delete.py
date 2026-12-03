"""Logical delete of detections, cases and devices, with restore and purge (docs/features/exclusao.md)

Revision ID: 0061
Revises: 0060
Create Date: 2026-11-26 22:00:00.000000

``alert``, ``investigation_case`` and ``device`` get ``deleted_at`` (NULL = live), ``deleted_by`` (the administrator,
``ON DELETE SET NULL``) and ``delete_reason``. Every read of the API hides a deleted row (``openedr.models``,
``openedr.deletion``); the API's maintenance loop purges rows deleted more than ``deleted_retention_days`` ago. A
partial index per table on ``deleted_at`` (only deleted rows) serves the trash and the purge; the live lists keep their
indexes (deleted rows are few and filtered by the planner).

``ck_device_deleted_retired``: a deleted device is never ``active`` nor ``blocked`` (deleting one revokes it), so the
seat count, the policy compiler and the rollouts, which only look at those states, never see a deleted device.

``deletion_request``: a deletion waiting for a second administrator (the tenant's ``require_second_approval``), at
most one pending per target (``uq_deletion_request_pending``).

Numbering: 0061 was the next free revision on main when this was written; a branch merged meanwhile with another
0061 must be renumbered (``down_revision``) before the merge, never both kept.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("alert", "investigation_case", "device")


def upgrade() -> None:
    for table in TABLES:
        op.add_column(table, sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True))
        op.add_column(
            table,
            sa.Column("deleted_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL"), nullable=True),
        )
        op.add_column(table, sa.Column("delete_reason", sa.Text(), nullable=True))
        op.create_index(
            f"ix_{table}_deleted", table, ["deleted_at"], postgresql_where=sa.text("deleted_at IS NOT NULL")
        )
    op.create_check_constraint(
        "ck_device_deleted_retired", "device", "deleted_at IS NULL OR state NOT IN ('active','blocked')"
    )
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


def downgrade() -> None:
    op.drop_index("ix_deletion_request_tenant", table_name="deletion_request")
    op.drop_index("uq_deletion_request_pending", table_name="deletion_request")
    op.drop_table("deletion_request")
    op.drop_constraint("ck_device_deleted_retired", "device", type_="check")
    for table in TABLES:
        op.drop_index(f"ix_{table}_deleted", table_name=table)
        op.drop_column(table, "delete_reason")
        op.drop_column(table, "deleted_by")
        op.drop_column(table, "deleted_at")
