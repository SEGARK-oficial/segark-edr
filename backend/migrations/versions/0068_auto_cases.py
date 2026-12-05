"""Casos automáticos: correlação dos alertas em casos (openedr/auto_cases.py)

Revision ID: 0068
Revises: 0067
Create Date: 2026-12-04 23:50:00.000000

* ``case_correlation``: one row per case the correlation knows (``auto``: the platform opened it; else an analyst's
  case that got a detection linked by hand). ``keys`` (JSONB array, GIN) are the correlation keys of its detections;
  ``devices``, ``alert_count`` and the span ``first_alert_at``/``last_alert_at`` bound the joins.
* ``alert.case_unlinked_at``: an analyst took the detection out of a case; the correlation never links it again.
* ``ix_alert_uncased_recent``: the detections of a device still without a case, newest first (what each ingest
  correlates).

Downgrade: the table, the column and the index are removed (the cases and their links stay).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0068"
down_revision: str | None = "0067"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "case_correlation",
        sa.Column(
            "case_id",
            sa.Uuid(),
            sa.ForeignKey("investigation_case.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("auto", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("keys", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("devices", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("alert_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("first_alert_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_alert_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_case_correlation_keys", "case_correlation", ["keys"], postgresql_using="gin")
    op.create_index("ix_case_correlation_recent", "case_correlation", ["tenant_id", "last_alert_at"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON case_correlation TO openedr_app")
    op.add_column("alert", sa.Column("case_unlinked_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "ix_alert_uncased_recent",
        "alert",
        ["device_id", "created_at"],
        postgresql_where=sa.text("case_id IS NULL AND deleted_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_alert_uncased_recent", table_name="alert")
    op.drop_column("alert", "case_unlinked_at")
    op.drop_table("case_correlation")
