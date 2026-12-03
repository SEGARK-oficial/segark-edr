"""Investigation cases and their alert/action references."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0048"
down_revision: str | None = "0047"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "investigation_case",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("priority", sa.String(16), nullable=False),
        sa.Column("assignee_id", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.Column("classification", sa.String(32)),
        sa.Column("resolution", sa.Text()),
        sa.CheckConstraint("status in ('open','closed')", name="ck_investigation_case_status"),
        sa.CheckConstraint("priority in ('critical','high','medium','low')", name="ck_investigation_case_priority"),
    )
    op.create_index("ix_investigation_case_queue", "investigation_case", ["tenant_id", "status", "updated_at", "id"])
    op.create_table(
        "investigation_case_event",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("case_id", sa.Uuid(), sa.ForeignKey("investigation_case.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_id", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("actor_name", sa.String(200), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detail", JSONB(), nullable=False),
    )
    op.create_index("ix_investigation_case_event_timeline", "investigation_case_event", ["case_id", "at", "id"])
    for table in ("alert", "action"):
        op.add_column(table, sa.Column("case_id", sa.Uuid()))
        op.create_foreign_key(f"fk_{table}_case", table, "investigation_case", ["case_id"], ["id"], ondelete="SET NULL")
        op.create_index(f"ix_{table}_case_id", table, ["case_id"])
    op.execute("GRANT SELECT, INSERT, UPDATE ON investigation_case TO openedr_app")
    op.execute("GRANT SELECT, INSERT ON investigation_case_event TO openedr_app")
    op.execute("REVOKE UPDATE, DELETE ON investigation_case_event FROM openedr_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE investigation_case_event_id_seq TO openedr_app")


def downgrade() -> None:
    for table in ("action", "alert"):
        op.drop_index(f"ix_{table}_case_id", table_name=table)
        op.drop_constraint(f"fk_{table}_case", table, type_="foreignkey")
        op.drop_column(table, "case_id")
    op.drop_table("investigation_case_event")
    op.drop_table("investigation_case")
