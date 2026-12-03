"""Saved data lake searches (``openedr.saved_searches``, docs/features/busca-no-data-lake.md)

Revision ID: 0058
Revises: 0057
Create Date: 2026-11-22 21:00:00.000000

The historical search (ClickHouse) had no memory: every hunt was rebuilt by hand or kept as a link. ``saved_search``
holds one search of one analyst: its name, description and tags, who may see it (``private`` = the owner only,
``tenant`` = everyone in the organisation) and its ``definition``, the same shape as the console's search builder
(feed, filters, relative or absolute window, columns) or an indicator lookup, validated by the API against the rules
of ``openedr.search`` before it is stored. ``last_run_at``/``run_count`` say whether it is still used.

Numbering: 0058 was the next free revision on main when this was written; a branch merged meanwhile with another
0058 must be renumbered (``down_revision``) before the merge, never both kept.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0058"
down_revision: str | None = "0057"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "saved_search",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("owner_id", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.String(1000)),
        sa.Column("visibility", sa.String(16), nullable=False, server_default="private"),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("definition", JSONB(), nullable=False),
        sa.Column("tags", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("last_run_at", sa.DateTime(timezone=True)),
        sa.Column("run_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.CheckConstraint("visibility in ('private','tenant')", name="ck_saved_search_visibility"),
        sa.CheckConstraint("kind in ('events','ioc')", name="ck_saved_search_kind"),
        sa.CheckConstraint("jsonb_typeof(definition) = 'object'", name="ck_saved_search_definition_object"),
        sa.CheckConstraint("jsonb_typeof(tags) = 'array'", name="ck_saved_search_tags_array"),
        sa.CheckConstraint("length(btrim(name)) >= 3", name="ck_saved_search_name"),
    )
    # The two lists of the console: "mine" (owner) and "the organisation's" (tenant + visibility), newest first.
    op.create_index("ix_saved_search_owner", "saved_search", ["owner_id", "updated_at"])
    op.create_index("ix_saved_search_tenant", "saved_search", ["tenant_id", "visibility", "updated_at"])
    # One name per owner, whatever the case: "Conexões C2" and "conexões c2" are the same search to a person.
    op.create_index("uq_saved_search_owner_name", "saved_search", ["owner_id", sa.text("lower(name)")], unique=True)
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON saved_search TO openedr_app")


def downgrade() -> None:
    op.drop_index("uq_saved_search_owner_name", table_name="saved_search")
    op.drop_index("ix_saved_search_tenant", table_name="saved_search")
    op.drop_index("ix_saved_search_owner", table_name="saved_search")
    op.drop_table("saved_search")
