"""Hunting with SQL on the data lake (``openedr.hunt``, docs/features/hunting-sql.md)

Revision ID: 0066
Revises: 0065
Create Date: 2026-12-01 12:00:00.000000

* ``hunt_run``: one asynchronous data lake hunt: the SQL as written (and its sha256), the window, the variables
  applied, the status (``running`` | ``done`` | ``error`` | ``cancelled``), the ClickHouse ``query_id`` (progress and
  ``KILL QUERY`` from any API worker) and, for 24 h (``expires_at``), the result rows (≤ 10 000, ≤ 8 MiB). The record
  itself, without rows, is kept 30 days ("Executadas recentemente").
* ``saved_query`` becomes the tenant's space for both kinds of query: ``source`` (``live`` = Live Discover on the
  endpoints, ``datalake`` = hunt), ``os`` (live: the platforms), ``default_range`` (datalake: ``24h``…) and
  ``visibility`` (``private`` = the owner, ``created_by``, only; ``tenant`` = everyone). Every query saved so far is a
  Live Discover query shared with the tenant: ``source = 'live'``, ``visibility = 'tenant'``. Names are unique per
  owner (they were per tenant): a 409 must not reveal the title of someone else's private query.
* ``hunt_run.ref_matches`` (the SQL run is not the referenced query's) and ``result_bytes`` (the tenant's daily quota
  of stored rows).

Downgrade: drops ``hunt_run``, the data lake queries and the new columns.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("saved_query", sa.Column("source", sa.String(16), nullable=False, server_default="live"))
    op.add_column("saved_query", sa.Column("os", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("saved_query", sa.Column("default_range", sa.String(16)))
    op.add_column("saved_query", sa.Column("visibility", sa.String(16), nullable=False, server_default="tenant"))
    op.create_check_constraint("ck_saved_query_source", "saved_query", "source in ('live','datalake')")
    op.create_check_constraint("ck_saved_query_visibility", "saved_query", "visibility in ('private','tenant')")
    # One name per owner: a name taken by someone else's private query must not be revealed by a 409.
    op.drop_constraint("uq_saved_query_tenant_name", "saved_query", type_="unique")
    op.create_unique_constraint("uq_saved_query_owner_name", "saved_query", ["tenant_id", "created_by", "name"])
    op.create_table(
        "hunt_run",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("query_ref", sa.String(160)),
        sa.Column("ref_matches", sa.Boolean()),
        sa.Column("sql", sa.Text(), nullable=False),
        sa.Column("sql_sha256", sa.String(64), nullable=False),
        sa.Column("variables", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("views", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("window_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_to", sa.DateTime(timezone=True), nullable=False),
        sa.Column("row_limit", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("query_id", sa.String(80), nullable=False),
        sa.Column("columns", JSONB()),
        sa.Column("result", JSONB()),
        sa.Column("row_count", sa.Integer()),
        sa.Column("result_bytes", sa.BigInteger()),
        sa.Column("truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("expired", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("time_column", sa.String(256)),
        sa.Column("progress", JSONB()),
        sa.Column("error", JSONB()),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status in ('running','done','error','cancelled')", name="ck_hunt_run_status"),
    )
    op.create_index("ix_hunt_run_tenant_id", "hunt_run", ["tenant_id"])
    op.create_index("ix_hunt_run_user_status", "hunt_run", ["tenant_id", "created_by", "status"])
    op.create_index("ix_hunt_run_expires", "hunt_run", ["expires_at"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON hunt_run TO openedr_app")


def downgrade() -> None:
    op.drop_index("ix_hunt_run_expires", table_name="hunt_run")
    op.drop_index("ix_hunt_run_user_status", table_name="hunt_run")
    op.drop_index("ix_hunt_run_tenant_id", table_name="hunt_run")
    op.drop_table("hunt_run")
    op.execute("DELETE FROM saved_query WHERE source = 'datalake'")
    # Back to one name per tenant: same-named queries of different owners get a suffix first.
    op.execute(
        "UPDATE saved_query q SET name = left(q.name, 115) || ' (' || left(q.id::text, 8) || ')' "
        "WHERE EXISTS (SELECT 1 FROM saved_query o WHERE o.tenant_id = q.tenant_id AND o.name = q.name "
        "AND o.id < q.id)"
    )
    op.drop_constraint("uq_saved_query_owner_name", "saved_query", type_="unique")
    op.create_unique_constraint("uq_saved_query_tenant_name", "saved_query", ["tenant_id", "name"])
    op.drop_constraint("ck_saved_query_visibility", "saved_query", type_="check")
    op.drop_constraint("ck_saved_query_source", "saved_query", type_="check")
    op.drop_column("saved_query", "visibility")
    op.drop_column("saved_query", "default_range")
    op.drop_column("saved_query", "os")
    op.drop_column("saved_query", "source")
