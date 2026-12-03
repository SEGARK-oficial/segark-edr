"""platform_license: the installation's SEGARK license, pasted in the console (Administração › Licença)

Revision ID: 0041
Revises: 0040
Create Date: 2026-11-05 18:00:00.000000

One row (id 1): the license JWT (EdDSA, issued by the SEGARK billing-plane), its kid/jti/subject, who installed it
and when, and ``over_limit_since`` (the current crossing of the seat limit, so the audit trail gets one event per
crossing). The release importer and the intel exporter read the token when ``deploy/.env`` sets none. No data
changes. Downgrade: the table is dropped (the license must be pasted again, or set in ``deploy/.env``).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0041"
down_revision: str | None = "0040"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "platform_license",
        sa.Column("id", sa.SmallInteger(), nullable=False),
        sa.Column("token", sa.Text(), nullable=True),
        sa.Column("kid", sa.String(64), nullable=True),
        sa.Column("jti", sa.String(128), nullable=True),
        sa.Column("subject", sa.String(255), nullable=True),
        sa.Column("installed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("installed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("over_limit_since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_platform_license_singleton"),
        sa.ForeignKeyConstraint(["installed_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("platform_license")
