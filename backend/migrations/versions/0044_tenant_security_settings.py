"""tenant_setting: tenant security settings with secure defaults (console Configurações › Segurança)

Revision ID: 0044
Revises: 0041
Create Date: 2026-11-06 12:00:00.000000

A row in ``tenant_setting`` is a value an administrator chose explicitly; without a row the tenant follows the
default in code (openedr/tenant_settings.py): session inactivity 30 min, session maximum 8 h, enrollment tokens at
most 90 days, MFA for every user.

MFA keeps its enforced value in ``tenant.mfa_min_role``. Its old default was ``admin``. This migration:

1. records as explicit (a ``tenant_setting`` row) the MFA policy of every tenant whose administrators chose one:
   a ``tenant.mfa_policy`` event in the audit chain, or a value other than the old default;
2. moves every other tenant (``admin``, never chosen) to the new default ``viewer`` (every user enrolls a second
   factor at the next login: the console walks them through it);
3. makes ``viewer`` the column default for new tenants.

An explicit choice is never changed. Downgrade: the tenants this migration moved (``viewer`` and no explicit
row) go back to ``admin``, the column default goes back to ``admin`` and the table is dropped.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0044"
# Merge order: OpenEDR #53 (0042, policy groups) -> #52 (0043, sensor silenced) -> this one. Once those are on
# main, rebase and set this to "0043" (alembic must keep a single head); "0041" keeps this branch standalone.
down_revision: str | None = "0043"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tenant_setting",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("value", postgresql.JSONB(), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("tenant_id", "key"),
    )
    # 1. Explicit MFA choices: audited by POST /api/tenants/{id}/mfa-policy, or a value the default never had.
    op.execute(
        """
        INSERT INTO tenant_setting (tenant_id, key, value, updated_by, updated_at)
        SELECT t.id, 'mfa_min_role', to_jsonb(t.mfa_min_role), NULL, now()
          FROM tenant t
         WHERE t.mfa_min_role IS DISTINCT FROM 'admin'
            OR EXISTS (SELECT 1 FROM audit_event a WHERE a.tenant_id = t.id AND a.action = 'tenant.mfa_policy')
        """
    )
    # 2. Never chosen: the new, stricter default.
    op.execute(
        """
        UPDATE tenant t SET mfa_min_role = 'viewer'
         WHERE t.mfa_min_role = 'admin'
           AND NOT EXISTS (SELECT 1 FROM tenant_setting s WHERE s.tenant_id = t.id AND s.key = 'mfa_min_role')
        """
    )
    # 3. New tenants.
    op.alter_column("tenant", "mfa_min_role", server_default="viewer")


def downgrade() -> None:
    op.execute(
        """
        UPDATE tenant t SET mfa_min_role = 'admin'
         WHERE t.mfa_min_role = 'viewer'
           AND NOT EXISTS (SELECT 1 FROM tenant_setting s WHERE s.tenant_id = t.id AND s.key = 'mfa_min_role')
        """
    )
    op.alter_column("tenant", "mfa_min_role", server_default="admin")
    op.drop_table("tenant_setting")
