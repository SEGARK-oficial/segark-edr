"""Public API v1 for SOAR: service principals, guardrails, rotation and idempotency (docs/features/api-v1.md)

Revision ID: 0067
Revises: 0066
Create Date: 2026-11-30 18:00:00.000000

* ``app_user.is_service``: the **shadow user** of a service account. It has the account's id, its ``max_role`` as
  role, no usable password (login, refresh and MFA refuse it) and stays out of the user list and the assignee
  pickers. Every column that names who did something (``action.requested_by``, notes, the audit actor) keeps
  pointing at a user.
* ``service_account``: ``user_id`` (the shadow user, same id), ``max_role`` (``viewer``|``analyst``|``responder``),
  ``device_group_ids`` (NULL = every device; else response actions only on devices of those groups),
  ``action_cap_per_hour`` (containment and remediation actions per rolling hour), ``last_used_at``/``last_used_ip``,
  ``previous_token_hash``/``previous_expires_at`` (rotation: the old secret keeps working until then).
  Every account that exists gets a ``viewer`` shadow user here (its scopes were read-only).
* ``policy_settings.automation_paused``: the tenant's switch that refuses every write of a service account.
* ``api_idempotency``: the ``Idempotency-Key`` of the v1 response actions, per caller, kept 24 h.

Downgrade: the table, the columns and the shadow users (their actions keep ``requested_by`` = NULL) are removed.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0067"
down_revision: str | None = "0066"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("app_user", sa.Column("is_service", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("service_account", sa.Column("user_id", sa.Uuid(), nullable=True))
    op.add_column("service_account", sa.Column("max_role", sa.String(16), nullable=True))
    op.add_column("service_account", sa.Column("device_group_ids", postgresql.JSONB(), nullable=True))
    op.add_column(
        "service_account",
        sa.Column("action_cap_per_hour", sa.Integer(), nullable=False, server_default=sa.text("20")),
    )
    op.add_column("service_account", sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("service_account", sa.Column("last_used_ip", sa.String(64), nullable=True))
    op.add_column("service_account", sa.Column("previous_token_hash", sa.String(64), nullable=True))
    op.add_column("service_account", sa.Column("previous_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("service_account", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))
    # The accounts made before v1 read alerts or events only: a viewer shadow user each, with the account's id. The
    # password is not an Argon2 hash (openedr/service_principal.SHADOW_PASSWORD): verify_password always fails.
    op.execute(
        """
        INSERT INTO app_user (id, tenant_id, username, role, is_platform_admin, password_hash, must_change_password,
                              disabled, failed_logins, created_at, updated_at, mfa_recovery, is_service)
        SELECT sa.id, sa.tenant_id, 'svc-' || t.slug || '-' || left(replace(sa.id::text, '-', ''), 12), 'viewer',
               false, '!service-account', false, false, 0, sa.created_at, now(), '[]'::jsonb, true
          FROM service_account sa JOIN tenant t ON t.id = sa.tenant_id
        """
    )
    op.execute("UPDATE service_account SET user_id = id, max_role = 'viewer'")
    op.alter_column("service_account", "user_id", nullable=False)
    op.alter_column("service_account", "max_role", nullable=False)
    op.create_foreign_key("fk_service_account_user", "service_account", "app_user", ["user_id"], ["id"])
    op.create_unique_constraint("uq_service_account_user", "service_account", ["user_id"])
    op.create_unique_constraint("uq_service_account_previous_token", "service_account", ["previous_token_hash"])
    op.create_check_constraint(
        "ck_service_account_max_role", "service_account", "max_role in ('viewer','analyst','responder')"
    )
    op.create_check_constraint(
        "ck_service_account_action_cap", "service_account", "action_cap_per_hour BETWEEN 0 AND 1000"
    )
    op.add_column(
        "policy_settings",
        sa.Column("automation_paused", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.create_table(
        "api_idempotency",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False),
        sa.Column("key", sa.String(128), nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("action_id", sa.Uuid(), sa.ForeignKey("action.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("user_id", "key", name="uq_api_idempotency_user_key"),
    )
    op.create_index("ix_api_idempotency_created", "api_idempotency", ["created_at"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON api_idempotency TO openedr_app")


def downgrade() -> None:
    op.drop_table("api_idempotency")
    op.drop_column("policy_settings", "automation_paused")
    op.drop_constraint("ck_service_account_action_cap", "service_account", type_="check")
    op.drop_constraint("ck_service_account_max_role", "service_account", type_="check")
    op.drop_constraint("uq_service_account_previous_token", "service_account", type_="unique")
    op.drop_constraint("uq_service_account_user", "service_account", type_="unique")
    op.drop_constraint("fk_service_account_user", "service_account", type_="foreignkey")
    op.execute("UPDATE action SET requested_by = NULL WHERE requested_by IN (SELECT user_id FROM service_account)")
    for column in (
        "updated_at",
        "previous_expires_at",
        "previous_token_hash",
        "last_used_ip",
        "last_used_at",
        "action_cap_per_hour",
        "device_group_ids",
        "max_role",
        "user_id",
    ):
        op.drop_column("service_account", column)
    op.execute("DELETE FROM app_user WHERE is_service")
    op.drop_column("app_user", "is_service")
