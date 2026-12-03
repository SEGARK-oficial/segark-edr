"""licensing phase 2: installation identity, maintenance credential, usage reports, rollout defaults

Revision ID: 0047
Revises: 0046
Create Date: 2026-11-11 21:00:00.000000

Additive (docs/licensing-contract-v2.md, docs/features/license-seats.md). ``platform_license`` gets:

* the installation identity (contract §3): ``install_id``, ``install_pubkey`` and ``install_key_sealed`` (the private
  half, AES-256-GCM; never returned or logged). All NULL until the platform generates them (first use of the console
  page, request or CLI), once;
* ``trusted_keys``: public keys a verified bundle ADDED to the keyring (contract §5);
* the maintenance credential (contract §4): ``maintenance_*``;
* the usage report cursor (contract §6): ``usage_seq``, ``usage_last_end``, ``usage_refusals_mark``.

New tables ``license_revision`` (highest ``rev`` imported per customer and installation, for ``stale_revision``) and
``usage_report`` (the signed reports generated here). ``agent_release_sync`` gets ``content_updated_at`` and
``failures_since_ok`` (content age and sync failures in the console).

Rollout defaults (backfill, touches no device, session, policy or history row):

* installations WITHOUT a legacy cohort (``seat_cohort = 'new'``) enforce the cap from now on: ``seat_mode`` default
  becomes ``enforce`` and the existing ``new`` row is switched;
* the ``legacy`` cohort stays in ``observe`` and gets ``seat_enforce_from`` = migration time + 30 days, unless an
  administrator already scheduled a date. The console shows the date and a postpone action (audited).

Verification (before = after)::

    SELECT state, count(*) FROM device GROUP BY state;
    SELECT seat_cohort, seat_mode, seat_enforce_from FROM platform_license;

Downgrade drops what this adds and restores the ``observe`` default (the 0046 code ignores the new columns, so versions
can coexist); schedules and modes already written stay as they are.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0047"
down_revision: str | None = "0046"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_COLUMNS = (
    ("install_id", sa.Uuid()),
    ("install_pubkey", sa.String(64)),
    ("install_key_sealed", sa.LargeBinary()),
    ("install_created_at", sa.DateTime(timezone=True)),
    ("maintenance_token", sa.Text()),
    ("maintenance_kid", sa.String(64)),
    ("maintenance_jti", sa.String(128)),
    ("maintenance_expires_at", sa.DateTime(timezone=True)),
    ("maintenance_published_until", sa.DateTime(timezone=True)),
    ("maintenance_installed_at", sa.DateTime(timezone=True)),
    ("usage_last_end", sa.DateTime(timezone=True)),
)


def upgrade() -> None:
    for name, type_ in NEW_COLUMNS:
        op.add_column("platform_license", sa.Column(name, type_, nullable=True))
    op.add_column(
        "platform_license",
        sa.Column("trusted_keys", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )
    op.add_column("platform_license", sa.Column("usage_seq", sa.Integer(), nullable=False, server_default="0"))
    op.add_column(
        "platform_license", sa.Column("usage_refusals_mark", sa.BigInteger(), nullable=False, server_default="0")
    )
    op.add_column("agent_release_sync", sa.Column("content_updated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "agent_release_sync", sa.Column("failures_since_ok", sa.Integer(), nullable=False, server_default="0")
    )
    op.create_table(
        "license_revision",
        sa.Column("sub", sa.String(255), nullable=False),
        sa.Column("inst", sa.String(36), nullable=False, server_default=""),
        sa.Column("rev", sa.Integer(), nullable=False),
        sa.Column("jti", sa.String(128), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint("sub", "inst"),
    )
    op.create_table(
        "usage_report",
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("document", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL"), nullable=True),
        sa.PrimaryKeyConstraint("seq"),
    )
    # Rollout: new installations enforce; the legacy cohort gets its 30-day observation window.
    op.alter_column("platform_license", "seat_mode", server_default="enforce")
    op.execute(
        "UPDATE platform_license SET seat_mode = 'enforce' WHERE seat_cohort = 'new' AND seat_enforce_from IS NULL"
    )
    op.execute(
        """
        UPDATE platform_license SET seat_enforce_from = now() + interval '30 days'
        WHERE seat_cohort = 'legacy' AND seat_mode = 'observe' AND seat_enforce_from IS NULL
        """
    )


def downgrade() -> None:
    op.alter_column("platform_license", "seat_mode", server_default="observe")
    op.drop_table("usage_report")
    op.drop_table("license_revision")
    op.drop_column("agent_release_sync", "failures_since_ok")
    op.drop_column("agent_release_sync", "content_updated_at")
    for name in ("usage_refusals_mark", "usage_seq", "trusted_keys"):
        op.drop_column("platform_license", name)
    for name, _ in reversed(NEW_COLUMNS):
        op.drop_column("platform_license", name)
