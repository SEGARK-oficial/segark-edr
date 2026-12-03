"""Case evidence and tenant-scoped read-only service credentials."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0049"
down_revision: str | None = "0048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "case_attachment",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("case_id", sa.Uuid(), sa.ForeignKey("investigation_case.id", ondelete="CASCADE"), nullable=False),
        sa.Column(
            "note_id",
            sa.BigInteger(),
            sa.ForeignKey("investigation_case_event.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("filename", sa.String(160), nullable=False),
        sa.Column("media_type", sa.String(32), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_case_attachment_case_id", "case_attachment", ["case_id"])
    op.create_index(
        "ix_case_event_notes", "investigation_case_event", ["case_id", "id"], postgresql_where=sa.text("kind = 'note'")
    )
    op.create_table(
        "service_account",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("scopes", JSONB(), nullable=False),
        sa.Column("feeds", JSONB(), nullable=False),
        sa.Column("ip_allowlist", JSONB(), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_service_account_tenant_created", "service_account", ["tenant_id", "created_at"])
    op.create_index("ix_alert_tenant_updated", "alert", ["tenant_id", "updated_at", "id"])
    op.create_table(
        "ssh_auth_failure",
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("source_ip", sa.String(45), primary_key=True),
        sa.Column("bucket", sa.DateTime(timezone=True), primary_key=True),
        sa.Column("fingerprint", sa.String(64), primary_key=True),
    )
    op.create_index("ix_ssh_auth_failure_bucket", "ssh_auth_failure", ["bucket"])
    op.execute("GRANT SELECT, INSERT, DELETE ON ssh_auth_failure TO openedr_app")
    op.execute("GRANT SELECT, INSERT ON case_attachment TO openedr_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON service_account TO openedr_app")
    op.execute("REVOKE UPDATE, DELETE ON case_attachment FROM openedr_app")
    op.execute("REVOKE DELETE ON service_account FROM openedr_app")


def downgrade() -> None:
    op.drop_table("ssh_auth_failure")
    op.drop_index("ix_alert_tenant_updated", table_name="alert")
    op.drop_table("service_account")
    op.drop_index("ix_case_event_notes", table_name="investigation_case_event")
    op.drop_table("case_attachment")
