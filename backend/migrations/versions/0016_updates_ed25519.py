"""automatic updates with Ed25519 in two layers: per-arch catalogs, AV content packs, device update status

Revision ID: 0016
Revises: 0015
Create Date: 2026-10-22 22:00:00.000000

docs/features/updates.md (agent contract §8):

* ``update_catalog.scope``: ``sdd3`` (the existing administrators' catalog, /sus/catalog.json) or
  ``agent:<arch>`` (built by the platform from the release selection and the AV content packs,
  /sus/agent/<arch>/catalog.json). Existing rows are ``sdd3``. One active row per agent scope (unique
  partial index); the SDD3 catalog keeps its publish-time rule. The signer reads the table as before
  (no new grant: it signs every active row and never reads ``scope``).
* ``av_content_pack``: vendor ``.savc`` packs imported from signed ``release.json`` assets.
* ``device_update_status``: the ``<update>`` element of each device's computerStatus (agent contract §8.6).
* ``platform_key_ack``: the administrators' confirmations that the signer keys are backed up offline.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("update_catalog", sa.Column("scope", sa.String(length=32), server_default="sdd3", nullable=False))
    op.create_check_constraint(
        "ck_update_catalog_scope", "update_catalog", "scope in ('sdd3','agent:x86_64','agent:aarch64')"
    )
    op.create_index(
        "uq_update_catalog_active_agent_scope",
        "update_catalog",
        ["scope"],
        unique=True,
        postgresql_where=sa.text("active AND scope <> 'sdd3'"),
    )

    op.create_table(
        "av_content_pack",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("channel", sa.String(length=32), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("min_engine", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("release_version", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("source_ref", sa.String(length=512), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("withdrawn_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("sequence > 0", name="ck_av_content_pack_sequence"),
        sa.CheckConstraint("min_engine >= 0", name="ck_av_content_pack_min_engine"),
        sa.CheckConstraint("size > 0", name="ck_av_content_pack_size"),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_av_content_pack_sha256"),
        sa.CheckConstraint("source in ('github','index')", name="ck_av_content_pack_source"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("channel", "sequence", name="uq_av_content_pack_channel_sequence"),
        sa.UniqueConstraint("sha256"),
    )

    op.create_table(
        "device_update_status",
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("installed_version", sa.String(length=64), nullable=True),
        sa.Column("pending_version", sa.String(length=64), nullable=True),
        sa.Column("content_sequence", sa.BigInteger(), nullable=True),
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("last_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_result", sa.String(length=64), nullable=True),
        sa.Column("last_error", sa.String(length=64), nullable=True),
        sa.Column("last_error_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reported_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.PrimaryKeyConstraint("device_id"),
    )
    op.create_index(op.f("ix_device_update_status_tenant_id"), "device_update_status", ["tenant_id"], unique=False)
    op.create_index(
        op.f("ix_device_update_status_installed_version"), "device_update_status", ["installed_version"], unique=False
    )

    op.create_table(
        "platform_key_ack",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("key_set", sa.String(length=64), nullable=False),
        sa.Column("keys", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("acknowledged_by", sa.UUID(), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["acknowledged_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_platform_key_ack_key_set"), "platform_key_ack", ["key_set"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_platform_key_ack_key_set"), table_name="platform_key_ack")
    op.drop_table("platform_key_ack")
    op.drop_index(op.f("ix_device_update_status_installed_version"), table_name="device_update_status")
    op.drop_index(op.f("ix_device_update_status_tenant_id"), table_name="device_update_status")
    op.drop_table("device_update_status")
    op.drop_table("av_content_pack")
    op.drop_index("uq_update_catalog_active_agent_scope", table_name="update_catalog")
    op.execute("DELETE FROM update_catalog WHERE scope <> 'sdd3'")
    op.drop_constraint("ck_update_catalog_scope", "update_catalog", type_="check")
    op.drop_column("update_catalog", "scope")
