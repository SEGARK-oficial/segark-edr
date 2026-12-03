"""device identity: Ed25519 key and fingerprint baseline per device, anti-replay nonces (agent package D)

Revision ID: 0032
Revises: 0031

Agent contract ``docs/contratos/identidade-dispositivo.md`` (docs/features/device-identity.md):

* ``device_identity``, one row per device that registered a key (at enrollment, or late on its first valid
  proof of possession): the public key, the fingerprint baseline (per-component hashes), the last matching and
  the last differing fingerprint seen, and the clone state (``ok``, ``fingerprint_changed``, ``cloned``).
  A device without a row refreshes its session as before (legacy agents).
* ``device_pop_nonce``: nonces of accepted proofs, kept until their timestamp leaves the window.
* ``alert`` platform alerts ``device.identity_*`` need no schema change (``source = 'platform'``, 0020).

Downgrade: both tables are dropped (every device becomes legacy again: refreshes without proof are accepted)
and the ``device.identity_*`` platform alerts are deleted.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0032"
down_revision: str | None = "0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "device_identity",
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("public_key", sa.String(length=64), nullable=True),
        sa.Column("key_source", sa.String(length=16), nullable=True),
        sa.Column("key_registered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline_fingerprint", sa.String(length=32), nullable=True),
        sa.Column("baseline_components", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("baseline_set_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("changed_fingerprint", sa.String(length=32), nullable=True),
        sa.Column("changed_components", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("changed_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state", sa.String(length=24), server_default="ok", nullable=False),
        sa.Column("state_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_pop_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_boot_id", sa.String(length=64), nullable=True),
        sa.Column("last_pop_failure", sa.String(length=32), nullable=True),
        sa.Column("last_pop_failure_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("state in ('ok','fingerprint_changed','cloned')", name="ck_device_identity_state"),
        sa.CheckConstraint("key_source in ('enroll','late')", name="ck_device_identity_key_source"),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.PrimaryKeyConstraint("device_id"),
    )
    op.create_index("ix_device_identity_tenant_id", "device_identity", ["tenant_id"], unique=False)
    op.create_table(
        "device_pop_nonce",
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("nonce", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("device_id", "nonce"),
    )
    op.create_index("ix_device_pop_nonce_expires_at", "device_pop_nonce", ["expires_at"], unique=False)


def downgrade() -> None:
    op.execute("DELETE FROM alert WHERE source = 'platform' AND policy_id LIKE 'device.identity_%'")
    op.drop_index("ix_device_pop_nonce_expires_at", table_name="device_pop_nonce")
    op.drop_table("device_pop_nonce")
    op.drop_index("ix_device_identity_tenant_id", table_name="device_identity")
    op.drop_table("device_identity")
