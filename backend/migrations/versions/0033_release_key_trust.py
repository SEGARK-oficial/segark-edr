"""Release-key rotation and revocation learned by the importer; GPL source of the agent releases.

* ``agent_release_key``: keys learned through a signed rotation chain (``release-key-chain.json``) or the
  keyring of a verified release, and permanent revocations (docs/features/release-key-rotation.md). The root of
  trust stays ``OPENEDR_AGENT_RELEASE_PUBLIC_KEYS``.
* ``agent_release_gpl_source``: ``ebpf-gpl-sources-<version>.tar.gz`` (``kind: gpl_source``), served at
  ``/pkg/gpl/<name>`` for the GPL offer inside the payloads.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0033"
down_revision: str | None = "0032"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_release_key",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("via", sa.String(length=16), nullable=False),
        sa.Column("learned_from", sa.String(length=64), nullable=True),
        sa.Column("release_version", sa.String(length=64), nullable=True),
        sa.Column("source_ref", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("key ~ '^[0-9a-f]{64}$'", name="ck_agent_release_key_key"),
        sa.CheckConstraint("status in ('trusted','revoked')", name="ck_agent_release_key_status"),
        sa.CheckConstraint("via in ('chain','keyring')", name="ck_agent_release_key_via"),
        sa.PrimaryKeyConstraint("key"),
    )
    op.create_table(
        "agent_release_gpl_source",
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("source_ref", sa.String(length=512), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_agent_release_gpl_source_sha256"),
        sa.CheckConstraint("size > 0", name="ck_agent_release_gpl_source_size"),
        sa.CheckConstraint("source in ('github','index')", name="ck_agent_release_gpl_source_source"),
        sa.PrimaryKeyConstraint("name"),
        sa.UniqueConstraint("version"),
        sa.UniqueConstraint("sha256"),
    )


def downgrade() -> None:
    op.drop_table("agent_release_gpl_source")
    op.drop_table("agent_release_key")
