"""maintenance authorization tokens (Onda 4 round 2, W4.1c)

Revision ID: 0024
Revises: 0023
Create Date: 2026-10-24 12:00:00.000000

Agent contract §15 (docs/features/self-protection.md): an administrator (MFA, audited) asks for a token that
lets ``sensor-installer uninstall --token`` remove the agent from ONE device while the policy requires it.
The API writes a ``queued`` row; the signer builds the envelope (the action key, ``appId`` ``MAINTENANCE``,
``kind`` ``MaintenanceAuthorization``), self-checks it with the agent's own verifier and writes it back with
``state = 'signed'`` (or ``failed`` with a reason code). The token never goes to the command queue.

``openedr_signer`` reads the table and may update only the columns it writes.

Every threat protection version also gets the ``self_protection`` section, frozen here (as 0019 did for
``updating``): ``{"v":1,"uninstall_requires_token":false}``, what those versions meant before the section existed
(no token, as the reference, D16), so no host's effective policy changes. Only agents that announce
``self_protection`` in ``<policy chunkKinds>`` receive the chunk.

Down revision 0023 (REL, release rings): chained at the round-2 integration (INT needed no migration, so
there is no 0022).

Downgrade: the section is removed and the table dropped (issued tokens stay valid on the hosts until they
expire; the platform just forgets them).
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

SELF_PROTECTION = {"v": 1, "uninstall_requires_token": False}

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "maintenance_token",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("envelope", sa.Text(), nullable=True),
        sa.Column("key_id", sa.String(length=128), nullable=True),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("requested_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("purpose in ('uninstall','maintenance')", name="ck_maintenance_token_purpose"),
        sa.CheckConstraint("state in ('queued','signed','failed')", name="ck_maintenance_token_state"),
        sa.CheckConstraint(
            "not_after > not_before AND not_after <= not_before + interval '24 hours'",
            name="ck_maintenance_token_window",
        ),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.ForeignKeyConstraint(["requested_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_maintenance_token_device", "maintenance_token", ["device_id", "created_at"], unique=False)
    op.create_index(
        "ix_maintenance_token_queued",
        "maintenance_token",
        ["created_at"],
        unique=False,
        postgresql_where=sa.text("state = 'queued'"),
    )
    op.execute("GRANT SELECT ON maintenance_token TO openedr_signer")
    op.execute("GRANT UPDATE (state, envelope, key_id, error, signed_at) ON maintenance_token TO openedr_signer")
    op.execute(
        sa.text(
            "UPDATE policy_version v SET content = v.content || jsonb_build_object('self_protection', CAST(:s AS jsonb))"
            " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
            " AND NOT (v.content ? 'self_protection')"
        ).bindparams(s=json.dumps(SELF_PROTECTION))
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = v.content - 'self_protection'"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
    )
    op.drop_index("ix_maintenance_token_queued", table_name="maintenance_token")
    op.drop_index("ix_maintenance_token_device", table_name="maintenance_token")
    op.drop_table("maintenance_token")
