"""Users seen logged in on a device, and the last one on the device row (``openedr.device_users``)

Revision ID: 0054
Revises: 0053
Create Date: 2026-11-20 16:00:00.000000

The agents already report who logs in: the Linux agent sends its sessions (utmp/wtmp) and the accepted sshd logins in
``user_events``, the Windows agent its WTS sessions in the scheduled query ``windows_logged_in_users``. That stayed in
the data lake as events: nothing said, per endpoint, who was logged in last.

``device_user``: one row per (device, account) seen logged in, with the last time it was seen, how (console, SSH, RDP)
and from where. ``device.last_user*``: the most recent of them, copied onto the device so the list and the header of
the endpoint show it without another query.

Nothing is back-filled: the rows appear as the agents send the next session events.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0054"
down_revision: str | None = "0053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "device_user",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        # The account as one comparable value: "name" on Linux (case kept), "domain\\name" lowercased on Windows.
        sa.Column("account_key", sa.String(280), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("domain", sa.String(128), nullable=False, server_default=""),
        sa.Column("account_id", sa.String(64), nullable=False, server_default=""),
        sa.Column("kind", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("origin", sa.String(255), nullable=False, server_default=""),
        sa.Column("terminal", sa.String(64), nullable=False, server_default=""),
        sa.Column("session_state", sa.String(16), nullable=False, server_default=""),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_logon_at", sa.DateTime(timezone=True)),
        sa.Column("last_logoff_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("device_id", "account_key", name="uq_device_user_account"),
    )
    op.create_index("ix_device_user_device_seen", "device_user", ["device_id", "last_seen_at"])
    op.create_index("ix_device_user_tenant_account", "device_user", ["tenant_id", "account_key"])
    op.create_index("ix_device_user_seen", "device_user", ["last_seen_at"])
    op.add_column("device", sa.Column("last_user", sa.String(260)))
    op.add_column("device", sa.Column("last_user_at", sa.DateTime(timezone=True)))
    op.add_column("device", sa.Column("last_user_kind", sa.String(16)))
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON device_user TO openedr_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE device_user_id_seq TO openedr_app")


def downgrade() -> None:
    op.drop_column("device", "last_user_kind")
    op.drop_column("device", "last_user_at")
    op.drop_column("device", "last_user")
    op.drop_table("device_user")
