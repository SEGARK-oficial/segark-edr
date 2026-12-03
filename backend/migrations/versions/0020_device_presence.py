"""device presence: the agent's command channel in a narrow table; platform alerts (Onda 4 review)

Revision ID: 0020
Revises: 0019
Create Date: 2026-10-23 20:00:00.000000

Agent contract §9 and §10.3 (docs/features/push.md, docs/features/live-response.md "Presence"):

* ``device_presence``, one row per device that ever fetched commands or opened a push stream: ``polled_at``
  (the command poll), ``stream_*`` (the device's current push stream, its opening time on PostgreSQL's
  clock, when its gateway worker last saw it open, and the replacement budget). The command poll and the
  push sweep used to write ``device.last_command_poll_at``, rewriting the wide device row (status snapshot
  JSONB) of every device with a stream once a minute per gateway worker and waiting on the row lock of the
  status reports. ``fillfactor`` 70 leaves room for HOT updates of the timestamps.
* A development database that ran the first draft of 0018 has ``device.last_command_poll_at``: its values
  move to ``device_presence.polled_at`` and the column is dropped. 0018 no longer adds it.
* ``alert.source`` gains ``platform``: alerts the platform raises itself, the first being
  ``device.possible_clone`` (an enrollment with the ``machine_id`` of a record that is still talking).

Downgrade: the table is dropped (presence starts empty again; the agents refill it within 120 s) and the
platform alerts are deleted (the source cannot exist before this revision).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "device_presence",
        sa.Column("device_id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("polled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stream_id", sa.String(length=64), nullable=True),
        sa.Column("stream_opened_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stream_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stream_replacements", sa.Integer(), server_default="0", nullable=False),
        sa.Column("stream_replacements_since", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.PrimaryKeyConstraint("device_id"),
    )
    op.execute("ALTER TABLE device_presence SET (fillfactor = 70)")
    op.create_index(
        "ix_device_presence_tenant_stream",
        "device_presence",
        ["tenant_id"],
        unique=False,
        postgresql_where=sa.text("stream_id IS NOT NULL"),
    )
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("device")}
    if "last_command_poll_at" in columns:
        op.execute(
            "INSERT INTO device_presence (device_id, tenant_id, polled_at)"
            " SELECT id, tenant_id, last_command_poll_at FROM device WHERE last_command_poll_at IS NOT NULL"
        )
        op.drop_column("device", "last_command_poll_at")

    op.drop_constraint("ck_alert_source", "alert", type_="check")
    op.create_check_constraint("ck_alert_source", "alert", "source in ('detection','av','platform')")


def downgrade() -> None:
    op.execute("DELETE FROM alert WHERE source = 'platform'")
    op.drop_constraint("ck_alert_source", "alert", type_="check")
    op.create_check_constraint("ck_alert_source", "alert", "source in ('detection','av')")
    op.drop_index("ix_device_presence_tenant_stream", table_name="device_presence")
    op.drop_table("device_presence")
