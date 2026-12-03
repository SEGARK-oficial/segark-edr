"""Telemetry losses of a device over time (``openedr.loss_history``)

Revision ID: 0053
Revises: 0052
Create Date: 2026-11-20 12:00:00.000000

The agent reports lifetime loss counters in every ``computerStatus`` (``<sensorHealth>``, ``<datafeed>``). The device
row keeps only the last status, so nothing could say *when* a loss happened: an investigation over a past window could
only show "this device has lost telemetry at some point". ``device_loss`` keeps what each status added to those
counters, with the interval it covers, so a window can be told what the agent lost in it.

One row per device and hour at most (consecutive lossy statuses are merged), and only when something was lost: a
healthy fleet writes nothing here. Rows older than the longest telemetry retention are purged by the API's sweep.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0053"
down_revision: str | None = "0052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

COUNTERS = (
    "sensor_samples",
    "sensor_events",
    "sensor_alerts",
    "dropped_rows",
    "queue_batches",
    "queue_items",
    "queue_ttl",
    "queue_quota",
    "queue_corrupt",
    "queue_too_large",
)


def upgrade() -> None:
    op.create_table(
        "device_loss",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reach_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sensor_restarts", sa.Integer(), nullable=False, server_default="0"),
        *(sa.Column(name, sa.BigInteger(), nullable=False, server_default="0") for name in COUNTERS),
    )
    op.create_index("ix_device_loss_device_at", "device_loss", ["device_id", "at"])
    op.create_index("ix_device_loss_at", "device_loss", ["at"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON device_loss TO openedr_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE device_loss_id_seq TO openedr_app")


def downgrade() -> None:
    op.drop_table("device_loss")
