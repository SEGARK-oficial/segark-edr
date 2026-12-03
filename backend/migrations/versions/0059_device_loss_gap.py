"""Telemetry loss gaps reported by the agent (``openedr.loss_history``, agent contract ``telemetria-perdas`` §4–§9)

Revision ID: 0059
Revises: 0058
Create Date: 2026-11-24 12:00:00.000000

The agent's ``<telemetryLoss>`` carries ``<gap>`` children: one interval in which one source of the sensor lost
events (``ringbuf``, ``perf``, ``lifecycle``, ``restart``, ``kernel_rate`` …), with the count and, for the limit at the
origin, who was limited (``scope``). The delivery is "at least once", so a gap is stored once per device and ``id``
(``<bootId>:<seq>``). ``device_loss_gap`` keeps them for the investigation: a window that crosses a gap is incomplete
for that source (a ``restart`` gap: for all of them).

``device_loss`` gains two counters of the same contract: ``rows_pruned`` (``<datafeed rowsLostPruned>``: rows pruned
from the agent's local journal before the queue, older than the status interval, so with the reach of a queue loss)
and ``gaps_evicted`` (``<telemetryLoss gapsEvicted>``: losses the agent counted but could not keep a gap for).

Numbering: 0059 was the next free revision on main when this was written; a branch merged meanwhile with another
0059 must be renumbered (``down_revision``) before the merge, never both kept.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0059"
down_revision: str | None = "0058"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "device_loss_gap",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("gap_id", sa.String(96), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("detail", sa.String(64), nullable=True),
        sa.Column("scope", sa.String(160), nullable=True),
        sa.Column("start_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("device_id", "gap_id", name="uq_device_loss_gap_device_gap"),
    )
    op.create_index("ix_device_loss_gap_device_end", "device_loss_gap", ["device_id", "end_at"])
    op.create_index("ix_device_loss_gap_end", "device_loss_gap", ["end_at"])
    op.add_column("device_loss", sa.Column("rows_pruned", sa.BigInteger(), nullable=False, server_default="0"))
    op.add_column("device_loss", sa.Column("gaps_evicted", sa.BigInteger(), nullable=False, server_default="0"))
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON device_loss_gap TO openedr_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE device_loss_gap_id_seq TO openedr_app")


def downgrade() -> None:
    op.drop_column("device_loss", "gaps_evicted")
    op.drop_column("device_loss", "rows_pruned")
    op.drop_table("device_loss_gap")
