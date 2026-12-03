"""sensor silenced: the dead-man's switch of a device that stopped talking (docs/features/sensor-silenciado.md)

Revision ID: 0043
Revises: 0041 (on merge: 0042 of feat/politicas-modernas, policy groups / device types)
Create Date: 2026-11-06 12:00:00.000000

* ``device.silenced_since`` / ``silenced_kind`` / ``silence_alert_id``: set by the API's periodic job
  (``openedr/silence.py``) when an active device has been quiet past its threshold and the platform raised the
  ``SENSOR-SILENCED`` alert; cleared when the device talks again (or leaves ``active``). Health reads them
  (``device_health``: a silenced server is bad, a silenced workstation a warning).
* ``device_presence.stream_closed_at``: when the gateway saw the device's push stream end (the agent was alive
  until then), so the silence starts at the real disconnect and not at the last periodic refresh.
* ``tenant.silence_*``: per-tenant thresholds and the workstation severity (NULL = the platform default,
  ``OPENEDR_SILENCE_*``); ``silence_enabled`` false turns the alert off for the tenant.

No data changes. Downgrade drops the columns (open ``SENSOR-SILENCED`` alerts stay, as plain alerts).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0043"
down_revision: str | None = "0042"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("device", sa.Column("silenced_since", sa.DateTime(timezone=True), nullable=True))
    op.add_column("device", sa.Column("silenced_kind", sa.String(16), nullable=True))
    op.add_column("device", sa.Column("silence_alert_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.create_check_constraint(
        "ck_device_silenced_kind", "device", "silenced_kind IS NULL OR silenced_kind IN ('server','workstation')"
    )
    op.create_index(
        "ix_device_silenced", "device", ["tenant_id"], postgresql_where=sa.text("silenced_since IS NOT NULL")
    )
    op.add_column("device_presence", sa.Column("stream_closed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("tenant", sa.Column("silence_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")))
    op.add_column("tenant", sa.Column("silence_server_after_s", sa.Integer(), nullable=True))
    op.add_column("tenant", sa.Column("silence_workstation_after_s", sa.Integer(), nullable=True))
    op.add_column("tenant", sa.Column("silence_workstation_severity", sa.String(16), nullable=True))
    op.create_check_constraint(
        "ck_tenant_silence_thresholds",
        "tenant",
        "(silence_server_after_s IS NULL OR silence_server_after_s BETWEEN 120 AND 604800) AND "
        "(silence_workstation_after_s IS NULL OR silence_workstation_after_s BETWEEN 120 AND 604800)",
    )
    op.create_check_constraint(
        "ck_tenant_silence_severity",
        "tenant",
        "silence_workstation_severity IS NULL OR silence_workstation_severity IN ('critical','high','medium','low')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_tenant_silence_severity", "tenant", type_="check")
    op.drop_constraint("ck_tenant_silence_thresholds", "tenant", type_="check")
    op.drop_column("tenant", "silence_workstation_severity")
    op.drop_column("tenant", "silence_workstation_after_s")
    op.drop_column("tenant", "silence_server_after_s")
    op.drop_column("tenant", "silence_enabled")
    op.drop_column("device_presence", "stream_closed_at")
    op.drop_index("ix_device_silenced", table_name="device")
    op.drop_constraint("ck_device_silenced_kind", "device", type_="check")
    op.drop_column("device", "silence_alert_id")
    op.drop_column("device", "silenced_kind")
    op.drop_column("device", "silenced_since")
