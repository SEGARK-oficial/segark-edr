"""Detection exceptions: known-benign detections closed as they arrive (``openedr.detection_exceptions``)

Revision ID: 0056
Revises: 0055
Create Date: 2026-11-22 02:00:00.000000

A Docker host fills the queue with the same benign detections (a container runtime's mounts, a health check, a text
log matching a script signature). The analysts had two bad choices: close each one by hand, or a platform-wide
content suppression that blinds every host. ``detection_exception`` is the scoped middle: one rule, optionally one
process and/or file path, for one device, group or the organisation, with a reason and an expiry. Matching alerts are
still stored, already closed as false positives; the agent's own self-protection alerts (``SENSOR-*``) are refused by a
CHECK, not only by the API.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0056"
down_revision: str | None = "0055"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "detection_exception",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("policy_id", sa.String(160), nullable=False),
        sa.Column("process_path", sa.String(1024)),
        sa.Column("file_path", sa.String(1024)),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE")),
        sa.Column("group_name", sa.String(128)),
        sa.Column("source_alert_id", sa.Uuid(), sa.ForeignKey("alert.id", ondelete="SET NULL")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("hits", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_hit_at", sa.DateTime(timezone=True)),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL")),
        sa.Column("removed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "NOT (device_id IS NOT NULL AND group_name IS NOT NULL)", name="ck_detection_exception_scope"
        ),
        sa.CheckConstraint("upper(policy_id) NOT LIKE 'SENSOR-%'", name="ck_detection_exception_not_self_protection"),
        sa.CheckConstraint(
            "process_path IS NOT NULL OR file_path IS NOT NULL OR device_id IS NOT NULL OR group_name IS NOT NULL",
            name="ck_detection_exception_narrowed",
        ),
    )
    op.create_index("ix_detection_exception_tenant_id", "detection_exception", ["tenant_id"])
    op.create_index("ix_detection_exception_device_id", "detection_exception", ["device_id"])
    op.create_index(
        "ix_detection_exception_live",
        "detection_exception",
        ["tenant_id", "policy_id"],
        postgresql_where=sa.text("removed_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_detection_exception_live", table_name="detection_exception")
    op.drop_index("ix_detection_exception_device_id", table_name="detection_exception")
    op.drop_index("ix_detection_exception_tenant_id", table_name="detection_exception")
    op.drop_table("detection_exception")
