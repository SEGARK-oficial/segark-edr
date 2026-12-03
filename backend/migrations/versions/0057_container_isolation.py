"""Network isolation of one container (``openedr.container_isolation``)

Revision ID: 0057
Revises: 0056
Create Date: 2026-11-22 18:00:00.000000

The Linux agent isolates the network of ONE container through its cgroup v2 (agent contract
``sensor_wire::container_isolation``, action ``ISOLATION``/``ContainerIsolation``). The host and the other containers
keep their network. ``container_isolation``: one row per (device, container) the platform has seen isolated or asked to
isolate, with the host isolation's states (``*_pending`` until the agent confirms) and what the agent reported about
it (runtime, cgroup, persistence, deadline, exceptions, drops). Rows are reconciled from the ``<containerIsolation>``
of each status, including the automatic containment of the policies (``source='policy'``, no action).

Nothing is back-filled: no container was isolated before this release.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0057"
down_revision: str | None = "0056"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "container_isolation",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("container_id", sa.String(128), nullable=False),
        sa.Column("container_name", sa.String(128)),
        sa.Column("image", sa.String(256)),
        sa.Column("runtime", sa.String(32)),
        sa.Column("cgroup", sa.String(512)),
        sa.Column("state", sa.String(24), nullable=False, server_default="not_isolated"),
        sa.Column("source", sa.String(16), nullable=False, server_default="console"),
        sa.Column("rule", sa.String(128)),
        sa.Column("since", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("exclusions", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("persistence", sa.String(16)),
        sa.Column("dropped_egress", sa.BigInteger()),
        sa.Column("dropped_ingress", sa.BigInteger()),
        sa.Column("enforced", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("waiting_since", sa.DateTime(timezone=True)),
        sa.Column("last_action_id", sa.Uuid(), sa.ForeignKey("action.id", ondelete="SET NULL")),
        sa.Column("prior_state", sa.String(24)),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_reason", sa.String(24)),
        sa.Column("reported_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("device_id", "container_id", name="uq_container_isolation_device_container"),
        sa.CheckConstraint(
            "state in ('not_isolated','isolation_pending','isolated','release_pending','unknown')",
            name="ck_container_isolation_state",
        ),
        sa.CheckConstraint("source in ('console','policy')", name="ck_container_isolation_source"),
        sa.CheckConstraint(
            "ended_reason IS NULL OR ended_reason in ('expired','container_gone','released')",
            name="ck_container_isolation_ended_reason",
        ),
    )
    op.create_index("ix_container_isolation_tenant_state", "container_isolation", ["tenant_id", "state"])
    op.create_index("ix_container_isolation_device_state", "container_isolation", ["device_id", "state"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON container_isolation TO openedr_app")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE container_isolation_id_seq TO openedr_app")
    # host que roda contêineres (a console só mostra a aba Contêineres nele)
    op.add_column("device", sa.Column("containers_seen_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("device", "containers_seen_at")
    op.drop_table("container_isolation")
