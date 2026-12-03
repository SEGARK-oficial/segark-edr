"""release rings: per-device update rings, per (arch, ring) catalogs and controlled downgrade

Revision ID: 0023
Revises: 0021
Create Date: 2026-10-24 12:00:00.000000

Onda 4 round 2, team REL (agent contract §8.2, §8.8 and §16; docs/features/release-rings.md):

* ``release_ring``: the platform's update rings, platform-wide like the agent releases, in order
  (``position``): the first ring follows the per-arch release selection, each next ring receives the release
  of the one before it once that ring passed its gate (``soak_hours`` in the ring and ``min_healthy_pct`` of its
  hosts current and healthy; ``auto_progress`` = without a click). Exactly one ring is the default (hosts
  without an assignment; its catalog is also served at the ring-less URL that agents before §16 use).
  One ring is created here, ``broad``, default: with a single ring nothing changes for anyone.
* ``release_ring_state``: per (ring, arch), the release that ring's catalog lists and since when; ``pinned``
  (an administrator chose it: progression leaves it alone) and ``downgrade_until`` (the signed ``updating``
  chunk of capable agents of that ring carries ``allow_downgrade_to`` = this release until then).
* ``release_ring_group``: a tenant's group -> ring assignment. ``device.release_ring``: a device's own ring
  (wins over its group). Deleting a ring moves its devices and groups back to the default ring.
* ``device_update_status.ring``: the ring whose catalog the agent last read (``<update ring>``).
* ``update_catalog.scope`` becomes ``agent:<arch>:<ring>`` (64 characters); the existing per-arch catalogs
  become the ``broad`` ring's, unchanged and still signed.

Written on top of 0021 (round 2 had no migration 0022: team INT needed no column), so it revises 0021.

Downgrade: rings, states and assignments are dropped; the default ring's catalogs go back to
``agent:<arch>`` and the other rings' catalogs are **deleted**: hosts whose ``updater.json`` has a ring URL
(installed from a link of a group with a non-default ring) get ``404`` until they are reinstalled
(docs/OPERATIONS.md, "Migration downgrades that hosts notice").
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RING_RE = "^[a-z0-9][a-z0-9_-]{0,31}$"


def upgrade() -> None:
    op.create_table(
        "release_ring",
        sa.Column("name", sa.String(length=32), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("is_default", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("soak_hours", sa.Integer(), server_default="24", nullable=False),
        sa.Column("min_healthy_pct", sa.Integer(), server_default="95", nullable=False),
        sa.Column("auto_progress", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("description", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.CheckConstraint(f"name ~ '{RING_RE}'", name="ck_release_ring_name"),
        sa.CheckConstraint("position >= 0", name="ck_release_ring_position"),
        sa.CheckConstraint("soak_hours BETWEEN 0 AND 8760", name="ck_release_ring_soak"),
        sa.CheckConstraint("min_healthy_pct BETWEEN 0 AND 100", name="ck_release_ring_healthy"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("name"),
        sa.UniqueConstraint("position", name="uq_release_ring_position"),
    )
    op.create_index(
        "uq_release_ring_default", "release_ring", ["is_default"], unique=True, postgresql_where=sa.text("is_default")
    )
    op.create_table(
        "release_ring_state",
        sa.Column("ring", sa.String(length=32), nullable=False),
        sa.Column("arch", sa.String(length=16), nullable=False),
        sa.Column("release_id", sa.UUID(), nullable=True),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("pinned", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("downgrade_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.CheckConstraint("arch in ('x86_64','aarch64')", name="ck_release_ring_state_arch"),
        sa.ForeignKeyConstraint(["ring"], ["release_ring.name"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["release_id"], ["agent_release.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("ring", "arch"),
    )
    op.create_table(
        "release_ring_group",
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("group_name", sa.String(length=128), nullable=False),
        sa.Column("ring", sa.String(length=32), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["ring"], ["release_ring.name"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id", "group_name"),
    )
    op.add_column("device", sa.Column("release_ring", sa.String(length=32), nullable=True))
    op.create_foreign_key(
        "fk_device_release_ring", "device", "release_ring", ["release_ring"], ["name"], ondelete="SET NULL"
    )
    op.add_column("device_update_status", sa.Column("ring", sa.String(length=32), nullable=True))

    op.execute(
        "INSERT INTO release_ring (name, position, is_default, soak_hours, min_healthy_pct, auto_progress,"
        " description, created_at, updated_at)"
        " VALUES ('broad', 0, true, 24, 95, false, 'every host without another ring', now(), now())"
    )

    op.drop_index("uq_update_catalog_active_agent_scope", table_name="update_catalog")
    op.drop_constraint("ck_update_catalog_scope", "update_catalog", type_="check")
    op.alter_column("update_catalog", "scope", type_=sa.String(length=64), existing_type=sa.String(length=32))
    op.execute(
        sa.text(
            "UPDATE update_catalog SET scope = scope || :suffix WHERE scope IN ('agent:x86_64','agent:aarch64')"
        ).bindparams(suffix=":broad")
    )
    op.create_check_constraint(
        "ck_update_catalog_scope",
        "update_catalog",
        "scope = 'sdd3' OR scope ~ '^agent:(x86_64|aarch64):[a-z0-9][a-z0-9_-]{0,31}$'",
    )
    op.create_index(
        "uq_update_catalog_active_agent_scope",
        "update_catalog",
        ["scope"],
        unique=True,
        postgresql_where=sa.text("active AND scope <> 'sdd3'"),
    )


def downgrade() -> None:
    op.drop_index("uq_update_catalog_active_agent_scope", table_name="update_catalog")
    op.drop_constraint("ck_update_catalog_scope", "update_catalog", type_="check")
    op.execute(
        "DELETE FROM update_catalog WHERE scope <> 'sdd3' AND split_part(scope, ':', 3) <> "
        "COALESCE((SELECT name FROM release_ring WHERE is_default), 'broad')"
    )
    op.execute("UPDATE update_catalog SET scope = 'agent:' || split_part(scope, ':', 2) WHERE scope <> 'sdd3'")
    op.alter_column("update_catalog", "scope", type_=sa.String(length=32), existing_type=sa.String(length=64))
    op.create_check_constraint(
        "ck_update_catalog_scope", "update_catalog", "scope in ('sdd3','agent:x86_64','agent:aarch64')"
    )
    op.create_index(
        "uq_update_catalog_active_agent_scope",
        "update_catalog",
        ["scope"],
        unique=True,
        postgresql_where=sa.text("active AND scope <> 'sdd3'"),
    )
    op.drop_column("device_update_status", "ring")
    op.drop_constraint("fk_device_release_ring", "device", type_="foreignkey")
    op.drop_column("device", "release_ring")
    op.drop_table("release_ring_group")
    op.drop_table("release_ring_state")
    op.drop_index("uq_release_ring_default", table_name="release_ring")
    op.drop_table("release_ring")
