"""Onda 4 round 2 audit fixes: four-eyes downgrade authorisations

Revision ID: 0025
Revises: 0024
Create Date: 2026-10-24 18:00:00.000000

Audit of round 2 (docs/features/release-rings.md §5):

* ``release_ring_state`` gets the **request** of a downgrade authorisation (M1): pinning a ring with a downgrade
  no longer authorises it at once; it records who asked (``downgrade_requested_by``/``_at``), for how long
  (``downgrade_hours``) and why (``downgrade_reason``), and a second, independent platform administrator
  approves it (``downgrade_approved_by``), which only then sets ``downgrade_until``.
* ``maintenance_token.downloaded_at`` (B2): the signed envelope is delivered **once**; the download erases it
  from the table (``envelope = NULL``) and records when. A database leak after the download no longer exposes a
  usable uninstall authorization, and a second download (a stolen session) gets ``410``.
* ``maintenance_token_requester_ok(token uuid)`` (B3): ``SECURITY DEFINER``, executable only by
  ``openedr_signer``; true when the token's ``requested_by`` is an enabled administrator of the token's tenant
  with MFA active. The signer signs only such tokens (``requester_invalid`` otherwise) without being granted
  any read on ``app_user``.
* ``release_ring.min_hosts`` (M2): the gate needs at least this many hosts in the ring; 1 by default, so an
  empty ring no longer passes on time alone (0 restores that).

Downgrade: the columns are dropped (a pending request is forgotten; an approved authorisation keeps its
``downgrade_until``).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# B3: what the signer may know about a token's requester, and nothing else of app_user.
REQUESTER_OK = """
CREATE OR REPLACE FUNCTION maintenance_token_requester_ok(p_token uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public.maintenance_token t
      JOIN public.app_user u ON u.id = t.requested_by
     WHERE t.id = p_token
       AND u.tenant_id = t.tenant_id
       AND (u.role = 'admin' OR u.is_platform_admin)
       AND NOT u.disabled
       AND u.mfa_enabled_at IS NOT NULL
  )
$$
"""


def upgrade() -> None:
    op.add_column("maintenance_token", sa.Column("downloaded_at", sa.DateTime(timezone=True), nullable=True))
    op.execute(REQUESTER_OK)
    op.execute("REVOKE ALL ON FUNCTION maintenance_token_requester_ok(uuid) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION maintenance_token_requester_ok(uuid) TO openedr_signer")
    op.add_column("release_ring", sa.Column("min_hosts", sa.Integer(), server_default="1", nullable=False))
    op.create_check_constraint("ck_release_ring_min_hosts", "release_ring", "min_hosts BETWEEN 0 AND 100000")
    op.add_column("release_ring_state", sa.Column("downgrade_hours", sa.Integer(), nullable=True))
    op.add_column("release_ring_state", sa.Column("downgrade_reason", sa.String(length=500), nullable=True))
    op.add_column("release_ring_state", sa.Column("downgrade_requested_by", sa.UUID(), nullable=True))
    op.add_column("release_ring_state", sa.Column("downgrade_requested_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("release_ring_state", sa.Column("downgrade_approved_by", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_release_ring_state_dg_requested_by",
        "release_ring_state",
        "app_user",
        ["downgrade_requested_by"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_release_ring_state_dg_approved_by",
        "release_ring_state",
        "app_user",
        ["downgrade_approved_by"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_check_constraint(
        "ck_release_ring_state_dg_hours",
        "release_ring_state",
        "downgrade_hours IS NULL OR downgrade_hours BETWEEN 1 AND 72",
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS maintenance_token_requester_ok(uuid)")
    op.drop_column("maintenance_token", "downloaded_at")
    op.drop_constraint("ck_release_ring_min_hosts", "release_ring", type_="check")
    op.drop_column("release_ring", "min_hosts")
    op.drop_constraint("ck_release_ring_state_dg_hours", "release_ring_state", type_="check")
    op.drop_constraint("fk_release_ring_state_dg_approved_by", "release_ring_state", type_="foreignkey")
    op.drop_constraint("fk_release_ring_state_dg_requested_by", "release_ring_state", type_="foreignkey")
    for column in (
        "downgrade_approved_by",
        "downgrade_requested_at",
        "downgrade_requested_by",
        "downgrade_reason",
        "downgrade_hours",
    ):
        op.drop_column("release_ring_state", column)
