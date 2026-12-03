"""Windows agent: device platform, windows-x86_64 releases and MSIs, provision documents

Revision ID: 0026
Revises: 0025
Create Date: 2026-10-25 12:00:00.000000

Contracts C1 and C4 of the Windows agent (docs/features/windows-agent.md):

* ``device.os`` (``linux`` | ``windows``, default ``linux`` for every existing row), ``device.os_version`` and
  ``device.is_server``: sent by ``POST /enroll`` and kept current by ``POST /status``.
* The release *target* stays the ``arch`` column, so every Linux value, row and route is unchanged; the CHECKs of
  ``agent_release``, ``agent_release_selection`` and ``release_ring_state`` and the SUS catalog scope also admit
  ``windows-x86_64``. ``agent_release.msi_sha256``/``msi_size``: the release's MSI (contract C2).
* ``install_provision``: a Windows ``provision`` document (``POST /install/windows/claim``, contract C2) the signer
  signs with its install-provision key. ``openedr_signer`` reads it and updates only the columns it writes;
  ``install_provision_grant_ok(uuid)`` (SECURITY DEFINER, executable by the signer only) says whether its grant
  can still enroll, so the signer never needs to read ``install_grant``, ``install_link`` or
  ``enrollment_token``.

Downgrade: Windows rows go first (devices are KEPT and become ``linux`` rows without the new columns; Windows
releases, their selection and ring states and Windows catalogs are deleted, with their payload files left on
disk for an operator to remove), then the columns, the table and the function, and the Linux-only CHECKs are
restored.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

LINUX = "('x86_64','aarch64')"
ALL = "('x86_64','aarch64','windows-x86_64')"
SCOPE_LINUX = "scope = 'sdd3' OR scope ~ '^agent:(x86_64|aarch64):[a-z0-9][a-z0-9_-]{0,31}$'"
SCOPE_ALL = "scope = 'sdd3' OR scope ~ '^agent:(x86_64|aarch64|windows-x86_64):[a-z0-9][a-z0-9_-]{0,31}$'"
ARCH_CHECKS = (
    ("ck_agent_release_arch", "agent_release"),
    ("ck_agent_release_selection_arch", "agent_release_selection"),
    ("ck_release_ring_state_arch", "release_ring_state"),
)

GRANT_OK = """
CREATE OR REPLACE FUNCTION install_provision_grant_ok(p_request uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public.install_provision p
      JOIN public.install_grant g ON g.id = p.grant_id
      JOIN public.install_link l ON l.id = g.link_id
      JOIN public.enrollment_token t ON t.id = l.enrollment_token_id
      JOIN public.tenant n ON n.id = g.tenant_id
     WHERE p.id = p_request
       AND p.link_id = g.link_id
       AND p.tenant_id = g.tenant_id
       AND g.used_at IS NULL
       AND g.expires_at > now()
       AND l.revoked_at IS NULL
       AND l.expires_at > now()
       AND t.revoked_at IS NULL
       AND (t.expires_at IS NULL OR t.expires_at > now())
       AND n.disabled_at IS NULL
  )
$$
"""


def upgrade() -> None:
    op.add_column("device", sa.Column("os", sa.String(length=16), server_default="linux", nullable=False))
    op.add_column("device", sa.Column("os_version", sa.String(length=64), nullable=True))
    op.add_column("device", sa.Column("is_server", sa.Boolean(), nullable=True))
    op.create_check_constraint("ck_device_os", "device", "os in ('linux','windows')")

    for name, table in ARCH_CHECKS:
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, f"arch in {ALL}")
    op.drop_constraint("ck_update_catalog_scope", "update_catalog", type_="check")
    op.create_check_constraint("ck_update_catalog_scope", "update_catalog", SCOPE_ALL)

    op.add_column("agent_release", sa.Column("msi_sha256", sa.String(length=64), nullable=True))
    op.add_column("agent_release", sa.Column("msi_size", sa.BigInteger(), nullable=True))
    op.create_check_constraint(
        "ck_agent_release_msi",
        "agent_release",
        "(msi_sha256 IS NULL) = (msi_size IS NULL) AND (msi_sha256 IS NULL OR arch = 'windows-x86_64')",
    )

    op.create_table(
        "install_provision",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("link_id", sa.UUID(), nullable=False),
        sa.Column("grant_id", sa.UUID(), nullable=False),
        sa.Column("payload", sa.LargeBinary(), nullable=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=8), server_default="pending", nullable=False),
        sa.Column("signature", sa.String(length=128), nullable=True),
        sa.Column("key_id", sa.String(length=16), nullable=True),
        sa.Column("public_key_hex", sa.String(length=64), nullable=True),
        sa.Column("error", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status in ('pending','signed','failed')", name="ck_install_provision_status"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.ForeignKeyConstraint(["link_id"], ["install_link.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["grant_id"], ["install_grant.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_install_provision_tenant_id", "install_provision", ["tenant_id"], unique=False)
    op.create_index("ix_install_provision_link_id", "install_provision", ["link_id"], unique=False)
    op.create_index("ix_install_provision_grant_id", "install_provision", ["grant_id"], unique=False)
    op.create_index(
        "ix_install_provision_pending",
        "install_provision",
        ["created_at"],
        unique=False,
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.execute("GRANT SELECT ON install_provision TO openedr_signer")
    op.execute(
        "GRANT UPDATE (status, signature, key_id, public_key_hex, error, signed_at) ON install_provision TO openedr_signer"
    )
    op.execute(GRANT_OK)
    op.execute("REVOKE ALL ON FUNCTION install_provision_grant_ok(uuid) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION install_provision_grant_ok(uuid) TO openedr_signer")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS install_provision_grant_ok(uuid)")
    op.drop_index("ix_install_provision_pending", table_name="install_provision")
    op.drop_index("ix_install_provision_grant_id", table_name="install_provision")
    op.drop_index("ix_install_provision_link_id", table_name="install_provision")
    op.drop_index("ix_install_provision_tenant_id", table_name="install_provision")
    op.drop_table("install_provision")

    op.execute("DELETE FROM update_catalog WHERE scope LIKE 'agent:windows-%'")
    op.execute("DELETE FROM release_ring_state WHERE arch NOT IN ('x86_64','aarch64')")
    op.execute("DELETE FROM agent_release_selection WHERE arch NOT IN ('x86_64','aarch64')")
    op.execute("DELETE FROM agent_release WHERE arch NOT IN ('x86_64','aarch64')")
    op.drop_constraint("ck_agent_release_msi", "agent_release", type_="check")
    op.drop_column("agent_release", "msi_size")
    op.drop_column("agent_release", "msi_sha256")
    op.drop_constraint("ck_update_catalog_scope", "update_catalog", type_="check")
    op.create_check_constraint("ck_update_catalog_scope", "update_catalog", SCOPE_LINUX)
    for name, table in ARCH_CHECKS:
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, f"arch in {LINUX}")

    op.drop_constraint("ck_device_os", "device", type_="check")
    op.drop_column("device", "is_server")
    op.drop_column("device", "os_version")
    op.drop_column("device", "os")
