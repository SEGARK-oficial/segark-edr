"""The signer reads the tenant's second-administrator setting (openedr/second_approval.py)

Revision ID: 0065
Revises: 0064
Create Date: 2026-11-30 12:00:00.000000

The four sensitive response actions (quarantine restore/delete, ``RansomwareRelease``, ``RunCommands``) wait for a
second, independent administrator only when the tenant turns on ``policy_settings.require_second_approval`` (off by
default, market practice: the roles decide). The signer keeps its own check for those kinds and now needs the
setting: ``SELECT`` on the two columns it reads, nothing else of the table.

Downgrade: the grant is revoked (an older signer never reads the table).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("GRANT SELECT (tenant_id, require_second_approval) ON policy_settings TO openedr_signer")


def downgrade() -> None:
    op.execute("REVOKE SELECT (tenant_id, require_second_approval) ON policy_settings FROM openedr_signer")
