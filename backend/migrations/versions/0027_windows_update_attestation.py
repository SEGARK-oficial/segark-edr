"""Independent vendor proof for automatic Windows MSI updates.

Existing MSI uploads remain installable but are not auto-updatable until release-sync acquires
its signed release index. The exact document/signature are verified again against the host's
pinned vendor keyring; platform catalog signing never replaces vendor authentication.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("agent_release", sa.Column("msi_release_document", sa.LargeBinary(), nullable=True))
    op.add_column("agent_release", sa.Column("msi_release_signature", sa.LargeBinary(), nullable=True))
    op.create_check_constraint(
        "ck_agent_release_msi_proof",
        "agent_release",
        "(msi_release_document IS NULL AND msi_release_signature IS NULL) OR "
        "(msi_release_document IS NOT NULL AND msi_release_signature IS NOT NULL AND "
        "arch = 'windows-x86_64' AND msi_sha256 IS NOT NULL AND "
        "octet_length(msi_release_document) BETWEEN 1 AND 262144 AND octet_length(msi_release_signature) = 64)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_agent_release_msi_proof", "agent_release", type_="check")
    op.drop_column("agent_release", "msi_release_signature")
    op.drop_column("agent_release", "msi_release_document")
