"""Configuration warnings of the release importer (``agent_release_sync.config_warnings``).

The release-sync service writes them at each heartbeat and the console shows them on the release-sync card: today the
only one is ``OPENEDR_AGENT_RELEASE_INDEX_TOKEN`` set next to a track of the SEGARK distribution server, where it is
ignored (the license comes from Administração › Licença only). Text for operators, never a token.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0050"
down_revision: str | None = "0049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "agent_release_sync",
        sa.Column("config_warnings", JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("agent_release_sync", "config_warnings")
