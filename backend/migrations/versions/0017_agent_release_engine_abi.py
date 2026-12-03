"""agent_release.engine_abi: the AV engine ABI a payload runs, when the vendor publishes it

Revision ID: 0017
Revises: 0016
Create Date: 2026-10-23 08:00:00.000000

docs/features/updates.md §3 (agent contract §8.5): each per-arch catalog offers, per content channel,
the newest pack whose ``min_engine`` the selected payload satisfies, "when that is known". The agent's
``release.json`` may give it as an optional ``engine_abi`` (integer >= 0) on a payload asset
(``av_content::ENGINE_ABI`` of that build); the importer stores it here. NULL = not published (every
release before it, and uploads): the newest pack is offered, as before.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("agent_release", sa.Column("engine_abi", sa.Integer(), nullable=True))
    op.create_check_constraint("ck_agent_release_engine_abi", "agent_release", "engine_abi IS NULL OR engine_abi >= 0")


def downgrade() -> None:
    op.drop_constraint("ck_agent_release_engine_abi", "agent_release", type_="check")
    op.drop_column("agent_release", "engine_abi")
