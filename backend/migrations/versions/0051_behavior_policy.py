"""Behavioural engine section of the threat protection policy (agent contract docs/contratos/comportamental.md §1)

Revision ID: 0051
Revises: 0050
Create Date: 2026-11-16 12:00:00.000000

Motor comportamental em modo sombra. Every threat protection version gets the ``behavior`` section, frozen here (as
0036 did for ``ransomguard``): the ``off`` chunk with every field explicit, what those versions meant before the
section existed (the engine off: the agent without the chunk), so no host's effective policy changes and a stored
version stays a fixed point of ``types.normalise_content``. Only agents that announce ``behavior`` in
``<policy chunkKinds>`` receive the chunk.

Downgrade: the section is removed.
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# openedr.policy.behavior.default(), frozen: a migration never follows later code changes.
BEHAVIOR_OFF = {"v": 1, "mode": "off", "disabled_rules": []}

revision: str = "0051"
down_revision: str | None = "0050"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE policy_version v SET content = v.content || jsonb_build_object('behavior', CAST(:s AS jsonb))"
            " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
            " AND NOT (v.content ? 'behavior')"
        ).bindparams(s=json.dumps(BEHAVIOR_OFF))
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = v.content - 'behavior'"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
    )
