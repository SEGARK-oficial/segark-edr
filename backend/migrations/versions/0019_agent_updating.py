"""agent updating: the ``updating`` policy section

Revision ID: 0019
Revises: 0018
Create Date: 2026-10-23 14:00:00.000000

Onda 4, team UPD (agent contract §11, docs/features/updates.md §5): every threat protection version gets
the ``updating`` section (product checked on every run, as the reference and as an agent without the
chunk), frozen here on purpose: content is stored fully explicit (policy/types.py), and a later change to
the recommended values must not change what this migration did. Only agents that announce ``updating`` in
``<policy chunkKinds>`` receive the chunk.

It rewrites the content of versions that are already published (like 0015 did for ``reputation``): kept on
purpose, because ``auto`` is exactly what those versions meant before the section existed, so no host's
effective policy changes (docs/features/policies.md, "Upgrade impact").

Written on top of 0017 alongside 0018 (device lifecycle); the Onda 4 integration chains it after 0018 (SEN
needed no migration).
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UPDATING = {
    "schema": 1,
    "product": {"mode": "auto", "days": ["sun", "mon", "tue", "wed", "thu", "fri", "sat"], "time": "03:00"},
}


def upgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE policy_version v SET content = v.content || jsonb_build_object('updating', CAST(:u AS jsonb))"
            " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
            " AND NOT (v.content ? 'updating')"
        ).bindparams(u=json.dumps(UPDATING))
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = v.content - 'updating'"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
    )
