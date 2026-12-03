"""RansomGuard section of the threat protection policy (agent contract docs/contratos/ransomguard.md §1)

Revision ID: 0036
Revises: 0035
Create Date: 2026-11-04 12:00:00.000000

Every threat protection version gets the ``ransomguard`` section, frozen here (as 0015, 0019 and 0024 did for
``reputation``, ``updating`` and ``self_protection``): the ``off`` chunk with every field explicit, what those
versions meant before the section existed (no RansomGuard), so no host's effective policy changes and a stored
version stays a fixed point of ``types.normalise_content``. Only agents that announce ``ransomguard`` in
``<policy chunkKinds>`` receive the chunk.

Downgrade: the section is removed.
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# openedr.policy.ransomguard.default(), frozen: a migration never follows later code changes.
RANSOMGUARD_OFF = {
    "v": 1,
    "mode": "off",
    "rollback": True,
    "windows": {"short_files": 5, "short_secs": 90, "long_files": 50, "long_hours": 24},
    "backup": {
        "max_file_mb": 512,
        "ttl_min": 30,
        "quota_permille": 50,
        "quota_max_gb": 20,
        "memory_mb": 256,
        "preventive_snapshot": False,
    },
    "exclusions": {"path_prefixes": [], "allow_thumbprints": []},
    "canary_dirs": [],
    "remote": {"enabled": True, "block_ip": True, "drop_session": True, "block_ttl_min": 1440, "never_block": []},
}

revision: str = "0036"
down_revision: str | None = "0035"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE policy_version v SET content = v.content || jsonb_build_object('ransomguard', CAST(:s AS jsonb))"
            " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
            " AND NOT (v.content ? 'ransomguard')"
        ).bindparams(s=json.dumps(RANSOMGUARD_OFF))
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = v.content - 'ransomguard'"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
    )
