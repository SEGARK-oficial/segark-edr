"""self-heal and kernel anti-tamper settings in the threat protection policy (agent K5)

Revision ID: 0034
Revises: 0033
Create Date: 2026-11-02 12:00:00.000000

Agent docs/contratos/autorreparo-autoprotecao.md §3: the ``self_protection`` section gains
``integrity_self_heal`` (default true, D12), ``integrity_self_heal_max_per_24h`` (default 1) and ``mode``
(default ``audit``). Every stored threat protection version gets them frozen with those defaults, which are also
what an agent applies when the keys are absent: no host's effective policy changes. Agents that do not announce
``<selfHeal policySchema="2">`` keep receiving the contract §15.1 chunk (``v`` and ``uninstall_requires_token``
only), byte for byte the chunk they received before, so their desired manifests do not change either.

No table changes. Downgrade: the three keys are removed again.
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

K5_DEFAULTS = {"integrity_self_heal": True, "integrity_self_heal_max_per_24h": 1, "mode": "audit"}

revision: str = "0034"
down_revision: str | None = "0033"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # The stored values win (``defaults || section``): only absent keys get the default.
    op.execute(
        sa.text(
            "UPDATE policy_version v SET content = jsonb_set(v.content, '{self_protection}',"
            " CAST(:d AS jsonb) || (v.content -> 'self_protection'))"
            " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
            " AND jsonb_typeof(v.content -> 'self_protection') = 'object'"
            " AND NOT (v.content -> 'self_protection' ?& ARRAY['integrity_self_heal',"
            " 'integrity_self_heal_max_per_24h', 'mode'])"
        ).bindparams(d=json.dumps(K5_DEFAULTS))
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = jsonb_set(v.content, '{self_protection}',"
        " (v.content -> 'self_protection') - 'integrity_self_heal' - 'integrity_self_heal_max_per_24h' - 'mode')"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
        " AND jsonb_typeof(v.content -> 'self_protection') = 'object'"
    )
