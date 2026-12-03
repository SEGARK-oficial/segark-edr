"""SEGARK Labs phase 2: the global reputation feed (docs/features/intel-sharing.md §6, docs/features/reputation.md)

Revision ID: 0064
Revises: 0063
Create Date: 2026-11-29 12:00:00.000000

Contract C10 of ``segark-labs`` ``docs/contratos/fase2.md`` (format C7):

* ``intel_feed_state`` (one row): the ring, ``seq``, ``snapshot_seq``, suspension, validity and source of the last
  manifest applied, and the last check (outcome, error, failures) for the console and the metrics;
* ``intel_feed_entry``: the active entries of the applied feed (``sha256``, ``verdict``, ``name``, ``score``,
  ``expires_at``…); an entry past ``expires_at`` stops counting at once (every read filters it). ``retro_pending_at``
  marks a new entry whose retrospective correlation (C6) is still to run;
* the threat protection policy gains ``reputation.intel_prevention`` ("Aplicar a inteligência da SEGARK na
  prevenção"). Every version already stored gets it **off** (opt-in: nothing a host runs changes); the recommended
  values, which new policies start from, have it on. The agent never receives the key (``types.chunks_for`` leaves it
  out of ``av_reputation``), so no chunk changes.

Downgrade: the key is removed from the stored versions and both tables are dropped.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intel_feed_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ring", sa.String(16)),
        sa.Column("seq", sa.BigInteger()),
        sa.Column("snapshot_seq", sa.BigInteger()),
        sa.Column("kind", sa.String(8)),
        sa.Column("key_id", sa.String(64)),
        sa.Column("manifest_sha256", sa.String(64)),
        sa.Column("suspended", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("issued_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("applied_at", sa.DateTime(timezone=True)),
        sa.Column("source", sa.String(16)),
        sa.Column("entries", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_checked_at", sa.DateTime(timezone=True)),
        sa.Column("last_outcome", sa.String(16)),
        sa.Column("last_error", sa.String(500)),
        sa.Column("last_error_at", sa.DateTime(timezone=True)),
        sa.Column("last_reject", sa.String(200)),
        sa.Column("failures", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.CheckConstraint("id = 1", name="ck_intel_feed_state_singleton"),
    )
    op.create_table(
        "intel_feed_entry",
        sa.Column("sha256", sa.String(64), primary_key=True),
        sa.Column("verdict", sa.String(8), nullable=False),
        sa.Column("name", sa.String(120)),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("score_version", sa.Text(), nullable=False),
        sa.Column("reason_id", sa.Text(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("retro_pending_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("verdict in ('malware','pua')", name="ck_intel_feed_entry_verdict"),
        sa.CheckConstraint("score >= 0 AND score <= 100", name="ck_intel_feed_entry_score"),
    )
    op.create_index("ix_intel_feed_entry_expires", "intel_feed_entry", ["expires_at"])
    op.create_index(
        "ix_intel_feed_entry_retro",
        "intel_feed_entry",
        ["retro_pending_at"],
        postgresql_where=sa.text("retro_pending_at IS NOT NULL"),
    )
    # Opt-in: every stored threat protection version keeps the global feed as an alert only.
    op.execute(
        "UPDATE policy_version v SET content = jsonb_set(v.content, '{reputation,intel_prevention}', 'false'::jsonb)"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
        " AND jsonb_typeof(v.content -> 'reputation') = 'object'"
        " AND NOT (v.content -> 'reputation' ? 'intel_prevention')"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = v.content #- '{reputation,intel_prevention}'"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
    )
    op.drop_index("ix_intel_feed_entry_retro", table_name="intel_feed_entry")
    op.drop_index("ix_intel_feed_entry_expires", table_name="intel_feed_entry")
    op.drop_table("intel_feed_entry")
    op.drop_table("intel_feed_state")
