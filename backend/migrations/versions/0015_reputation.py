"""reputation: tenant hash lists (block/allow) and the av_reputation policy section

Revision ID: 0015
Revises: 0014
Create Date: 2026-10-22 16:00:00.000000

W3.7 (agent contract §7.3-§7.6, docs/features/reputation.md):

* ``hash_list_entry``: the administrators' block and allow lists. At most one live entry (active or
  pending approval) per tenant and hash, so a hash is never in both lists; rejected and removed entries
  stay as history.
* ``ix_alert_tenant_sha256``: alerts by file hash (fleet verdicts of the cloud lookup, hash history in
  the console), built CONCURRENTLY outside the migration transaction so a large ``alert`` table keeps
  taking writes while it builds. A concurrent build that fails (deadlock, cancel, lost connection)
  leaves an INVALID index under that name, which ``IF NOT EXISTS`` would keep forever: the migration
  checks ``pg_index.indisvalid`` and drops and rebuilds an invalid one. It is built first, so a run
  that fails there has committed nothing else and can be run again.
* Every threat protection version gets the ``reputation`` section (cloud lookup on, the agent's
  defaults), frozen here on purpose: content is stored fully explicit (policy/types.py), and a later
  change to the recommended values must not change what this migration did.

"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REPUTATION = {
    "v": 1,
    "lookup": {"enabled": True, "timeout_ms": 10000, "max_lookups_per_sec": 50, "cache_entries": 10000},
}


ALERT_SHA256_INDEX = "ix_alert_tenant_sha256"


def _build_alert_sha256_index() -> None:
    op.create_index(
        ALERT_SHA256_INDEX,
        "alert",
        ["tenant_id", sa.text("(summary->>'sha256')")],
        unique=False,
        postgresql_where=sa.text("(summary->>'sha256') <> ''"),
        postgresql_concurrently=True,
        if_not_exists=True,
    )


def _alert_sha256_index_valid() -> bool:
    return bool(
        op.get_bind()
        .execute(
            sa.text("SELECT i.indisvalid FROM pg_index i WHERE i.indexrelid = to_regclass(:name)"),
            {"name": ALERT_SHA256_INDEX},
        )
        .scalar()
    )


def upgrade() -> None:
    # First, before anything else is committed: a run that fails here leaves the revision at 0014 with
    # nothing else done, so it can simply be run again (and finds the invalid leftover below).
    with op.get_context().autocommit_block():
        _build_alert_sha256_index()
        if not _alert_sha256_index_valid():
            # Left INVALID by an earlier attempt whose concurrent build was interrupted.
            op.drop_index(ALERT_SHA256_INDEX, table_name="alert", postgresql_concurrently=True, if_exists=True)
            _build_alert_sha256_index()
            if not _alert_sha256_index_valid():
                raise RuntimeError(f"{ALERT_SHA256_INDEX} is still invalid after a rebuild; run the migration again")
    op.create_table(
        "hash_list_entry",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tenant_id", sa.UUID(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("list", sa.String(length=8), nullable=False),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=True),
        sa.Column("comment", sa.String(length=256), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by", sa.UUID(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rejected_by", sa.UUID(), nullable=True),
        sa.Column("rejected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reject_reason", sa.Text(), nullable=True),
        sa.Column("removed_by", sa.UUID(), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("list in ('block','allow')", name="ck_hash_list_entry_list"),
        sa.CheckConstraint(
            "state in ('active','pending_approval','rejected','removed')", name="ck_hash_list_entry_state"
        ),
        sa.CheckConstraint(
            "(list = 'block' AND score BETWEEN 0 AND 19) OR (list = 'allow' AND score BETWEEN 70 AND 100)",
            name="ck_hash_list_entry_score",
        ),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="ck_hash_list_entry_sha256"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"]),
        sa.ForeignKeyConstraint(["created_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["approved_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["rejected_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["removed_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_hash_list_entry_tenant_id"), "hash_list_entry", ["tenant_id"], unique=False)
    op.create_index(
        "uq_hash_list_entry_live",
        "hash_list_entry",
        ["tenant_id", "sha256"],
        unique=True,
        postgresql_where=sa.text("state IN ('active','pending_approval')"),
    )
    op.create_index("ix_hash_list_entry_tenant_sha256", "hash_list_entry", ["tenant_id", "sha256"], unique=False)
    op.create_index(
        "ix_hash_list_entry_tenant_state",
        "hash_list_entry",
        ["tenant_id", "state", "list", "created_at"],
        unique=False,
    )
    op.execute(
        sa.text(
            "UPDATE policy_version v SET content = v.content || jsonb_build_object('reputation', CAST(:r AS jsonb))"
            " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
            " AND NOT (v.content ? 'reputation')"
        ).bindparams(r=json.dumps(REPUTATION))
    )


def downgrade() -> None:
    op.execute(
        "UPDATE policy_version v SET content = v.content - 'reputation'"
        " FROM policy p WHERE p.id = v.policy_id AND p.type = 'threat_protection'"
    )
    with op.get_context().autocommit_block():
        op.drop_index(ALERT_SHA256_INDEX, table_name="alert", postgresql_concurrently=True, if_exists=True)
    op.drop_index("ix_hash_list_entry_tenant_state", table_name="hash_list_entry")
    op.drop_index("ix_hash_list_entry_tenant_sha256", table_name="hash_list_entry")
    op.drop_index("uq_hash_list_entry_live", table_name="hash_list_entry")
    op.drop_index(op.f("ix_hash_list_entry_tenant_id"), table_name="hash_list_entry")
    op.drop_table("hash_list_entry")
