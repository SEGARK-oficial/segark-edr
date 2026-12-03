"""Policy type ``file_integrity`` (Windows Server File Integrity Monitoring, chunk ``fim``).

Only the type check widens: base policies of the new type are created lazily (``policy.base.ensure_base_policies``)
with the recommended content (FIM off, as in the reference). The ``fim_events`` feed lives in ClickHouse
(``datalake/migrations/0007_fim_events.sql``).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0030"
down_revision: str | None = "0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = "type in ('threat_protection','data_collection','exclusions','isolation')"
NEW = "type in ('threat_protection','data_collection','exclusions','isolation','file_integrity')"


def upgrade() -> None:
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.create_check_constraint("ck_policy_type", "policy", NEW)


def downgrade() -> None:
    # Versions of the new type would violate the old check: remove them with their policies first.
    op.execute("DELETE FROM policy_assignment WHERE policy_id IN (SELECT id FROM policy WHERE type = 'file_integrity')")
    op.execute("DELETE FROM policy_version WHERE policy_id IN (SELECT id FROM policy WHERE type = 'file_integrity')")
    op.execute("DELETE FROM policy WHERE type = 'file_integrity'")
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.create_check_constraint("ck_policy_type", "policy", OLD)
