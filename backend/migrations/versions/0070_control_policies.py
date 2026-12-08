"""Políticas de controle: tipos ``device_control``, ``firewall`` e ``disk_encryption``

Revision ID: 0070
Revises: 0069
Create Date: 2026-12-07 12:00:00.000000

Só o check do tipo amplia (como a 0030): as políticas base dos tipos novos nascem sob demanda
(``policy.base.ensure_base_policies``) com o conteúdo recomendado, desligado (docs/features/politicas-de-controle.md).
Os chunks ``device_control``, ``firewall_rules`` e ``disk_encryption`` só vão a agentes que os anunciam.

Downgrade: as políticas dos tipos novos (versões e alvos) saem antes de o check voltar.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0070"
down_revision: str | None = "0069"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = "type in ('threat_protection','data_collection','exclusions','isolation','file_integrity')"
NEW = (
    "type in ('threat_protection','data_collection','exclusions','isolation','file_integrity',"
    "'device_control','firewall','disk_encryption')"
)


def upgrade() -> None:
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.create_check_constraint("ck_policy_type", "policy", NEW)


def downgrade() -> None:
    # As versões dos tipos novos violariam o check antigo: saem antes, com as políticas.
    op.execute(
        "DELETE FROM policy_assignment WHERE policy_id IN "
        "(SELECT id FROM policy WHERE type IN ('device_control','firewall','disk_encryption'))"
    )
    op.execute(
        "DELETE FROM policy_version WHERE policy_id IN "
        "(SELECT id FROM policy WHERE type IN ('device_control','firewall','disk_encryption'))"
    )
    op.execute("DELETE FROM policy WHERE type IN ('device_control','firewall','disk_encryption')")
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.create_check_constraint("ck_policy_type", "policy", OLD)
