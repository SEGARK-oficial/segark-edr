"""Bloqueio de rede por IOC: tipo de política ``network_block``

Revision ID: 0074
Revises: 0073
Create Date: 2026-12-12 12:00:00.000000

Só o check do tipo amplia (como a 0070): as políticas base do tipo novo nascem sob demanda
(``policy.base.ensure_base_policies``) com o conteúdo recomendado, desligado (contrato do agente
``docs/contratos/bloqueio-rede.md`` §1; docs/features/bloqueio-de-rede.md). O chunk ``network_block`` só vai a agentes
que o anunciam.

Downgrade: as políticas do tipo novo (versões e alvos) saem antes de o check voltar.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0074"
down_revision: str | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = (
    "type in ('threat_protection','data_collection','exclusions','isolation','file_integrity',"
    "'device_control','firewall','disk_encryption')"
)
NEW = (
    "type in ('threat_protection','data_collection','exclusions','isolation','file_integrity',"
    "'device_control','firewall','disk_encryption','network_block')"
)


def upgrade() -> None:
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.create_check_constraint("ck_policy_type", "policy", NEW)


def downgrade() -> None:
    # As versões do tipo novo violariam o check antigo: saem antes, com as políticas.
    op.execute("DELETE FROM policy_assignment WHERE policy_id IN (SELECT id FROM policy WHERE type = 'network_block')")
    op.execute("DELETE FROM policy_version WHERE policy_id IN (SELECT id FROM policy WHERE type = 'network_block')")
    op.execute("DELETE FROM policy WHERE type = 'network_block'")
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.create_check_constraint("ck_policy_type", "policy", OLD)
