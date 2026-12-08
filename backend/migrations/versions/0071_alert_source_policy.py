"""Fonte de alerta ``policy`` (políticas de controle)

Revision ID: 0071
Revises: 0070
Create Date: 2026-12-07 12:10:00.000000

Os eventos das políticas de controle que viram alerta (docs/features/politicas-de-controle.md §4: controle de
dispositivos e criptografia de disco) entram com ``source = 'policy'``.

Downgrade: os alertas dessa fonte saem antes de o check voltar (como a 0020 fez com ``platform``).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0071"
down_revision: str | None = "0070"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint("ck_alert_source", "alert", type_="check")
    op.create_check_constraint("ck_alert_source", "alert", "source in ('detection','av','platform','policy')")


def downgrade() -> None:
    op.execute("DELETE FROM alert WHERE source = 'policy'")
    op.drop_constraint("ck_alert_source", "alert", type_="check")
    op.create_check_constraint("ck_alert_source", "alert", "source in ('detection','av','platform')")
