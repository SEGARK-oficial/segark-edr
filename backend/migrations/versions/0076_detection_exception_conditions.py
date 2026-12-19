"""Exceções de detecção com condição: pai, ancestral e padrão da linha de comando (``openedr.detection_exceptions``)

Revision ID: 0076
Revises: 0075
Create Date: 2026-12-18 12:00:00.000000

Lab, 18/12/2026: a atualização automática do agente gerou ``OEDR-LNX-0108`` e ``OEDR-LNX-0114`` em cada host (os
``systemctl`` que o ``sensor-installer`` roda). A exceção só sabia dizer "esta regra para este processo": para o
``systemctl`` isso cegaria a regra inteira, inclusive o atacante que para o serviço de logs. Três condições opcionais,
sempre junto da regra nomeada:

* ``parent_path``: o executável do processo pai (caminho exato ou prefixo terminado em ``*``);
* ``ancestor_path``: qualquer ancestral da linhagem que o agente mandou (pai incluído), no mesmo formato;
* ``cmdline_pattern``: a linha de comando inteira, com ``*`` como coringa (nenhuma outra sintaxe).

O CHECK ``ck_detection_exception_narrowed`` passa a aceitar qualquer uma delas como o que estreita a exceção. Só
colunas novas numa tabela que já existe (nenhum GRANT a dar).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0076"
down_revision: str | None = "0075"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NARROWED_BEFORE = "process_path IS NOT NULL OR file_path IS NOT NULL OR device_id IS NOT NULL OR group_name IS NOT NULL"
NARROWED = (
    "process_path IS NOT NULL OR file_path IS NOT NULL OR parent_path IS NOT NULL OR ancestor_path IS NOT NULL OR "
    "cmdline_pattern IS NOT NULL OR device_id IS NOT NULL OR group_name IS NOT NULL"
)


def upgrade() -> None:
    op.add_column("detection_exception", sa.Column("parent_path", sa.String(1024)))
    op.add_column("detection_exception", sa.Column("ancestor_path", sa.String(1024)))
    op.add_column("detection_exception", sa.Column("cmdline_pattern", sa.String(512)))
    op.drop_constraint("ck_detection_exception_narrowed", "detection_exception", type_="check")
    op.create_check_constraint("ck_detection_exception_narrowed", "detection_exception", NARROWED)


def downgrade() -> None:
    # As exceções que só a condição nova estreitava deixariam de caber no CHECK antigo: saem (a trilha de auditoria fica).
    op.execute(
        sa.text(f"DELETE FROM detection_exception WHERE NOT ({NARROWED_BEFORE})")  # noqa: S608 - constant text
    )
    op.drop_constraint("ck_detection_exception_narrowed", "detection_exception", type_="check")
    op.create_check_constraint("ck_detection_exception_narrowed", "detection_exception", NARROWED_BEFORE)
    op.drop_column("detection_exception", "cmdline_pattern")
    op.drop_column("detection_exception", "ancestor_path")
    op.drop_column("detection_exception", "parent_path")
