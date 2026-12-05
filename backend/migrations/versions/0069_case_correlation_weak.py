"""Casos automáticos: alertas ligados só por proximidade não ensinam chaves ao caso

Revision ID: 0069
Revises: 0068
Create Date: 2026-12-05 14:00:00.000000

* ``case_correlation.weak``: ids dos alertas que entraram no caso só por "mesmo dispositivo, até 30 min". As chaves
  deles (processo, sessão…) não entram em ``keys`` e não são reaprendidas quando um alerta sai do caso.

Downgrade: a coluna é removida (os vínculos ficam).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0069"
down_revision: str | None = "0068"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "case_correlation",
        sa.Column("weak", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
    )


def downgrade() -> None:
    op.drop_column("case_correlation", "weak")
