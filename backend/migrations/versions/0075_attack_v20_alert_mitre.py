"""ATT&CK v20.1: as técnicas dos alertas guardados na versão canônica, a lista recebida preservada

Revision ID: 0075
Revises: 0074
Create Date: 2026-12-14 12:00:00.000000

A plataforma passa a falar ATT&CK Enterprise v20.1 (``openedr/attack.py``): a ingestão grava em ``alert.mitre`` o id
canônico de cada técnica (``T1562.001`` -> ``T1685``) e, quando mudou algo, a lista como o agente mandou em
``alert.summary.mitre_received``. Esta revisão faz o mesmo com os alertas que já estavam no banco, para que o filtro,
as facetas e o painel juntem o histórico (agentes v18.1) com o que chega dos agentes v20.1:

* só as linhas cujo ``mitre`` cita uma técnica revogada (``?|``); cada id revogado vira a sucessora, a ordem fica, os
  repetidos se fundem (``T1562`` e ``T1562.001`` são ambos ``T1685``);
* ``summary.mitre_received`` recebe a lista anterior, se ainda não houver uma (a evidência; o data lake nunca é
  reescrito). Nada mais muda (nem ``updated_at``: não é uma ação de analista).

Sem DDL nem tabela nova (nenhum GRANT a dar). Reexecutar não muda nada: depois da primeira vez nenhuma linha cita um
id revogado.

Downgrade: ``mitre`` volta a ser a lista recebida (``summary.mitre_received``), que sai do ``summary``.
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0075"
down_revision: str | None = "0074"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# openedr/data/attack_enterprise.json "revogadas" (ativas na v18.1, revogadas na v20.1 -> sucessora), congelada: uma
# migração nunca segue mudanças posteriores do código.
REVOKED: dict[str, str] = {
    "T1070.001": "T1685.005",
    "T1070.002": "T1685.006",
    "T1562": "T1685",
    "T1562.001": "T1685",
    "T1562.002": "T1685.001",
    "T1562.003": "T1690",
    "T1562.004": "T1686",
    "T1562.006": "T1685",
    "T1562.007": "T1686.001",
    "T1562.008": "T1685.002",
    "T1562.009": "T1688",
    "T1562.010": "T1689",
    "T1562.011": "T1685.003",
    "T1562.012": "T1685.004",
    "T1562.013": "T1686.002",
    "T1656": "T1684.001",
    "T1672": "T1684.002",
}

UPGRADE = """
WITH m(old, new) AS (SELECT key, value FROM jsonb_each_text(CAST(:revoked AS jsonb)))
UPDATE alert a SET
    summary = CASE WHEN a.summary ? 'mitre_received' THEN a.summary
                   ELSE a.summary || jsonb_build_object('mitre_received', a.mitre) END,
    mitre = (
        SELECT coalesce(jsonb_agg(t.id ORDER BY t.pos), CAST('[]' AS jsonb))
        FROM (
            SELECT coalesce(m.new, e.v) AS id, min(e.pos) AS pos
            FROM jsonb_array_elements_text(a.mitre) WITH ORDINALITY AS e(v, pos)
            LEFT JOIN m ON m.old = e.v
            GROUP BY 1
        ) t
    )
WHERE jsonb_typeof(a.mitre) = 'array' AND a.mitre ?| ARRAY(SELECT old FROM m)
"""

DOWNGRADE = """
UPDATE alert SET mitre = summary -> 'mitre_received', summary = summary - 'mitre_received'
WHERE jsonb_typeof(summary -> 'mitre_received') = 'array'
"""


def upgrade() -> None:
    op.get_bind().execute(sa.text(UPGRADE), {"revoked": json.dumps(REVOKED)})


def downgrade() -> None:
    op.get_bind().execute(sa.text(DOWNGRADE))
