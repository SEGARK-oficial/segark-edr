"""Restaurar e permitir: permissão por hash com escopo, na política assinada

Revision ID: 0077
Revises: 0076
Create Date: 2026-12-18 12:00:00.000000

A quarentena ganha "Restaurar e permitir" (docs/features/quarentena.md): o SHA-256 de um arquivo em quarentena por
falso positivo entra na lista de permissão da Reputação (``hash_list_entry``, nota 100) e, além da consulta de
reputação na nuvem, na ``allowlists.sha256_allow`` assinada de cada dispositivo do escopo escolhido. Colunas novas
em ``hash_list_entry``:

* ``scope`` (``tenant`` | ``group`` | ``device``, padrão ``tenant``) e ``scope_target`` (o nome do grupo ou o id do
  dispositivo; nulo só em ``tenant``). Uma entrada de bloqueio é sempre ``tenant``.
* ``policy_allow``: a entrada vai também no chunk ``allowlists`` (o compilador a junta à política de exclusões
  efetiva do dispositivo). Falso nas entradas que já existem: elas continuam só na consulta da nuvem.
* ``quarantine_id`` e ``source_device_id``: o arquivo em quarentena de onde a permissão veio.

Nenhuma linha existente muda de comportamento (``tenant``, sem ``policy_allow``). Sem tabela nova: os GRANTs de
``hash_list_entry`` já valem para as colunas.

Downgrade: as colunas saem. As entradas criadas pela quarentena ficam como permissões só da nuvem, para o tenant
todo; os dispositivos deixam de recebê-las na política na próxima compilação (``openedr migrate`` recompila).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0077"
down_revision: str | None = "0076"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("hash_list_entry", sa.Column("scope", sa.String(8), nullable=False, server_default="tenant"))
    op.add_column("hash_list_entry", sa.Column("scope_target", sa.String(128), nullable=True))
    op.add_column(
        "hash_list_entry", sa.Column("policy_allow", sa.Boolean(), nullable=False, server_default=sa.text("false"))
    )
    op.add_column("hash_list_entry", sa.Column("quarantine_id", sa.String(128), nullable=True))
    op.add_column(
        "hash_list_entry",
        sa.Column(
            "source_device_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("device.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_check_constraint("ck_hash_list_entry_scope", "hash_list_entry", "scope in ('tenant','group','device')")
    op.create_check_constraint(
        "ck_hash_list_entry_scope_target", "hash_list_entry", "(scope = 'tenant') = (scope_target IS NULL)"
    )
    op.create_check_constraint(
        "ck_hash_list_entry_block_tenant",
        "hash_list_entry",
        "list = 'allow' OR (scope = 'tenant' AND NOT policy_allow)",
    )


def downgrade() -> None:
    for name in ("ck_hash_list_entry_block_tenant", "ck_hash_list_entry_scope_target", "ck_hash_list_entry_scope"):
        op.drop_constraint(name, "hash_list_entry", type_="check")
    for column in ("source_device_id", "quarantine_id", "policy_allow", "scope_target", "scope"):
        op.drop_column("hash_list_entry", column)
