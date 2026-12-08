"""Guarda das senhas de recuperação do BitLocker (openedr/recovery_keys.py)

Revision ID: 0072
Revises: 0071
Create Date: 2026-12-07 15:30:00.000000

Contrato do agente §26 e docs/features/politicas-de-controle.md §5:

* ``tenant_data_key``: a chave de dados (DEK, 32 bytes) de cada tenant, cifrada pela chave da instalação
  (``OPENEDR_RECOVERY_KEK``, AES-256-GCM); ``kek_id`` identifica a KEK que a cifrou (o começo do SHA-256 dela).
* ``recovery_key``: uma linha por protetor de senha numérica guardado (dispositivo, volume, protetor). O segredo
  fica só em ``ciphertext`` (AES-256-GCM com a DEK do tenant, ``nonce`` de 12 bytes, AAD = tenant, dispositivo,
  volume e protetor). ``key_id``: os 8 primeiros hexadecimais do protetor, a "ID da chave" que a tela de
  recuperação do Windows mostra. Nada é apagado pela plataforma: o protetor que some do status vira
  ``superseded``; revelar marca ``revealed``.

Downgrade: as duas tabelas saem (as senhas guardadas se perdem; o agente as reenvia quando a verificação periódica
não as encontra, contrato §26.2).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0072"
down_revision: str | None = "0071"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tenant_data_key",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("wrapped_key", sa.LargeBinary(), nullable=False),
        sa.Column("kek_id", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_data_key_tenant"),
    )
    op.create_table(
        "recovery_key",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.Uuid(), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("volume_id", sa.String(64), nullable=False),
        sa.Column("mount", sa.String(64), nullable=False, server_default=""),
        sa.Column("protector_id", sa.String(64), nullable=False),
        sa.Column("key_id", sa.String(8), nullable=False),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("dek_id", sa.Uuid(), sa.ForeignKey("tenant_data_key.id"), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default="active"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("escrowed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("superseded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revealed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revealed_by", sa.Uuid(), sa.ForeignKey("app_user.id", ondelete="SET NULL"), nullable=True),
        sa.CheckConstraint("state in ('active','superseded','revealed')", name="ck_recovery_key_state"),
        sa.UniqueConstraint("device_id", "volume_id", "protector_id", name="uq_recovery_key_protector"),
    )
    op.create_index("ix_recovery_key_key_id", "recovery_key", ["tenant_id", "key_id"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_data_key, recovery_key TO openedr_app")


def downgrade() -> None:
    op.drop_index("ix_recovery_key_key_id", table_name="recovery_key")
    op.drop_table("recovery_key")
    op.drop_table("tenant_data_key")
