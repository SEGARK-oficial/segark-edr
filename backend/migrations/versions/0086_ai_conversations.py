"""Investigação de conversas com IA: permissão de conteúdo, trilha de acesso, retenção e trabalhos

Revision ID: 0086
Revises: 0085
Create Date: 2026-12-20 23:00:00.000000

Contrato ``docs/features/investigacao-conversas-ia.md``. O conteúdo das conversas fica no data lake, num banco próprio
(ClickHouse 0025, ``<db>_conversas.ai_conversation_events``); aqui ficam:

* ``ai_content_grant``: a permissão ``ai_content:view`` concedida por um administrador a um usuário (motivo, validade,
  revogação). Nenhum papel a tem por padrão;
* ``ai_content_access``: cada justificativa de acesso ao conteúdo (abrir uma sessão, buscar, exportar), válida por 30
  minutos; a leitura em si também vai à trilha de auditoria encadeada;
* ``ai_conversation_settings``: a retenção do conteúdo da organização (dias);
* ``ai_content_job``: exclusão por titular e redução da retenção, executadas pelo gateway (que grava no data lake).

Base: a 0085 da fase 4A. Na integração (``claude/governanca-ia-integracao``: 0083 → 0084 → 0085), esta continua depois
da 0085.

Downgrade: as quatro tabelas saem; o conteúdo do data lake fica até a retenção.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0086"
down_revision: str | None = "0085"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TABLES = ("ai_content_grant", "ai_content_access", "ai_conversation_settings", "ai_content_job")


def _user(name: str, nullable: bool = True) -> sa.Column:
    ondelete = "SET NULL" if nullable else "CASCADE"
    return sa.Column(name, UUID, sa.ForeignKey("app_user.id", ondelete=ondelete), nullable=nullable)


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False)


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"))


def upgrade() -> None:
    op.create_table(
        "ai_content_grant",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        _user("user_id", nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        _user("granted_by"),
        _now("granted_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        _user("revoked_by"),
        sa.CheckConstraint("length(reason) BETWEEN 8 AND 500", name="ck_ai_content_grant_reason"),
    )
    op.create_index("ix_ai_content_grant_user", "ai_content_grant", ["tenant_id", "user_id"])
    op.create_table(
        "ai_content_access",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        _user("user_id"),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("session_key", sa.String(64)),
        sa.Column("query", sa.String(256)),
        sa.Column("justification", sa.String(500), nullable=False),
        sa.Column("ip", sa.String(64)),
        _now("created_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("scope in ('session','search','export')", name="ck_ai_content_access_scope"),
        sa.CheckConstraint("length(justification) BETWEEN 10 AND 500", name="ck_ai_content_access_justification"),
    )
    op.create_index("ix_ai_content_access_recent", "ai_content_access", ["tenant_id", "created_at"])
    op.create_table(
        "ai_conversation_settings",
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("retention_days", sa.Integer(), nullable=False, server_default="90"),
        _user("updated_by"),
        _now("updated_at"),
        sa.CheckConstraint("retention_days BETWEEN 7 AND 730", name="ck_ai_conversation_retention"),
    )
    op.create_table(
        "ai_content_job",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("subject", sa.String(254)),
        sa.Column("retention_days", sa.Integer()),
        sa.Column("reason", sa.String(500), nullable=False),
        _user("requested_by"),
        _now("requested_at"),
        sa.Column("state", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error", sa.String(256)),
        sa.Column("executed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("kind in ('erase_subject','retention')", name="ck_ai_content_job_kind"),
        sa.CheckConstraint("state in ('pending','done','failed')", name="ck_ai_content_job_state"),
    )
    op.create_index("ix_ai_content_job_pending", "ai_content_job", ["state", "requested_at"])
    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_table(table)
