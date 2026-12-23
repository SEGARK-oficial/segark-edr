"""Cadeia de suprimentos de IA: reavaliação na mudança, aprovação invalidada e mapeamento de controles (fase 5)

Revision ID: 0084
Revises: 0083
Create Date: 2026-12-21 10:00:00.000000

Contrato do agente ``docs/contratos/cadeia-suprimentos-ia.md`` (segark-edr-agent, branch ``feat/governanca-ia-5``) e
``docs/features/cadeia-suprimentos-ia.md``. ``ai_supply_assessment`` é a reavaliação aberta por uma mudança de ativo
de IA (dependência, permissão, conteúdo, sinais, risco de carga) ou de ferramenta MCP (descrição, esquema,
anotações), com as aprovações da 3A que ela invalidou, as exceções da política que ficaram incompatíveis e as sessões
impactadas. ``ai_tool_approval`` ganha a invalidação (momento, motivo e a avaliação que a causou).
``ai_control_mapping`` guarda, por cliente, o escopo, as exceções, o responsável e a validade de cada controle do
catálogo (o catálogo é código, versionado; ele não certifica conformidade).

Cadeia: nasceu em paralelo com a 0083 (fase 4B) e a 0085 (fase 4A), todas sobre a 0082; na integração das três
frentes a cadeia ficou linear, 0082 → 0083 → 0084 → 0085 (esta desce para a 0083).

Downgrade: as tabelas e as colunas saem. As aprovações voltam ao estado derivado só da ação (a invalidação feita
pelo broker no host continua valendo lá).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0084"
down_revision: str | None = "0083"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB()


def _user(name: str) -> sa.Column:
    return sa.Column(name, UUID, sa.ForeignKey("app_user.id", ondelete="SET NULL"))


def _when(name: str, nullable: bool = True) -> sa.Column:
    if nullable:
        return sa.Column(name, sa.DateTime(timezone=True))
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"))


def upgrade() -> None:
    op.create_table(
        "ai_supply_assessment",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("device_id", UUID, sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_event", sa.String(80), nullable=False),
        sa.Column("subject_type", sa.String(8), nullable=False),
        sa.Column("subject_key", sa.String(600), nullable=False),
        sa.Column("asset_type", sa.String(16)),
        sa.Column("name", sa.String(256), nullable=False, server_default=""),
        sa.Column("server", sa.String(64)),
        sa.Column("tool", sa.String(128)),
        sa.Column("trigger", sa.String(32), nullable=False),
        sa.Column("changed", JSONB, nullable=False, server_default="[]"),
        sa.Column("previous_fingerprint", sa.String(128)),
        sa.Column("fingerprint", sa.String(128)),
        sa.Column("risk", sa.String(8), nullable=False, server_default=""),
        sa.Column("identity", sa.String(16), nullable=False, server_default=""),
        sa.Column("signals", JSONB, nullable=False, server_default="[]"),
        sa.Column("analysis", sa.String(16), nullable=False, server_default=""),
        sa.Column("provenance", JSONB),
        sa.Column("invalidated_approvals", JSONB, nullable=False, server_default="[]"),
        sa.Column("incompatible_exceptions", JSONB, nullable=False, server_default="[]"),
        sa.Column("impacted_sessions", JSONB, nullable=False, server_default="[]"),
        sa.Column("sessions_tracked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        _when("observed_at", nullable=False),
        _when("opened_at", nullable=False),
        _user("decided_by"),
        _when("decided_at"),
        sa.Column("decision_note", sa.Text()),
        _when("valid_until"),
        sa.UniqueConstraint("tenant_id", "source_event", name="uq_ai_supply_assessment_event"),
        sa.CheckConstraint("subject_type in ('asset','tool')", name="ck_ai_supply_assessment_subject"),
        sa.CheckConstraint(
            "status in ('open','accepted','accepted_with_exception','rejected','superseded')",
            name="ck_ai_supply_assessment_status",
        ),
    )
    op.create_index(
        "ix_ai_supply_assessment_subject", "ai_supply_assessment", ["tenant_id", "device_id", "subject_key"]
    )
    op.create_index("ix_ai_supply_assessment_tenant_opened", "ai_supply_assessment", ["tenant_id", "opened_at"])
    op.add_column("ai_tool_approval", _when("invalidated_at"))
    op.add_column("ai_tool_approval", sa.Column("invalidated_reason", sa.String(64)))
    op.add_column(
        "ai_tool_approval",
        sa.Column("invalidated_by", UUID, sa.ForeignKey("ai_supply_assessment.id", ondelete="SET NULL")),
    )
    op.create_table(
        "ai_control_mapping",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("control_id", sa.String(64), nullable=False),
        sa.Column("scope", sa.Text()),
        sa.Column("exceptions", sa.Text()),
        sa.Column("owner", sa.String(128)),
        _when("valid_until"),
        _user("updated_by"),
        _when("updated_at", nullable=False),
        sa.UniqueConstraint("tenant_id", "control_id", name="uq_ai_control_mapping"),
    )
    for table in ("ai_supply_assessment", "ai_control_mapping"):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    op.drop_column("ai_tool_approval", "invalidated_by")
    op.drop_column("ai_tool_approval", "invalidated_reason")
    op.drop_column("ai_tool_approval", "invalidated_at")
    op.drop_table("ai_control_mapping")
    op.drop_table("ai_supply_assessment")
