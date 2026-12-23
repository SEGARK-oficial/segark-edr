"""Contenção da instância de agente de IA com quatro olhos (governança de IA, fase 2B)

Revision ID: 0079
Revises: 0078
Create Date: 2026-12-20 12:00:00.000000

Contrato do agente ``docs/contratos/resposta-remota.md`` §2.1.1 e plano ``CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md``
§12.1: a ordem que contém uma instância de agente de IA (``KillProcess`` com ``scope: ai_instance``) passa por preparar
(``dryRun``), autorizar (um segundo operador independente, sobre o mesmo alvo e o mesmo plano, com validade), executar,
confirmar (recibo por processo) e recuperar (repetir para o que sobreviveu). ``ai_containment_order`` guarda a ordem e
liga as ações; o estado é derivado delas (``openedr/ai_containment.py``).

Downgrade: a tabela sai; as ações ``KillProcess`` ficam no histórico de ações como qualquer outra.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0079"
down_revision: str | None = "0078"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _user(name: str) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), sa.ForeignKey("app_user.id", ondelete="SET NULL"))


def _action(name: str) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), sa.ForeignKey("action.id", ondelete="SET NULL"))


def upgrade() -> None:
    op.create_table(
        "ai_containment_order",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column(
            "device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("detection_id", sa.String(32), nullable=False),
        sa.Column("detection_source", sa.String(16), nullable=False),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("alert.id", ondelete="SET NULL")),
        sa.Column("rule_id", sa.String(32), nullable=False),
        sa.Column("rule_title", sa.String(128), nullable=False),
        sa.Column("instance", sa.String(64), nullable=False),
        sa.Column("pid", sa.BigInteger(), nullable=False),
        sa.Column("start_time", sa.BigInteger(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        _user("requested_by"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        _action("plan_action_id"),
        sa.Column("plan_digest", sa.String(64)),
        sa.Column("expect_exe", sa.Text()),
        _user("approved_by"),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("approval_expires_at", sa.DateTime(timezone=True)),
        _action("exec_action_id"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
        _user("cancelled_by"),
        sa.Column("cancelled_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("detection_source in ('observation','alert')", name="ck_ai_containment_source"),
    )
    op.create_index("ix_ai_containment_tenant_created", "ai_containment_order", ["tenant_id", "created_at"])
    op.create_index("ix_ai_containment_device_instance", "ai_containment_order", ["device_id", "instance"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ai_containment_order TO openedr_app")


def downgrade() -> None:
    op.drop_table("ai_containment_order")
