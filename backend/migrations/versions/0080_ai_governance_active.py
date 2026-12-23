"""Governança ativa de IA (fase 3A): política v2, aprovações de uso único e trava da camada gateway

Revision ID: 0080
Revises: 0079
Create Date: 2026-12-21 12:00:00.000000

Contrato do agente ``docs/contratos/governanca-ativa.md`` (segark-edr-agent, branch ``feat/governanca-ia-3a``):

* ``ai_governance_policy``: as revisões da política ``app_control`` v2 do cliente (§2), já validadas pelo esquema
  estrito do agente; a vigente é a mais recente, ``rev`` única no cliente;
* ``ai_tool_approval``: a decisão humana sobre uma chamada retida (``ask``, §6): uma por pendência, com o vínculo
  (§6.1), o resumo redigido (nunca argumentos), os dois aprovadores quando a regra pede quatro olhos e a ação
  ``CORE/AiToolApproval`` emitida;
* ``ai_gateway_lock``: a trava da camada gateway (§12): travar com um responder, liberar com dois.

O registro das chamadas fica no data lake (ClickHouse 0020, ``ev_ai_tool_calls``).

Downgrade: as três tabelas saem; as ações ``AiToolApproval``/``AiGatewayLock`` ficam no histórico de ações.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0080"
down_revision: str | None = "0079"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _user(name: str) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), sa.ForeignKey("app_user.id", ondelete="SET NULL"))


def _action(name: str) -> sa.Column:
    return sa.Column(name, postgresql.UUID(as_uuid=True), sa.ForeignKey("action.id", ondelete="SET NULL"))


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenant.id"), nullable=False)


def _device() -> sa.Column:
    return sa.Column(
        "device_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False
    )


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"))


def upgrade() -> None:
    op.create_table(
        "ai_governance_policy",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _tenant(),
        sa.Column("rev", sa.String(64), nullable=False),
        sa.Column("document", postgresql.JSONB(), nullable=False),
        sa.Column("comment", sa.Text()),
        _user("created_by"),
        _now("created_at"),
        sa.UniqueConstraint("tenant_id", "rev", name="uq_ai_governance_policy_rev"),
    )
    op.create_index("ix_ai_governance_policy_tenant_created", "ai_governance_policy", ["tenant_id", "created_at"])
    op.create_table(
        "ai_tool_approval",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _tenant(),
        _device(),
        sa.Column("approval_id", sa.String(64), nullable=False),
        sa.Column("pending_id", sa.String(64), nullable=False),
        sa.Column("call_id", sa.String(64)),
        sa.Column("verdict", sa.String(8), nullable=False),
        sa.Column("binding", postgresql.JSONB(), nullable=False),
        sa.Column("binding_hash", sa.String(64), nullable=False),
        sa.Column("summary", postgresql.JSONB(), nullable=False),
        sa.Column("four_eyes", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("ttl_s", sa.Integer(), nullable=False),
        sa.Column("pending_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note", sa.Text()),
        _user("first_by"),
        _now("first_at"),
        _user("second_by"),
        sa.Column("second_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        _action("action_id"),
        _now("created_at"),
        sa.UniqueConstraint("device_id", "pending_id", name="uq_ai_tool_approval_pending"),
        sa.UniqueConstraint("approval_id", name="uq_ai_tool_approval_id"),
        sa.CheckConstraint("verdict in ('approve','deny')", name="ck_ai_tool_approval_verdict"),
    )
    op.create_index("ix_ai_tool_approval_tenant_created", "ai_tool_approval", ["tenant_id", "created_at"])
    op.create_table(
        "ai_gateway_lock",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _tenant(),
        _device(),
        sa.Column("lock_id", sa.String(64), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("target", sa.String(64)),
        sa.Column("order_id", sa.String(64)),
        sa.Column("reason", sa.Text(), nullable=False),
        _user("requested_by"),
        _now("created_at"),
        _action("lock_action_id"),
        sa.Column("unlock_reason", sa.Text()),
        _user("unlock_requested_by"),
        sa.Column("unlock_requested_at", sa.DateTime(timezone=True)),
        _user("unlock_approved_by"),
        sa.Column("unlock_approved_at", sa.DateTime(timezone=True)),
        _action("unlock_action_id"),
        sa.UniqueConstraint("lock_id", name="uq_ai_gateway_lock_id"),
        sa.CheckConstraint("scope in ('ai_instance','ai_session','host')", name="ck_ai_gateway_lock_scope"),
    )
    op.create_index("ix_ai_gateway_lock_tenant_created", "ai_gateway_lock", ["tenant_id", "created_at"])
    op.create_index("ix_ai_gateway_lock_device", "ai_gateway_lock", ["device_id"])
    for table in ("ai_governance_policy", "ai_tool_approval", "ai_gateway_lock"):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    op.drop_table("ai_gateway_lock")
    op.drop_table("ai_tool_approval")
    op.drop_table("ai_governance_policy")
