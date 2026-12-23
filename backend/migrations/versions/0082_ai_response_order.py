"""Resposta coordenada de IA: a ordem central e as camadas (governança de IA, fase 3C)

Revision ID: 0082
Revises: 0081
Create Date: 2026-12-20 21:00:00.000000

Contrato ``docs/features/resposta-coordenada-ia.md`` e plano do agente ``CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md``
§12.1 (AI Kill Switch). ``ai_response_order`` é a ordem central: o ``order_id`` que vai aos agentes e ao provedor, a
sequência por cliente, a revisão, o resumo (``digest``) do que o aprovador viu e a assinatura da autorização.
``ai_response_layer`` guarda uma linha por camada (gateway, endpoint, identidade), ligada à trava da 3A, à ordem de
contenção da 2B ou ao recibo do provedor de identidade.

Downgrade: as tabelas saem. As travas (``ai_gateway_lock``) e as ordens de contenção (``ai_containment_order``)
ficam, com o histórico próprio; o vínculo com a ordem central se perde.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0082"
down_revision: str | None = "0081"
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
        "ai_response_order",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("order_id", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("releases_id", UUID, sa.ForeignKey("ai_response_order.id", ondelete="SET NULL")),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("source", JSONB, nullable=False, server_default="{}"),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("request", JSONB, nullable=False, server_default="{}"),
        sa.Column("evidence", JSONB, nullable=False, server_default="{}"),
        sa.Column("digest", sa.String(64)),
        _user("requested_by"),
        _when("created_at", nullable=False),
        _when("expires_at", nullable=False),
        _user("approved_by"),
        _when("approved_at"),
        _when("approval_expires_at"),
        sa.Column("approved_digest", sa.String(64)),
        sa.Column("signature", sa.String(64)),
        _user("executed_by"),
        _when("executed_at"),
        _user("cancelled_by"),
        _when("cancelled_at"),
        sa.UniqueConstraint("order_id", name="uq_ai_response_order_order_id"),
        sa.UniqueConstraint("tenant_id", "sequence", name="uq_ai_response_order_sequence"),
        sa.CheckConstraint("kind in ('contain','release')", name="ck_ai_response_order_kind"),
    )
    op.create_index("ix_ai_response_order_tenant_created", "ai_response_order", ["tenant_id", "created_at"])
    op.create_table(
        "ai_response_layer",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("order_pk", UUID, sa.ForeignKey("ai_response_order.id", ondelete="CASCADE"), nullable=False),
        sa.Column("layer", sa.String(16), nullable=False),
        sa.Column("required", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("target", JSONB, nullable=False, server_default="{}"),
        sa.Column("allowed_actions", JSONB, nullable=False, server_default="[]"),
        sa.Column("preview", JSONB, nullable=False, server_default="{}"),
        sa.Column("unsupported_code", sa.String(64)),
        sa.Column("device_id", UUID, sa.ForeignKey("device.id", ondelete="SET NULL")),
        sa.Column("containment_order_id", UUID, sa.ForeignKey("ai_containment_order.id", ondelete="SET NULL")),
        sa.Column("gateway_lock_id", UUID, sa.ForeignKey("ai_gateway_lock.id", ondelete="SET NULL")),
        sa.Column("connector_id", UUID, sa.ForeignKey("ai_connector.id", ondelete="SET NULL")),
        sa.Column("identity_state", sa.String(16)),
        sa.Column("provider_request_id", sa.String(128)),
        sa.Column("confirmed_by", sa.String(256)),
        sa.Column("residual_validity", sa.String(16)),
        sa.Column("still_possible", JSONB, nullable=False, server_default="[]"),
        sa.Column("error_code", sa.String(64)),
        sa.Column("error", sa.String(512)),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        _when("started_at"),
        _when("accepted_at"),
        _when("checked_at"),
        _when("confirmed_at"),
        sa.Column("latency_ms", sa.Integer()),
        sa.UniqueConstraint("order_pk", "layer", name="uq_ai_response_layer"),
        sa.CheckConstraint("layer in ('gateway','endpoint','identity')", name="ck_ai_response_layer_layer"),
    )
    op.create_index("ix_ai_response_layer_tenant", "ai_response_layer", ["tenant_id"])
    op.create_index("ix_ai_response_layer_lock", "ai_response_layer", ["gateway_lock_id"])
    op.create_index("ix_ai_response_layer_containment", "ai_response_layer", ["containment_order_id"])
    for table in ("ai_response_order", "ai_response_layer"):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    op.drop_table("ai_response_layer")
    op.drop_table("ai_response_order")
