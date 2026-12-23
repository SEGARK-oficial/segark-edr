"""Confiança no exec: perfil proposto do aprendizado e exceções temporárias (fase 4B)

Revision ID: 0083
Revises: 0082
Create Date: 2026-12-20 23:00:00.000000

Contrato do agente ``docs/contratos/confianca-exec.md`` §4.3, §5 e §10. ``exec_trust_proposal`` guarda o perfil
proposto (o documento ``app_control`` v3 com ``profile: strict`` montado sobre a revisão vigente, o diff e o resumo
que o aprovador confere) até a aprovação por outra pessoa publicar uma nova revisão assinada. ``exec_trust_exception``
guarda cada exceção temporária: o pedido (justificativa, escopo, chamado, validade de 1 a 90 dias), a decisão (quatro
olhos), a revisão que a levou, o vencimento e a revogação.

As fases 5 e 4A nasceram sobre a mesma base com 0084 e 0085; na integração a cadeia ficou linear (0083 → 0084 → 0085).

Downgrade: as tabelas saem. As revisões já publicadas (``ai_governance_policy``) ficam, com as exceções dentro do
documento; a trilha de quem pediu e quem aprovou continua no registro de auditoria.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0083"
down_revision: str | None = "0082"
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
        "exec_trust_proposal",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("base_rev", sa.String(64)),
        sa.Column("new_rev", sa.String(64), nullable=False),
        sa.Column("document", JSONB, nullable=False),
        sa.Column("diff", JSONB, nullable=False, server_default="{}"),
        sa.Column("source", JSONB, nullable=False, server_default="{}"),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("comment", sa.Text()),
        _user("created_by"),
        _when("created_at", nullable=False),
        _user("decided_by"),
        _when("decided_at"),
        sa.Column("decision_note", sa.Text()),
        sa.Column("policy_id", UUID, sa.ForeignKey("ai_governance_policy.id", ondelete="SET NULL")),
        sa.UniqueConstraint("tenant_id", "sequence", name="uq_exec_trust_proposal_sequence"),
        sa.CheckConstraint(
            "status in ('pending','published','rejected','superseded')", name="ck_exec_trust_proposal_status"
        ),
    )
    op.create_index("ix_exec_trust_proposal_tenant_created", "exec_trust_proposal", ["tenant_id", "created_at"])
    op.create_table(
        "exec_trust_exception",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("exception_id", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("match", JSONB, nullable=False),
        sa.Column("uids", JSONB),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("ticket", sa.String(64)),
        sa.Column("valid_days", sa.Integer(), nullable=False),
        _user("requested_by"),
        sa.Column("requested_by_name", sa.String(128), nullable=False),
        _when("created_at", nullable=False),
        _user("decided_by"),
        sa.Column("decided_by_name", sa.String(128)),
        _when("decided_at"),
        sa.Column("decision_note", sa.Text()),
        _when("expires_at"),
        sa.Column("policy_rev", sa.String(64)),
        _user("revoked_by"),
        _when("revoked_at"),
        sa.Column("revoked_rev", sa.String(64)),
        sa.UniqueConstraint("tenant_id", "sequence", name="uq_exec_trust_exception_sequence"),
        sa.UniqueConstraint("tenant_id", "exception_id", name="uq_exec_trust_exception_id"),
        sa.CheckConstraint(
            "status in ('pending','approved','rejected','cancelled','revoked')", name="ck_exec_trust_exception_status"
        ),
        sa.CheckConstraint("valid_days between 1 and 90", name="ck_exec_trust_exception_days"),
    )
    op.create_index("ix_exec_trust_exception_tenant_created", "exec_trust_exception", ["tenant_id", "created_at"])
    for table in ("exec_trust_proposal", "exec_trust_exception"):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    op.drop_table("exec_trust_exception")
    op.drop_table("exec_trust_proposal")
