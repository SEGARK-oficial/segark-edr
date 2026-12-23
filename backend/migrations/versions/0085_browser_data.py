"""Navegador e dados da governança de IA (fase 4A): política do navegador, token de ingestão e instalações

Revision ID: 0085
Revises: 0084
Create Date: 2026-12-20 18:00:00.000000

Contrato do agente ``docs/contratos/navegador-rede-dados.md`` (segark-edr-agent, branch ``feat/governanca-ia-4a``):

* ``browser_data_policy``: as revisões da política ``openedr.browser-data-policy/v1`` (§2) do cliente, já validadas
  pelo esquema estrito da extensão; a vigente é a mais recente, ``rev`` única no cliente;
* ``browser_ingest_token``: o token de ingestão da extensão gerenciada (§7), só o ``sha256``;
* ``browser_installation``: cada perfil de navegador que relatou, com o último batimento (§6).

As decisões ficam no data lake (ClickHouse 0024, ``ev_browser_data_events``), assim como a atribuição de rede do agente
(``ev_ai_network``).

**Cadeia.** As fases 4B (0083), 5 (0084) e esta nasceram em paralelo sobre a 0082; na integração das três frentes o
``down_revision`` foi rebaixado em ordem e a cadeia ficou linear, 0082 → 0083 → 0084 → 0085.

Downgrade: as três tabelas saem; os eventos do data lake ficam até a retenção.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0085"
down_revision: str | None = "0084"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)


def _user(name: str) -> sa.Column:
    return sa.Column(name, UUID, sa.ForeignKey("app_user.id", ondelete="SET NULL"))


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id"), nullable=False)


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"))


def upgrade() -> None:
    op.create_table(
        "browser_data_policy",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("rev", sa.String(64), nullable=False),
        sa.Column("document", postgresql.JSONB(), nullable=False),
        sa.Column("comment", sa.Text()),
        _user("created_by"),
        _now("created_at"),
        sa.UniqueConstraint("tenant_id", "rev", name="uq_browser_data_policy_rev"),
    )
    op.create_index("ix_browser_data_policy_tenant_created", "browser_data_policy", ["tenant_id", "created_at"])
    op.create_table(
        "browser_ingest_token",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False),
        _user("created_by"),
        _now("created_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("token_hash", name="uq_browser_ingest_token_hash"),
    )
    op.create_index("ix_browser_ingest_token_tenant", "browser_ingest_token", ["tenant_id"])
    op.create_table(
        "browser_installation",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("install_id", sa.String(64), nullable=False),
        sa.Column("device_ref", sa.String(128)),
        sa.Column("device_id", UUID, sa.ForeignKey("device.id", ondelete="SET NULL")),
        sa.Column("browser", sa.String(32), nullable=False),
        sa.Column("browser_version", sa.String(32)),
        sa.Column("managed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("extension_version", sa.String(32)),
        sa.Column("policy_rev", sa.String(64)),
        sa.Column("mode", sa.String(16)),
        sa.Column("reported_state", sa.String(32)),
        sa.Column("state_reason", sa.String(128)),
        sa.Column("catalog_rev", sa.String(64)),
        sa.Column("heartbeat_s", sa.Integer(), nullable=False, server_default="300"),
        sa.Column("dropped", sa.BigInteger(), nullable=False, server_default="0"),
        # envios limpos permitidos (o contador ``counts.allow`` do batimento): sem evento, só a soma
        sa.Column("allowed", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("accounts", postgresql.JSONB(), nullable=False, server_default="{}"),
        _now("first_seen_at"),
        _now("last_seen_at"),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("tenant_id", "install_id", name="uq_browser_installation"),
    )
    op.create_index("ix_browser_installation_device", "browser_installation", ["device_id"])
    for table in ("browser_data_policy", "browser_ingest_token", "browser_installation"):
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    op.drop_table("browser_installation")
    op.drop_table("browser_ingest_token")
    op.drop_table("browser_data_policy")
