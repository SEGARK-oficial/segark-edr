"""Identidade e SaaS dos agentes de IA, somente leitura (governança de IA, fase 3B)

Revision ID: 0081
Revises: 0080
Create Date: 2026-12-20 18:00:00.000000

Contrato ``docs/features/identidade-agentes-ia.md`` e plano do agente ``CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md``
§11: conectores por tenant (Entra ID pelo Microsoft Graph e Copilot Studio pelo Dataverse), a credencial de leitura
cifrada com a DEK do tenant (envelope da 0072), as identidades não humanas, os agentes, as concessões, a decisão de
governança e o vínculo verificável com o inventário de IA do endpoint (fase 2A).

Cadeia linear: a fase 3A (0080) vem antes; esta revisão a segue desde a integração das duas frentes (a 3B foi
empilhada sobre a 3A).

Downgrade: as tabelas saem (os dados vêm do provedor e voltam na próxima sincronização; as decisões de governança e
os vínculos confirmados por analista se perdem).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0081"
down_revision: str | None = "0080"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB()
TABLES = (
    "ai_endpoint_link",
    "ai_approval",
    "ai_grant",
    "ai_agent",
    "ai_principal",
    "ai_connector_credential",
    "ai_connector",
)


def _tenant() -> sa.Column:
    return sa.Column("tenant_id", UUID, sa.ForeignKey("tenant.id", ondelete="CASCADE"), nullable=False)


def _connector() -> sa.Column:
    return sa.Column("connector_id", UUID, sa.ForeignKey("ai_connector.id", ondelete="CASCADE"), nullable=False)


def _user(name: str) -> sa.Column:
    return sa.Column(name, UUID, sa.ForeignKey("app_user.id", ondelete="SET NULL"))


def _ts(name: str, now: bool = False) -> sa.Column:
    if now:
        return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"))
    return sa.Column(name, sa.DateTime(timezone=True))


def _text(name: str, size: int) -> sa.Column:
    return sa.Column(name, sa.String(size), nullable=False, server_default="")


def _json(name: str, default: str) -> sa.Column:
    return sa.Column(name, JSONB, nullable=False, server_default=sa.text(f"'{default}'::jsonb"))


def upgrade() -> None:
    op.create_table(
        "ai_connector",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False, server_default="live"),
        _json("config", "{}"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("sync_interval_min", sa.Integer(), nullable=False, server_default=sa.text("60")),
        sa.Column("max_lag_min", sa.Integer(), nullable=False, server_default=sa.text("1440")),
        sa.Column("dormancy_days", sa.Integer(), nullable=False, server_default=sa.text("30")),
        _json("cursor", "{}"),
        _json("resources", "{}"),
        _ts("last_attempt_at"),
        _ts("last_success_at"),
        sa.Column("last_error_code", sa.String(64)),
        sa.Column("last_error", sa.String(512)),
        sa.Column("sync_seq", sa.Integer(), nullable=False, server_default=sa.text("0")),
        _user("created_by"),
        _ts("created_at", now=True),
        _ts("updated_at", now=True),
        sa.CheckConstraint("kind in ('entra_id','copilot_studio')", name="ck_ai_connector_kind"),
        sa.CheckConstraint("mode in ('live','simulated')", name="ck_ai_connector_mode"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_ai_connector_name"),
    )
    op.create_index("ix_ai_connector_tenant_id", "ai_connector", ["tenant_id"])
    op.create_table(
        "ai_connector_credential",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        _connector(),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("dek_id", UUID, sa.ForeignKey("tenant_data_key.id"), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        _text("hint", 8),
        _ts("expires_at"),
        _user("set_by"),
        _ts("set_at", now=True),
        sa.CheckConstraint("purpose in ('read','response')", name="ck_ai_connector_credential_purpose"),
        sa.UniqueConstraint("connector_id", "purpose", name="uq_ai_connector_credential_purpose"),
    )
    op.create_table(
        "ai_principal",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        _connector(),
        sa.Column("external_id", sa.String(64), nullable=False),
        _text("app_id", 64),
        _text("display_name", 256),
        sa.Column("principal_type", sa.String(32), nullable=False),
        sa.Column("account_enabled", sa.Boolean()),
        _text("publisher_tenant", 64),
        _json("tags", "[]"),
        _ts("provider_created_at"),
        _json("owners", "[]"),
        sa.Column("owners_status", sa.String(16), nullable=False, server_default="unknown"),
        _ts("owners_observed_at"),
        _json("sign_in", "{}"),
        sa.Column("grants_status", sa.String(16), nullable=False, server_default="unknown"),
        _ts("grants_observed_at"),
        _text("digest", 64),
        _ts("first_seen_at", now=True),
        _ts("last_seen_at", now=True),
        _ts("removed_at"),
        sa.UniqueConstraint("connector_id", "external_id", name="uq_ai_principal_external"),
    )
    op.create_index("ix_ai_principal_tenant_app", "ai_principal", ["tenant_id", "app_id"])
    op.create_table(
        "ai_agent",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        _connector(),
        sa.Column("external_id", sa.String(64), nullable=False),
        _text("environment", 256),
        _text("name", 256),
        _text("schema_name", 256),
        _text("state", 32),
        _ts("published_at"),
        _text("auth_mode", 32),
        _json("owners", "[]"),
        sa.Column("owners_status", sa.String(16), nullable=False, server_default="unknown"),
        _ts("owners_observed_at"),
        _json("configured", "[]"),
        _json("connections", "[]"),
        _json("run_as", "[]"),
        _json("run_as_confirmed", "[]"),
        _json("refs", "{}"),
        _json("usage", "{}"),
        _ts("provider_created_at"),
        _ts("provider_modified_at"),
        _text("digest", 64),
        _ts("first_seen_at", now=True),
        _ts("last_seen_at", now=True),
        _ts("removed_at"),
        sa.UniqueConstraint("connector_id", "external_id", name="uq_ai_agent_external"),
    )
    op.create_index("ix_ai_agent_tenant_id", "ai_agent", ["tenant_id"])
    op.create_table(
        "ai_grant",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        _connector(),
        sa.Column("subject_external_id", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("external_id", sa.String(128), nullable=False),
        _text("resource_id", 64),
        _text("resource_name", 256),
        sa.Column("permission", sa.String(256), nullable=False),
        sa.Column("consent_type", sa.String(32)),
        sa.Column("on_behalf_of", sa.String(64)),
        _ts("granted_at"),
        _ts("expires_at"),
        _ts("observed_at", now=True),
        _ts("removed_at"),
        sa.CheckConstraint("kind in ('app_role','delegated','connection')", name="ck_ai_grant_kind"),
        sa.UniqueConstraint("connector_id", "kind", "external_id", "permission", name="uq_ai_grant_external"),
    )
    op.create_index("ix_ai_grant_subject", "ai_grant", ["tenant_id", "subject_external_id"])
    op.create_table(
        "ai_approval",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("subject_kind", sa.String(16), nullable=False),
        sa.Column("subject_id", UUID, nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        _json("allowed", "[]"),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        _user("decided_by"),
        _ts("decided_at", now=True),
        sa.CheckConstraint("status in ('in_review','approved','prohibited')", name="ck_ai_approval_status"),
        sa.CheckConstraint("subject_kind in ('agent','principal')", name="ck_ai_approval_subject"),
        sa.UniqueConstraint("tenant_id", "subject_kind", "subject_id", name="uq_ai_approval_subject"),
    )
    op.create_table(
        "ai_endpoint_link",
        sa.Column("id", UUID, primary_key=True),
        _tenant(),
        sa.Column("subject_kind", sa.String(16), nullable=False),
        sa.Column("subject_id", UUID, nullable=False),
        sa.Column("device_id", UUID, sa.ForeignKey("device.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.String(512), nullable=False),
        sa.Column("basis", sa.String(32), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False, server_default=""),
        _user("created_by"),
        _ts("created_at", now=True),
        sa.CheckConstraint("basis in ('analyst_confirmed','exact_identifier')", name="ck_ai_endpoint_link_basis"),
        sa.CheckConstraint("subject_kind in ('agent','principal')", name="ck_ai_endpoint_link_subject"),
        sa.UniqueConstraint("subject_kind", "subject_id", "device_id", "asset_id", name="uq_ai_endpoint_link"),
    )
    op.create_index(
        "ix_ai_endpoint_link_tenant_subject", "ai_endpoint_link", ["tenant_id", "subject_kind", "subject_id"]
    )
    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO openedr_app")


def downgrade() -> None:
    for table in TABLES:
        op.drop_table(table)
