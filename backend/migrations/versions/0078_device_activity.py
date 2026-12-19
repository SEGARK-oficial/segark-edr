"""Avisos do ciclo de vida do agente na atividade do dispositivo, fora da lista de alertas

Revision ID: 0078
Revises: 0077
Create Date: 2026-12-19 12:00:00.000000

Lab, 19/12/2026: cada atualização do agente deixava, por host Linux, 7 alertas informativos legítimos (2 "Janela de
instalação autorizada aberta", 1 "... fechada" e 4 "Parada autorizada do agente: <componente> por systemd
(atualização publicada pela plataforma)"). São trilha de auditoria do dispositivo, não alerta. A partir desta revisão
a ingestão os grava em ``device_activity`` (``openedr/device_activity.py``; docs/features/atividade-do-agente.md):

* ``device_activity``: um aviso por evento do agente, chave ``(tenant, device, source, external_id)`` (a mesma que o
  alerta teria: uma reentrega não duplica). ``kind`` = ``install_window`` | ``authorized_stop``. ``alert_id`` liga o
  aviso ao alerta de onde ele veio (os desta revisão e as paradas confirmadas depois de guardadas).
* Os alertas já guardados desses tipos (só os que a ingestão nova não criaria: janela ``estado=aberta|fechada``
  informativa; ``SENSOR-STOPPING`` autorizada e confirmada pela plataforma, ``platform_update`` ou ``platform_token``,
  fora de desligamento do host; nenhum com assinatura do dispositivo inválida) ganham o aviso correspondente, e os que
  ainda estavam ``new`` são resolvidos com o motivo (``resolution``), uma entrada no histórico
  (``system:agent-lifecycle``) e ``updated_at`` novo (o SIEM vê o fechamento). Nada é apagado; os excluídos ficam como
  estão. Reexecutar não muda nada (``ON CONFLICT DO NOTHING``; só ``new`` é resolvido).

Downgrade: a tabela sai. Os alertas resolvidos aqui continuam resolvidos (o histórico diz por quê); o código antigo
volta a criar um alerta por aviso.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0078"
down_revision: str | None = "0077"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Congelado (openedr/alerts.py lifecycle_kind): uma migração nunca segue mudanças posteriores do código.
LIFECYCLE = """
(
    a.deleted_at IS NULL
    AND coalesce(a.summary->>'device_signature', '') NOT IN ('invalid', 'key_mismatch')
    AND (
        (
            a.policy_id = 'SENSOR-INSTALL-WINDOW'
            AND a.severity = 'informational'
            AND coalesce(a.summary->>'details', '') ~ '(^|\\s)estado=(aberta|fechada)(\\s|$)'
        )
        OR (
            a.policy_id = 'SENSOR-STOPPING'
            AND a.summary->>'authorized' = 'true'
            AND a.summary->>'authorization_check' IN ('platform_update', 'platform_token')
            AND coalesce(a.summary->>'host_shutdown', '') <> 'true'
        )
    )
)
"""

COPY = f"""
INSERT INTO device_activity
    (id, tenant_id, device_id, kind, source, external_id, policy_id, title, summary, event_id, alert_id,
     observed_at, created_at)
SELECT gen_random_uuid(), a.tenant_id, a.device_id,
       CASE WHEN a.policy_id = 'SENSOR-INSTALL-WINDOW' THEN 'install_window' ELSE 'authorized_stop' END,
       a.source, a.external_id, a.policy_id, a.title, a.summary, a.event_id, a.id, a.observed_at, now()
FROM alert a
WHERE {LIFECYCLE}
ON CONFLICT ON CONSTRAINT uq_device_activity_external DO NOTHING
"""  # noqa: S608 - constant SQL, no input

RESOLUTION = (
    "Resolvido automaticamente: aviso do ciclo de vida do agente (janela de instalação ou parada autorizada "
    "confirmada pela plataforma), agora na atividade do dispositivo."
)

RESOLVE = f"""
WITH moved AS (
    UPDATE alert a
    SET status = 'resolved', closed_at = now(), resolution = :resolution, updated_at = now()
    WHERE a.status = 'new' AND {LIFECYCLE}
    RETURNING a.id, a.tenant_id
)
INSERT INTO alert_history (alert_id, tenant_id, actor, change, created_at)
SELECT id, tenant_id, 'system:agent-lifecycle',
       CAST('{{"status": ["new", "resolved"], "moved_to": "device_activity"}}' AS jsonb), now()
FROM moved
"""  # noqa: S608 - constant SQL, no input


def upgrade() -> None:
    op.create_table(
        "device_activity",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenant.id"), nullable=False),
        sa.Column(
            "device_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("device.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("external_id", sa.String(160), nullable=False),
        sa.Column("policy_id", sa.String(160), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("summary", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("event_id", sa.String(64), nullable=False),
        sa.Column(
            "alert_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("alert.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("tenant_id", "device_id", "source", "external_id", name="uq_device_activity_external"),
        sa.CheckConstraint("kind in ('install_window','authorized_stop')", name="ck_device_activity_kind"),
    )
    op.create_index("ix_device_activity_device_observed", "device_activity", ["device_id", "observed_at", "id"])
    op.create_index("ix_device_activity_tenant_created", "device_activity", ["tenant_id", "created_at", "id"])
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON device_activity TO openedr_app")
    bind = op.get_bind()
    bind.execute(sa.text(COPY))
    bind.execute(sa.text(RESOLVE), {"resolution": RESOLUTION})


def downgrade() -> None:
    op.drop_table("device_activity")
