"""policies for servers and workstations, device groups, single-administrator publishing, secure defaults

Revision ID: 0042
Revises: 0041
Create Date: 2026-11-06 12:00:00.000000

Upgrade:

* ``policy.device_type`` (``server`` | ``workstation``, separate policies per kind of device) and
  ``policy.updated_by`` (who made the last change). The base policy is now unique per tenant, type and device
  type. Every existing policy becomes a ``server`` policy; the base policies keep their id and history and, when
  still named "Política base — <tipo>", get the " (Servidores)" suffix.
* Every tenant gets a ``workstation`` base policy for each type except file integrity (FIM is a Windows Server
  feature), published as version 1 with the content its server twin publishes after the step below: a device
  that becomes a workstation keeps the same effective settings.
* A tenant that has active workstations (``is_server`` false, or a Windows device that never reported it) gets,
  for each non-archived non-base policy (FIM excepted), a ``workstation`` twin "<nome> (estações)" with the same
  targets, priority and state, and one version: the published content (published) or else the latest (draft).
  So no device changes its effective policy because of the split.
* ``device_group`` (static groups, membership = ``device.group_name``; dynamic groups by rule) with a static
  row for ``default`` and every group name a device uses; ``policy_settings`` (per tenant; no row = defaults:
  ``require_second_approval`` off).
* Single administrator by default: versions waiting in ``pending_approval`` go back to ``draft`` (who
  asked for the publication is kept), so the administrator publishes them in one step.
* Secure defaults: a base policy whose published version is still the platform's own (version 1, no author)
  gets version 2, published, with the new recommended values frozen below (Windows auto-quarantine, PUA in the
  scheduled scan, tamper protection — uninstall token and kernel anti-tamper in block —, RansomGuard in block
  with rollback; FIM on with the agent's default rules). Base policies an administrator already published are
  left as they are (the console marks the settings below the recommended values).

Downgrade: workstation policies (twins and bases) are deleted, the secure-defaults versions of the base
policies are removed (version 1 published again), the base names lose the suffix, ``device_group`` and
``policy_settings`` are dropped. Versions moved from ``pending_approval`` to ``draft`` stay drafts.
"""

import copy
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0042"
down_revision: str | None = "0041"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TYPE_LABEL = {
    "threat_protection": "Proteção contra ameaças",
    "data_collection": "Coleta de dados e investigação",
    "exclusions": "Exclusões",
    "isolation": "Isolamento",
    "file_integrity": "Integridade de arquivos (FIM)",
}
WORKSTATION_TYPES = ("threat_protection", "data_collection", "exclusions", "isolation")
OLD_BASE_NAME = {t: f"Política base — {label}" for t, label in TYPE_LABEL.items()}
SERVER_SUFFIX = " (Servidores)"
WORKSTATION_SUFFIX = " (Estações de trabalho)"
OLD_BASE_DESCRIPTION = "Aplica-se a todos os dispositivos quando nenhuma outra política do tipo se aplica."
SERVER_DESCRIPTION = "Aplica-se a todos os servidores quando nenhuma outra política do tipo se aplica."
WORKSTATION_DESCRIPTION = "Aplica-se a todas as estações de trabalho quando nenhuma outra política do tipo se aplica."
SECURE_NOTE = "Padrões seguros (migração 0042)"
WORKSTATION_BASE_NOTE = "Cópia da política base de servidores (migração 0042)"

# The secure defaults of this release (openedr.policy.types.RECOMMENDED), frozen: a migration never follows later
# code changes. Overlaid on the platform's own base version: objects merge, scalars replace.
SECURE_PATCH: dict[str, dict[str, Any]] = {
    "threat_protection": {
        "flags": {"windows.quarantine.auto": True},
        "antimalware": {"scheduled": {"detect_puas": True}},
        "self_protection": {"uninstall_requires_token": True, "mode": "enforce"},
        "ransomguard": {"mode": "block", "rollback": True},
    },
    "file_integrity": {"fim": {"enabled": True}},
}


def _overlay(base: Any, patch: Any) -> Any:
    if isinstance(base, dict) and isinstance(patch, dict):
        merged = dict(base)
        for key, value in patch.items():
            merged[key] = _overlay(base[key], value) if key in base else copy.deepcopy(value)
        return merged
    return copy.deepcopy(patch)


def _unique(name: str, taken: set[str]) -> str:
    candidate, n = name[:128], 2
    while candidate in taken:
        suffix = f" ({n})"
        candidate, n = f"{name[: 128 - len(suffix)]}{suffix}", n + 1
    taken.add(candidate)
    return candidate


def upgrade() -> None:
    op.add_column("policy", sa.Column("device_type", sa.String(16), nullable=False, server_default=sa.text("'server'")))
    op.create_check_constraint("ck_policy_device_type", "policy", "device_type in ('server','workstation')")
    op.add_column("policy", sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True))
    op.create_foreign_key("fk_policy_updated_by", "policy", "app_user", ["updated_by"], ["id"], ondelete="SET NULL")
    op.drop_index("uq_policy_base", table_name="policy")
    op.create_index(
        "uq_policy_base",
        "policy",
        ["tenant_id", "type", "device_type"],
        unique=True,
        postgresql_where=sa.text("is_base"),
    )
    op.create_table(
        "device_group",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("kind", sa.String(8), nullable=False, server_default=sa.text("'static'")),
        sa.Column("rule", postgresql.JSONB(), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind in ('static','dynamic')", name="ck_device_group_kind"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_device_group_tenant_name"),
    )
    op.create_index("ix_device_group_tenant_id", "device_group", ["tenant_id"])
    op.create_table(
        "policy_settings",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("require_second_approval", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenant.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["updated_by"], ["app_user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("tenant_id"),
    )
    _data_upgrade(op.get_bind())


def _data_upgrade(conn: sa.Connection) -> None:
    now = datetime.now(UTC)
    # single administrator: nothing waits for a second one any more
    conn.execute(sa.text("UPDATE policy_version SET state = 'draft' WHERE state = 'pending_approval'"))
    # static groups: "default" and every name in use
    conn.execute(
        sa.text(
            "INSERT INTO device_group (id, tenant_id, name, kind, created_at, updated_at)"
            " SELECT gen_random_uuid(), g.tenant_id, g.name, 'static', :now, :now FROM ("
            "   SELECT id AS tenant_id, 'default' AS name FROM tenant"
            "   UNION SELECT tenant_id, group_name FROM device WHERE group_name IS NOT NULL AND group_name <> ''"
            " ) g ON CONFLICT ON CONSTRAINT uq_device_group_tenant_name DO NOTHING"
        ),
        {"now": now},
    )
    for t, old in OLD_BASE_NAME.items():
        conn.execute(
            sa.text("UPDATE policy SET name = :new WHERE is_base AND type = :t AND name = :old"),
            {"new": old + SERVER_SUFFIX, "t": t, "old": old},
        )
    conn.execute(
        sa.text("UPDATE policy SET description = :new WHERE is_base AND description = :old"),
        {"new": SERVER_DESCRIPTION, "old": OLD_BASE_DESCRIPTION},
    )
    _secure_base_versions(conn, now)
    for (tenant_id,) in conn.execute(sa.text("SELECT id FROM tenant")).all():
        _workstation_policies(conn, tenant_id, now)


def _secure_base_versions(conn: sa.Connection, now: datetime) -> None:
    rows = conn.execute(
        sa.text(
            "SELECT p.id, p.tenant_id, p.type, v.content FROM policy p JOIN policy_version v"
            " ON v.policy_id = p.id AND v.version = p.published_version"
            " WHERE p.is_base AND p.published_version = 1 AND v.created_by IS NULL AND p.type IN :types"
        ).bindparams(sa.bindparam("types", expanding=True)),
        {"types": list(SECURE_PATCH)},
    ).all()
    for policy_id, tenant_id, policy_type, content in rows:
        secured = _overlay(content, SECURE_PATCH[policy_type])
        if secured == content:
            continue
        latest = conn.execute(
            sa.text("SELECT max(version) FROM policy_version WHERE policy_id = :p"), {"p": policy_id}
        ).scalar_one()
        number = latest + 1
        conn.execute(
            sa.text("UPDATE policy_version SET state = 'superseded' WHERE policy_id = :p AND state = 'published'"),
            {"p": policy_id},
        )
        conn.execute(
            sa.text(
                "INSERT INTO policy_version (id, policy_id, tenant_id, version, content, state, note, created_at,"
                " published_at) VALUES (:id, :p, :t, :v, CAST(:c AS jsonb), 'published', :note, :now, :now)"
            ),
            {
                "id": uuid.uuid4(),
                "p": policy_id,
                "t": tenant_id,
                "v": number,
                "c": json.dumps(secured),
                "note": SECURE_NOTE,
                "now": now,
            },
        )
        conn.execute(
            sa.text("UPDATE policy SET published_version = :v, updated_at = :now WHERE id = :p"),
            {"v": number, "now": now, "p": policy_id},
        )


def _published_or_latest(conn: sa.Connection, policy_id: uuid.UUID, published: int | None) -> tuple[Any, bool]:
    if published is not None:
        content = conn.execute(
            sa.text("SELECT content FROM policy_version WHERE policy_id = :p AND version = :v"),
            {"p": policy_id, "v": published},
        ).scalar_one()
        return content, True
    content = conn.execute(
        sa.text("SELECT content FROM policy_version WHERE policy_id = :p ORDER BY version DESC LIMIT 1"),
        {"p": policy_id},
    ).scalar_one()
    return content, False


def _insert_policy(
    conn: sa.Connection,
    tenant_id: uuid.UUID,
    name: str,
    policy_type: str,
    description: str | None,
    priority: int,
    enabled: bool,
    is_base: bool,
    content: Any,
    published: bool,
    note: str,
    now: datetime,
) -> uuid.UUID:
    pid = uuid.uuid4()
    conn.execute(
        sa.text(
            "INSERT INTO policy (id, tenant_id, name, type, device_type, description, priority, enabled, is_base,"
            " published_version, created_at, updated_at) VALUES (:id, :t, :n, :ty, 'workstation', :d, :pr, :en,"
            " :b, :pv, :now, :now)"
        ),
        {
            "id": pid,
            "t": tenant_id,
            "n": name,
            "ty": policy_type,
            "d": description,
            "pr": priority,
            "en": enabled,
            "b": is_base,
            "pv": 1 if published else None,
            "now": now,
        },
    )
    conn.execute(
        sa.text(
            "INSERT INTO policy_version (id, policy_id, tenant_id, version, content, state, note, created_at,"
            " published_at) VALUES (:id, :p, :t, 1, CAST(:c AS jsonb), :s, :note, :now, :pub)"
        ),
        {
            "id": uuid.uuid4(),
            "p": pid,
            "t": tenant_id,
            "c": json.dumps(content),
            "s": "published" if published else "draft",
            "note": note[:500],
            "now": now,
            "pub": now if published else None,
        },
    )
    return pid


def _workstation_policies(conn: sa.Connection, tenant_id: uuid.UUID, now: datetime) -> None:
    taken = set(conn.execute(sa.text("SELECT name FROM policy WHERE tenant_id = :t"), {"t": tenant_id}).scalars())
    bases = conn.execute(
        sa.text(
            "SELECT id, type, published_version FROM policy WHERE tenant_id = :t AND is_base"
            " AND device_type = 'server' AND type IN :types"
        ).bindparams(sa.bindparam("types", expanding=True)),
        {"t": tenant_id, "types": list(WORKSTATION_TYPES)},
    ).all()
    for base_id, policy_type, published in bases:
        content, is_published = _published_or_latest(conn, base_id, published)
        _insert_policy(
            conn,
            tenant_id,
            _unique(OLD_BASE_NAME[policy_type] + WORKSTATION_SUFFIX, taken),
            policy_type,
            WORKSTATION_DESCRIPTION,
            0,
            True,
            True,
            content,
            is_published,
            WORKSTATION_BASE_NOTE,
            now,
        )
    has_workstations = conn.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM device WHERE tenant_id = :t AND state = 'active'"
            " AND (is_server IS FALSE OR (is_server IS NULL AND os = 'windows')))"
        ),
        {"t": tenant_id},
    ).scalar_one()
    if not has_workstations:
        return
    policies = conn.execute(
        sa.text(
            "SELECT id, name, type, description, priority, enabled, published_version FROM policy"
            " WHERE tenant_id = :t AND NOT is_base AND archived_at IS NULL AND device_type = 'server'"
            " AND type IN :types ORDER BY type, priority, created_at, id"
        ).bindparams(sa.bindparam("types", expanding=True)),
        {"t": tenant_id, "types": list(WORKSTATION_TYPES)},
    ).all()
    for pid, name, policy_type, description, priority, enabled, published in policies:
        content, is_published = _published_or_latest(conn, pid, published)
        twin = _insert_policy(
            conn,
            tenant_id,
            _unique(f"{name} (estações)", taken),
            policy_type,
            description,
            priority,
            enabled,
            False,
            content,
            is_published,
            f"Cópia de {name} para estações de trabalho (migração 0042)",
            now,
        )
        conn.execute(
            sa.text(
                "INSERT INTO policy_assignment (id, tenant_id, policy_id, scope, target, created_at)"
                " SELECT gen_random_uuid(), tenant_id, :twin, scope, target, :now FROM policy_assignment"
                " WHERE policy_id = :p"
            ),
            {"twin": twin, "now": now, "p": pid},
        )


def downgrade() -> None:
    conn = op.get_bind()
    conn.execute(sa.text("DELETE FROM policy WHERE device_type = 'workstation'"))
    # the secure-defaults versions of the base policies: version 1 is published again
    rows = conn.execute(
        sa.text(
            "SELECT p.id FROM policy p JOIN policy_version v ON v.policy_id = p.id AND v.version = p.published_version"
            " WHERE p.is_base AND v.note = :note AND v.created_by IS NULL"
        ),
        {"note": SECURE_NOTE},
    ).scalars()
    for policy_id in list(rows):
        conn.execute(
            sa.text("DELETE FROM policy_version WHERE policy_id = :p AND note = :note AND created_by IS NULL"),
            {"p": policy_id, "note": SECURE_NOTE},
        )
        conn.execute(
            sa.text("UPDATE policy_version SET state = 'published' WHERE policy_id = :p AND version = 1"),
            {"p": policy_id},
        )
        conn.execute(sa.text("UPDATE policy SET published_version = 1 WHERE id = :p"), {"p": policy_id})
    for t, old in OLD_BASE_NAME.items():
        conn.execute(
            sa.text("UPDATE policy SET name = :old WHERE is_base AND type = :t AND name = :new"),
            {"new": old + SERVER_SUFFIX, "t": t, "old": old},
        )
    conn.execute(
        sa.text("UPDATE policy SET description = :old WHERE is_base AND description = :new"),
        {"new": SERVER_DESCRIPTION, "old": OLD_BASE_DESCRIPTION},
    )
    op.drop_table("policy_settings")
    op.drop_index("ix_device_group_tenant_id", table_name="device_group")
    op.drop_table("device_group")
    op.drop_index("uq_policy_base", table_name="policy")
    op.create_index("uq_policy_base", "policy", ["tenant_id", "type"], unique=True, postgresql_where=sa.text("is_base"))
    op.drop_constraint("fk_policy_updated_by", "policy", type_="foreignkey")
    op.drop_column("policy", "updated_by")
    op.drop_constraint("ck_policy_device_type", "policy", type_="check")
    op.drop_column("policy", "device_type")
