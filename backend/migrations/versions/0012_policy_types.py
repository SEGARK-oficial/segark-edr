"""policy types, ordered first-match targets, base policies, R4-02 columns

Revision ID: 0012
Revises: 0011
Create Date: 2026-10-22 12:00:00.000000

Upgrade:

* ``policy.kind`` (one agent chunk kind) becomes ``policy.type`` (threat_protection, data_collection,
  exclusions, isolation), plus ``priority`` (1 = top, first match wins), ``enabled``, ``is_base`` and
  ``updated_at``; one base policy per tenant and type (partial unique index).
* ``policy_assignment`` holds targets: ``all`` (was ``tenant``), ``device``, ``group`` and the new
  ``tag``; the per-assignment priority moves to the policy.
* ``policy_version`` records who asked for the publication and who rejected it (R4-02).
* Existing rows are converted: each old policy becomes a policy of the type that contains its chunk.
  The part it defined is converted exactly (absent flags meant "off"); the parts of the new type it
  did not define take the recommended values. An old ``feature_flags`` policy that also set telemetry
  flags gets a twin ``data_collection`` policy ("<name> (telemetria)") with the same targets. Per
  type, policies are ordered by their old precedence (device > group > tenant, then priority).
* Every tenant gets its four base policies, published, with the recommended values below (frozen
  here on purpose: later changes to the recommended values must not change what this migration did).

Downgrade is lossy by nature (the old model has one chunk kind per policy): base policies are removed,
each policy keeps only its main chunk (threat_protection -> feature_flags, data_collection ->
data_collection, exclusions -> allowlists, isolation -> isolation_exceptions), tag targets are dropped.
"""

import copy
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TYPES = ("threat_protection", "data_collection", "exclusions", "isolation")
KIND_TO_TYPE = {
    "feature_flags": "threat_protection",
    "antimalware": "threat_protection",
    "data_collection": "data_collection",
    "allowlists": "exclusions",
    "isolation_exceptions": "isolation",
}
TYPE_TO_KIND = {
    "threat_protection": "feature_flags",
    "data_collection": "data_collection",
    "exclusions": "allowlists",
    "isolation": "isolation_exceptions",
}
BASE_NAME = {
    "threat_protection": "Política base — Proteção contra ameaças",
    "data_collection": "Política base — Coleta de dados e investigação",
    "exclusions": "Política base — Exclusões",
    "isolation": "Política base — Isolamento",
}
BASE_DESCRIPTION = "Aplica-se a todos os dispositivos quando nenhuma outra política do tipo se aplica."
TP_FLAGS = (
    "onaccess.enabled",
    "onaccess.block",
    "onaccess.process_termination",
    "response.kill_enabled",
    "response.kill_enforce",
    "isolation.auto_enabled",
)
DC_FLAGS = ("telemetry.tables.file_events", "telemetry.tables.network_connections", "telemetry.tables.dns_events")
SCOPE_RANK = {"device": 0, "group": 1, "tenant": 2}
_TABLE_DEFAULTS = {
    "process_events": (200, None),
    "file_events": (200, 10),
    "network_connections": (200, 30),
    "dns_events": (200, 10),
    "account_events": (50, None),
    "security_policy_events": (50, None),
    "container_events": (50, None),
}
_FILE_PATHS = [
    "/etc/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/boot/",
    "/root/",
    "/var/spool/cron/",
    "/home/*/.ssh/",
]


def _tables() -> dict[str, dict[str, Any]]:
    out = {}
    for name, (rate, window) in _TABLE_DEFAULTS.items():
        cfg: dict[str, Any] = {"enabled": True, "datafeed": True, "max_rate_per_sec": rate}
        if window is not None:
            cfg["window_secs"] = window
        if name == "file_events":
            cfg["paths"] = list(_FILE_PATHS)
        out[name] = cfg
    return out


RECOMMENDED: dict[str, dict[str, Any]] = {
    "threat_protection": {
        "flags": {
            "onaccess.enabled": True,
            "onaccess.block": True,
            "onaccess.process_termination": True,
            "response.kill_enabled": True,
            "response.kill_enforce": True,
            "isolation.auto_enabled": False,
        },
        "antimalware": {
            "v": 1,
            "scheduled": {
                "enabled": False,
                "name": "scheduled",
                "days": ["saturday"],
                "time": "02:00",
                "paths": ["/"],
                "exclusions": [],
                "scan_archives": False,
                "detect_puas": False,
            },
            "on_demand_exclusions": [],
            "pua": {"enabled": True, "approved": []},
        },
    },
    "data_collection": {
        "flags": {k: True for k in DC_FLAGS},
        "collection": {"v": 1, "tables": _tables()},
        "scheduled_queries": {"mode": "agent_default", "overrides": {}, "custom": []},
    },
    "exclusions": {
        "allowlists": {
            "v": 1,
            "onaccess_path_exclusions": [],
            "sha256_allow": [],
            "path_allow": [],
            "collection_exclusions": {"processes": [], "paths": []},
        }
    },
    "isolation": {"isolation_exceptions": {"v": 1, "exclusions": []}},
}


def _rec(policy_type: str) -> dict[str, Any]:
    return copy.deepcopy(RECOMMENDED[policy_type])


# ------------------------------------------------------------------------------ content conversion


def _flags_tp(old: dict[str, Any]) -> dict[str, bool]:
    # the old chunk meant "off" for an absent flag; onaccess.enabled is forced on by the package anyway
    return {k: (True if k == "onaccess.enabled" and k not in old else bool(old.get(k, False))) for k in TP_FLAGS}


def _antimalware(old: dict[str, Any]) -> dict[str, Any]:
    rec = _rec("threat_protection")["antimalware"]
    out = {"v": 1, "scheduled": rec["scheduled"], "on_demand_exclusions": list(old.get("on_demand_exclusions") or [])}
    if isinstance(old.get("scheduled"), dict):
        # the old schema's own defaults for a present "scheduled" object
        scheduled = {
            "enabled": True,
            "name": "scheduled",
            "paths": ["/"],
            "exclusions": [],
            "scan_archives": False,
            "detect_puas": False,
        }
        scheduled.update(old["scheduled"])
        out["scheduled"] = scheduled
    out["pua"] = {"enabled": False, "approved": [], **old["pua"]} if isinstance(old.get("pua"), dict) else rec["pua"]
    return out


def _collection(old: dict[str, Any]) -> dict[str, Any]:
    out = {"v": 1, "tables": _tables()}
    for name, cfg in (old.get("tables") or {}).items():
        if name in out["tables"] and isinstance(cfg, dict):
            out["tables"][name].update({k: v for k, v in cfg.items() if v is not None})
    for key in ("daily_upload_limit_mb", "journal_size_limit_mb"):
        if old.get(key) is not None:
            out[key] = old[key]
    return out


def _allowlists(old: dict[str, Any]) -> dict[str, Any]:
    out = _rec("exclusions")["allowlists"]
    for key in ("onaccess_path_exclusions", "sha256_allow", "path_allow"):
        out[key] = list(old.get(key) or [])
    ce = old.get("collection_exclusions") or {}
    out["collection_exclusions"] = {"processes": list(ce.get("processes") or []), "paths": list(ce.get("paths") or [])}
    return out


def _isolation(old: dict[str, Any]) -> dict[str, Any]:
    rules = [
        {
            "cidr": e["cidr"],
            "direction": e.get("direction") or "both",
            "tcp_ports": list(e.get("tcp_ports") or []),
            "udp_ports": list(e.get("udp_ports") or []),
        }
        for e in old.get("exclusions") or []
        if isinstance(e, dict) and "cidr" in e
    ]
    return {"v": 1, "exclusions": rules}


def convert_content(kind: str, old: dict[str, Any]) -> dict[str, Any]:
    """Old chunk content of ``kind`` -> new content of the type that contains it."""
    old = old or {}
    if kind == "feature_flags":
        return {"flags": _flags_tp(old), "antimalware": _rec("threat_protection")["antimalware"]}
    if kind == "antimalware":
        return {"flags": _rec("threat_protection")["flags"], "antimalware": _antimalware(old)}
    if kind == "data_collection":
        rec = _rec("data_collection")
        return {"flags": rec["flags"], "collection": _collection(old), "scheduled_queries": rec["scheduled_queries"]}
    if kind == "allowlists":
        return {"allowlists": _allowlists(old)}
    return {"isolation_exceptions": _isolation(old)}


def telemetry_twin(old: dict[str, Any]) -> dict[str, Any]:
    rec = _rec("data_collection")
    rec["flags"] = {k: bool((old or {}).get(k, False)) for k in DC_FLAGS}
    return rec


# ------------------------------------------------------------------------------ upgrade


def _now() -> datetime:
    return datetime.now(UTC)


def _insert_policy(bind: sa.Connection, row: dict[str, Any]) -> None:
    bind.execute(
        sa.text(
            "INSERT INTO policy (id, tenant_id, name, type, description, priority, enabled, is_base, published_version,"
            " created_by, created_at, updated_at, archived_at) VALUES (:id, :tenant_id, :name, :type, :description,"
            " :priority, :enabled, :is_base, :published_version, :created_by, :created_at, :updated_at, :archived_at)"
        ),
        row,
    )


def _insert_version(bind: sa.Connection, row: dict[str, Any]) -> None:
    bind.execute(
        sa.text(
            "INSERT INTO policy_version (id, policy_id, tenant_id, version, content, state, note, created_by,"
            " created_at, approved_by, published_at) VALUES (:id, :policy_id, :tenant_id, :version,"
            " CAST(:content AS jsonb), :state, :note, :created_by, :created_at, :approved_by, :published_at)"
        ),
        {**row, "content": json.dumps(row["content"])},
    )


def _unique_name(taken: set[tuple[Any, str]], tenant_id: Any, name: str) -> str:
    candidate, n = name[:128], 2
    while (tenant_id, candidate) in taken:
        suffix = f" ({n})"
        candidate, n = name[: 128 - len(suffix)] + suffix, n + 1
    taken.add((tenant_id, candidate))
    return candidate


def _convert(bind: sa.Connection) -> None:
    policies = bind.execute(
        sa.text(
            "SELECT id, tenant_id, name, kind, description, published_version, created_by, created_at, archived_at"
            " FROM policy"
        )
    ).mappings()
    policies = [dict(p) for p in policies]
    versions: dict[Any, list[dict[str, Any]]] = {}
    for v in bind.execute(
        sa.text(
            "SELECT id, policy_id, tenant_id, version, content, state, note, created_by, created_at, approved_by,"
            " published_at FROM policy_version ORDER BY version"
        )
    ).mappings():
        versions.setdefault(v["policy_id"], []).append(dict(v))
    assignments: dict[Any, list[dict[str, Any]]] = {}
    for a in bind.execute(
        sa.text(
            "SELECT id, tenant_id, policy_id, scope, target, priority, created_by, created_at FROM policy_assignment"
        )
    ).mappings():
        assignments.setdefault(a["policy_id"], []).append(dict(a))
    taken = {(p["tenant_id"], p["name"]) for p in policies}
    ordering: list[tuple[Any, str, tuple[Any, ...], Any]] = []  # (tenant, type, sort key, policy id)

    def sort_key(p: dict[str, Any]) -> tuple[Any, ...]:
        ranks = [(SCOPE_RANK.get(a["scope"], 3), a["priority"]) for a in assignments.get(p["id"], [])]
        return (p["archived_at"] is not None, min(ranks) if ranks else (9, 0), str(p["id"]))

    for p in policies:
        policy_type = KIND_TO_TYPE[p["kind"]]
        bind.execute(sa.text("UPDATE policy SET type = :t WHERE id = :id"), {"t": policy_type, "id": p["id"]})
        for v in versions.get(p["id"], []):
            bind.execute(
                sa.text("UPDATE policy_version SET content = CAST(:c AS jsonb) WHERE id = :id"),
                {"c": json.dumps(convert_content(p["kind"], v["content"])), "id": v["id"]},
            )
        ordering.append((p["tenant_id"], policy_type, sort_key(p), p["id"]))
        old_versions = versions.get(p["id"], [])
        if p["kind"] == "feature_flags" and any(k in (v["content"] or {}) for v in old_versions for k in DC_FLAGS):
            twin_id = uuid.uuid4()
            _insert_policy(
                bind,
                {
                    "id": twin_id,
                    "tenant_id": p["tenant_id"],
                    "name": _unique_name(taken, p["tenant_id"], f"{p['name']} (telemetria)"),
                    "type": "data_collection",
                    "description": p["description"],
                    "priority": 0,
                    "enabled": True,
                    "is_base": False,
                    "published_version": p["published_version"],
                    "created_by": p["created_by"],
                    "created_at": p["created_at"],
                    "updated_at": p["created_at"],
                    "archived_at": p["archived_at"],
                },
            )
            for v in old_versions:
                _insert_version(
                    bind,
                    {
                        **v,
                        "id": uuid.uuid4(),
                        "policy_id": twin_id,
                        "content": telemetry_twin(v["content"]),
                    },
                )
            for a in assignments.get(p["id"], []):
                bind.execute(
                    sa.text(
                        "INSERT INTO policy_assignment (id, tenant_id, policy_id, scope, target, priority, created_by,"
                        " created_at) VALUES (:id, :tenant_id, :policy_id, :scope, :target, :priority, :created_by,"
                        " :created_at)"
                    ),
                    {**a, "id": uuid.uuid4(), "policy_id": twin_id},
                )
            ordering.append((p["tenant_id"], "data_collection", sort_key(p), twin_id))
    groups: dict[tuple[Any, str], list[tuple[tuple[Any, ...], Any]]] = {}
    for tenant_id, policy_type, key, policy_id in ordering:
        groups.setdefault((tenant_id, policy_type), []).append((key, policy_id))
    for members in groups.values():
        for priority, (_key, policy_id) in enumerate(sorted(members, key=lambda m: m[0]), start=1):
            bind.execute(sa.text("UPDATE policy SET priority = :p WHERE id = :id"), {"p": priority, "id": policy_id})
    bind.execute(sa.text("UPDATE policy_assignment SET scope = 'all', target = '' WHERE scope = 'tenant'"))


def _create_bases(bind: sa.Connection) -> None:
    taken = {(r[0], r[1]) for r in bind.execute(sa.text("SELECT tenant_id, name FROM policy"))}
    tenants = bind.execute(sa.text("SELECT id FROM tenant WHERE purged_at IS NULL")).scalars().all()
    now = _now()
    for tenant_id in tenants:
        existing = set(
            bind.execute(
                sa.text("SELECT type FROM policy WHERE tenant_id = :t AND is_base"), {"t": tenant_id}
            ).scalars()
        )
        for policy_type in TYPES:
            if policy_type in existing:
                continue
            policy_id = uuid.uuid4()
            _insert_policy(
                bind,
                {
                    "id": policy_id,
                    "tenant_id": tenant_id,
                    "name": _unique_name(taken, tenant_id, BASE_NAME[policy_type]),
                    "type": policy_type,
                    "description": BASE_DESCRIPTION,
                    "priority": 0,
                    "enabled": True,
                    "is_base": True,
                    "published_version": 1,
                    "created_by": None,
                    "created_at": now,
                    "updated_at": now,
                    "archived_at": None,
                },
            )
            _insert_version(
                bind,
                {
                    "id": uuid.uuid4(),
                    "policy_id": policy_id,
                    "tenant_id": tenant_id,
                    "version": 1,
                    "content": _rec(policy_type),
                    "state": "published",
                    "note": "Valores recomendados",
                    "created_by": None,
                    "created_at": now,
                    "approved_by": None,
                    "published_at": now,
                },
            )


def upgrade() -> None:
    bind = op.get_bind()
    op.add_column("policy", sa.Column("type", sa.String(length=32), nullable=True))
    op.add_column("policy", sa.Column("priority", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("policy", sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column("policy", sa.Column("is_base", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("policy", sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("policy_version", sa.Column("publish_requested_by", sa.UUID(), nullable=True))
    op.add_column("policy_version", sa.Column("publish_requested_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("policy_version", sa.Column("rejected_by", sa.UUID(), nullable=True))
    op.add_column("policy_version", sa.Column("rejected_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("policy_version", sa.Column("reject_reason", sa.Text(), nullable=True))
    op.create_foreign_key(
        "fk_policy_version_publish_requested_by",
        "policy_version",
        "app_user",
        ["publish_requested_by"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "fk_policy_version_rejected_by", "policy_version", "app_user", ["rejected_by"], ["id"], ondelete="SET NULL"
    )
    op.alter_column("policy_assignment", "target", type_=sa.String(length=200), existing_type=sa.String(length=128))
    op.drop_constraint("ck_policy_assignment_scope", "policy_assignment", type_="check")
    op.drop_constraint("ck_policy_kind", "policy", type_="check")
    op.alter_column("policy", "kind", nullable=True, existing_type=sa.String(length=32))  # twins have none

    _convert(bind)

    bind.execute(sa.text("UPDATE policy SET updated_at = created_at WHERE updated_at IS NULL"))
    op.alter_column("policy", "type", nullable=False, existing_type=sa.String(length=32))
    op.alter_column("policy", "updated_at", nullable=False, existing_type=sa.DateTime(timezone=True))
    op.alter_column("policy", "priority", server_default=None, existing_type=sa.Integer())
    op.alter_column("policy", "enabled", server_default=None, existing_type=sa.Boolean())
    op.alter_column("policy", "is_base", server_default=None, existing_type=sa.Boolean())
    op.drop_column("policy", "kind")
    op.drop_column("policy_assignment", "priority")
    op.create_check_constraint(
        "ck_policy_type", "policy", "type in ('threat_protection','data_collection','exclusions','isolation')"
    )
    op.create_check_constraint(
        "ck_policy_assignment_scope", "policy_assignment", "scope in ('all','device','group','tag')"
    )
    op.create_index("uq_policy_base", "policy", ["tenant_id", "type"], unique=True, postgresql_where=sa.text("is_base"))
    _create_bases(bind)


# ------------------------------------------------------------------------------ downgrade


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DELETE FROM policy WHERE is_base"))
    op.drop_index("uq_policy_base", table_name="policy")
    op.drop_constraint("ck_policy_type", "policy", type_="check")
    op.drop_constraint("ck_policy_assignment_scope", "policy_assignment", type_="check")
    op.add_column("policy", sa.Column("kind", sa.String(length=32), nullable=True))
    op.add_column("policy_assignment", sa.Column("priority", sa.Integer(), nullable=False, server_default="100"))
    rows = bind.execute(sa.text("SELECT id, type, priority FROM policy")).mappings().all()
    for p in rows:
        kind = TYPE_TO_KIND[p["type"]]
        bind.execute(sa.text("UPDATE policy SET kind = :k WHERE id = :id"), {"k": kind, "id": p["id"]})
        bind.execute(
            sa.text("UPDATE policy_assignment SET priority = :p WHERE policy_id = :id"),
            {"p": max(0, min(10_000, p["priority"] or 100)), "id": p["id"]},
        )
        part = {
            "feature_flags": "flags",
            "data_collection": "collection",
            "allowlists": "allowlists",
            "isolation_exceptions": "isolation_exceptions",
        }[kind]
        for v in bind.execute(
            sa.text("SELECT id, content FROM policy_version WHERE policy_id = :id"), {"id": p["id"]}
        ).mappings():
            old = (v["content"] or {}).get(part) or ({} if kind == "feature_flags" else {"v": 1})
            if kind == "feature_flags" and not old:
                old = {"onaccess.enabled": True}  # the old schema refuses an empty flags object
            bind.execute(
                sa.text("UPDATE policy_version SET content = CAST(:c AS jsonb) WHERE id = :id"),
                {"c": json.dumps(old), "id": v["id"]},
            )
    bind.execute(sa.text("DELETE FROM policy_assignment WHERE scope = 'tag'"))
    bind.execute(sa.text("UPDATE policy_assignment SET scope = 'tenant', target = '' WHERE scope = 'all'"))
    op.alter_column("policy", "kind", nullable=False, existing_type=sa.String(length=32))
    op.alter_column("policy_assignment", "priority", server_default=None, existing_type=sa.Integer())
    op.alter_column("policy_assignment", "target", type_=sa.String(length=128), existing_type=sa.String(length=200))
    op.create_check_constraint(
        "ck_policy_kind",
        "policy",
        "kind in ('feature_flags','data_collection','antimalware','allowlists','isolation_exceptions')",
    )
    op.create_check_constraint(
        "ck_policy_assignment_scope", "policy_assignment", "scope in ('tenant','group','device')"
    )
    op.drop_constraint("fk_policy_version_rejected_by", "policy_version", type_="foreignkey")
    op.drop_constraint("fk_policy_version_publish_requested_by", "policy_version", type_="foreignkey")
    for column in ("reject_reason", "rejected_at", "rejected_by", "publish_requested_at", "publish_requested_by"):
        op.drop_column("policy_version", column)
    for column in ("updated_at", "is_base", "enabled", "priority", "type"):
        op.drop_column("policy", column)
