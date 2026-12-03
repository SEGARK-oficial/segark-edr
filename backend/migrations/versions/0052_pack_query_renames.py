"""Linux default query pack of the agent's current repository: the 14 renamed queries in stored versions

Revision ID: 0052
Revises: 0051
Create Date: 2026-11-17 12:00:00.000000

``data/agent_default_pack.json`` is now the pack of ``SEGARK-oficial/segark-edr-agent`` (the agent left the archived
``Linux-Agent`` repository). The agent rewrote the 14 queries it had taken from a reference pack and renamed them
(agent ``docs/MIGRATION.md`` §3; ids ``schedule/*`` and four other prefixes became ``linux/*``). A key of
``scheduled_queries.overrides`` is a query NAME, so a stored data collection version that names a former query would
no longer validate nor compile. Upgrade, on every data collection version (any state, so an older version can still
be published again):

* each override key with a former name gets the current name, same setting. If the current name is also there (not
  possible with the code before this revision, which refused names outside the pack), its setting is kept;
* a custom query whose name is now a pack query name (allowed before: it was not a pack name then) is renamed
  ``<name>_custom`` (``_custom2``, ... if that is taken too): pack and custom names must be unique.

The code also reads a former name as the current one (``openedr.policy.pack.canonical_overrides``), so content that
comes in later with a former name (an export, an API client) keeps working.

Downgrade: override keys go back to the former names (the code of revision 0051 knows only those). Renamed custom
queries keep the new name (still valid for that code).
"""

import json
from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op

revision: str = "0052"
down_revision: str | None = "0051"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# openedr.policy.pack.LEGACY_QUERY_NAMES, frozen: a migration never follows later code changes. Former name -> current.
RENAMED: dict[str, str] = {
    "arp_cache": "net_arp_neighbors",
    "chrome_extensions": "persist_browser_extensions",
    "deb_packages": "inv_deb_packages",
    "disk_encryption_linux": "comp_disk_encryption_status",
    "listening_ports": "net_tcp_listeners_non_loopback",
    "network_interfaces": "net_interface_addresses",
    "open_sockets": "net_process_remote_connections",
    "rpm_packages": "inv_rpm_packages",
    "user_accounts": "priv_local_accounts",
    "authentication_activity_linux": "priv_authentication_events",
    "linux_packages_with_install_times": "inv_packages_with_install_time",
    "linux_packages_without_install_times": "inv_packages_without_install_time",
    "running_processes_linux_events": "exec_process_start_events",
    "user_events_linux": "priv_login_session_events",
}


def _rename_overrides(overrides: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    out = {name: setting for name, setting in overrides.items() if name not in mapping}
    for name, setting in overrides.items():
        if name in mapping and mapping[name] not in out:
            out[mapping[name]] = setting
    return dict(sorted(out.items()))  # stored sorted, as types.normalise_content writes it


def _rename_custom(custom: list[Any], taken: set[str]) -> list[Any]:
    used = taken | {q.get("name") for q in custom if isinstance(q, dict)}
    out = []
    for q in custom:
        if isinstance(q, dict) and q.get("name") in taken:
            base = f"{q['name']}_custom"
            name, n = base, 1
            while name in used:
                n += 1
                name = f"{base}{n}"
            used.add(name)
            q = {**q, "name": name}
        out.append(q)
    return out


def _rewrite(mapping: dict[str, str], rename_custom: bool) -> None:
    conn = op.get_bind()
    rows = conn.execute(
        sa.text(
            "SELECT v.id, v.content FROM policy_version v JOIN policy p ON p.id = v.policy_id"
            " WHERE p.type = 'data_collection'"
        )
    ).mappings()
    for row in list(rows):
        content = row["content"]
        sq = content.get("scheduled_queries") if isinstance(content, dict) else None
        if not isinstance(sq, dict):
            continue
        new_sq = dict(sq)
        if isinstance(sq.get("overrides"), dict) and any(name in mapping for name in sq["overrides"]):
            new_sq["overrides"] = _rename_overrides(sq["overrides"], mapping)
        if rename_custom and isinstance(sq.get("custom"), list):
            new_sq["custom"] = _rename_custom(sq["custom"], set(mapping.values()))
        if new_sq != sq:
            conn.execute(
                sa.text("UPDATE policy_version SET content = CAST(:c AS jsonb) WHERE id = :id"),
                {"c": json.dumps({**content, "scheduled_queries": new_sq}), "id": row["id"]},
            )


def upgrade() -> None:
    _rewrite(RENAMED, rename_custom=True)


def downgrade() -> None:
    _rewrite({current: former for former, current in RENAMED.items()}, rename_custom=False)
