"""Scheduled queries: the agents' default packs and the ``telemetry_pack`` chunk the platform builds from them.

``data/agent_default_pack.json`` is the Linux agent's ``crates/linux/10_remote_actions_and_telemetry_pipeline/packs/
default-pack.json`` (repository ``segark-edr-agent``, branch ``feat/governanca-ia-conversas`` at ``c0c0287``, the
conversations on top of the joint check of phases 4A, 4B, 5 and 2W; the pack is the same as ``6f628c7``, sha256
4a93b760…; before it ``feat/governanca-ia-3a`` at ``f8f8f0e``, sha256
3849b6e9…, and the ATT&CK v20.1 migration at 44701b5, sha256 9971cffb…) vendored unchanged: 115 Linux queries in
the agent's own pack format (``openedr-pack/1``; see "Format name" below), every id ``linux/<name>``, their ``mitre`` in
ATT&CK v20.1 (the editor's catalog normalizes an older pack's ids). Re-vendor it from the agent's ``main`` when its PR
#270 is merged (the content must come out the same).

Gated queries (``GATED_TABLES``, ``pack_gates``): some read tables that only agents of the AI governance phases have
(``inv_ai_asset_changes`` and ``inv_ai_inventory_health``, phase 2A; ``exec_ai_tool_calls`` (60 s) and
``inv_ai_governance_coverage`` (3600 s), phase 3A; any query on ``exec_trust_learned``, phase 4B). A ``telemetry_pack``
replaces the agent's pack and the agent refuses the WHOLE policy when one SQL names a table its engine lacks, so the
chunk of a device leaves out every query (default or custom) that reads a table its agent does not announce: the 2A
tables (and the 1b/1c inventory tables) need ``<policy aiInstanceContainment>`` or ``<policy aiGovernance>`` ≥ 1, the
3A tables ``aiGovernance`` ≥ 1, the 4B learned set ``appControlPolicyVersions`` with 3. An older agent
therefore keeps receiving the same bytes it received with the 110-query pack.
``data/agent_default_pack_windows.json`` is the Windows agent's
``crates/windows/22_live_query/packs/default-pack-windows.json`` vendored unchanged: 12 queries named
``windows_*`` (the two packs' names are disjoint). A ``telemetry_pack`` chunk REPLACES the pack the agent
runs, so the platform sends one only when a data collection policy asks for custom scheduled queries; it is
the agent's default pack with per-query overrides (enabled, interval) plus the tenant's own queries of
that platform.

The chunk is built per OS (``build_telemetry_pack(..., os_name)``) and a device only ever receives its own
OS's pack (``compiler.compile_device``): the Linux agent schedules every enabled and supported entry
whatever its ``platform`` and refuses the WHOLE policy if one SQL fails on its engine, so a Linux pack
never carries a Windows entry. The Windows agent schedules entries whose platform is ``windows``, ``all``,
``any`` or empty, validates each against its own schema and refuses the whole policy the same way; the
Windows pack carries only the Windows default pack and the custom queries with ``platform: windows``.

Limits mirrored from the agents (Linux ``14_agent_daemon/policy.rs:365-390``; ``pack.rs:87-178``; the
Windows agent applies the same ones), counted per OS:

* at most 256 scheduled queries (enabled and supported);
* names ``[A-Za-z0-9_.-]{1,64}``, unique (across both packs and every custom query); ids unique;
* SQL at most 4096 bytes and a single read-only statement;
* interval between 5 s and 7 days.

Format name: ``FORMAT`` (``openedr-pack/1``) is the renamed format. Agents built after the rename read both
names and announce ``<policy packFormat="openedr-pack/1">`` in ``computerStatus``; agents built before it read
only ``LEGACY_FORMAT``. So a chunk carries ``FORMAT`` only for an agent that announces it (``pack_format_for``,
``build_telemetry_pack(..., fmt)``) and ``LEGACY_FORMAT`` otherwise: the bytes an older agent receives do not
change. Both names are accepted on input (a re-vendored pack, a stored chunk).

Renamed queries: the agent rewrote the 14 queries it had taken from a reference pack (SQL written again from
their purpose, same interval, mode and denylist) and gave them ``linux/*`` ids (agent ``docs/MIGRATION.md`` §3).
``LEGACY_QUERY_IDS``/``LEGACY_QUERY_NAMES`` map each former id/name to the current one. A key of
``scheduled_queries.overrides`` is a query NAME: a former name is read as the current one (``canonical_overrides``,
on save and when a stored version is compiled), migration 0052 rewrote the stored versions, both names of one
query in the same object are refused, and a former name stays reserved (no custom query may take it). The feed
names change with the names (the feed is the bare query name).

The agents compile every SQL against their SQLite engine and refuse the whole policy if one fails; this
module cannot run those engines, so ``check_read_only_sql`` is a conservative mirror: one SELECT/WITH
statement, no write/DDL/ATTACH/PRAGMA keyword, and every table after FROM/JOIN one of the agent's tables
(Linux: its 78 tables or ``json_each``; Windows: the 17 tables of ``data/livequery_tables_windows.json``)
or a CTE. A Windows SQL is also compiled against the Windows schema with the agent's function allowlist
(``livediscover.lint``), which catches unknown columns and functions.
"""

import copy
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from openedr import attack

# The pack format name. FORMAT is what the platform emits to an agent that announces it (``<policy packFormat>``);
# LEGACY_FORMAT (the name before the agent rename to OpenEDR) is what every agent built before the rename reads,
# so an agent that does not announce FORMAT keeps receiving it. Both are accepted on input.
FORMAT = "openedr-pack/1"
LEGACY_FORMAT = "myproj-pack/1"
ACCEPTED_FORMATS = (FORMAT, LEGACY_FORMAT)
MAX_PACK_QUERIES = 256
MIN_INTERVAL = 5
MAX_INTERVAL = 7 * 86_400
MAX_SQL_BYTES = 4096
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# The 14 queries the agent rewrote (segark-edr-agent docs/MIGRATION.md §3): (former id, former name, current id).
# The current name is the part of the id after "linux/". Two former ids end in "/linux_packages" but their names
# were distinct, so names are listed explicitly.
_RENAMED: tuple[tuple[str, str, str], ...] = (
    ("schedule/arp_cache", "arp_cache", "linux/net_arp_neighbors"),
    ("schedule/chrome_extensions", "chrome_extensions", "linux/persist_browser_extensions"),
    ("schedule/deb_packages", "deb_packages", "linux/inv_deb_packages"),
    ("schedule/disk_encryption_linux", "disk_encryption_linux", "linux/comp_disk_encryption_status"),
    ("schedule/listening_ports", "listening_ports", "linux/net_tcp_listeners_non_loopback"),
    ("schedule/network_interfaces", "network_interfaces", "linux/net_interface_addresses"),
    ("schedule/open_sockets", "open_sockets", "linux/net_process_remote_connections"),
    ("schedule/rpm_packages", "rpm_packages", "linux/inv_rpm_packages"),
    ("schedule/user_accounts", "user_accounts", "linux/priv_local_accounts"),
    (
        "auth_events_query_enabled_linux/authentication_activity_linux",
        "authentication_activity_linux",
        "linux/priv_authentication_events",
    ),
    (
        "edr_with_deb_package_install_times/linux_packages",
        "linux_packages_with_install_times",
        "linux/inv_packages_with_install_time",
    ),
    (
        "edr_without_deb_package_install_times/linux_packages",
        "linux_packages_without_install_times",
        "linux/inv_packages_without_install_time",
    ),
    (
        "process_events_query_enabled_linux/running_processes_linux_events",
        "running_processes_linux_events",
        "linux/exec_process_start_events",
    ),
    ("user_events_query_enabled_linux/user_events_linux", "user_events_linux", "linux/priv_login_session_events"),
)
LEGACY_QUERY_IDS: dict[str, str] = {old_id: new_id for old_id, _, new_id in _RENAMED}
LEGACY_QUERY_NAMES: dict[str, str] = {old_name: new_id.split("/", 1)[1] for _, old_name, new_id in _RENAMED}
_DATA = Path(__file__).resolve().parent.parent / "data"
PACK_PATH = _DATA / "agent_default_pack.json"
WINDOWS_PACK_PATH = _DATA / "agent_default_pack_windows.json"
WINDOWS_TABLES_PATH = _DATA / "livequery_tables_windows.json"
OS_NAMES = ("linux", "windows")
_PACK_PATHS = {"linux": PACK_PATH, "windows": WINDOWS_PACK_PATH}

CATEGORIES: dict[str, str] = {
    "persistence": "Persistência",
    "execution": "Execução",
    "network": "Rede",
    "privilege": "Privilégios",
    "evasion": "Evasão de defesa",
    "inventory": "Inventário",
    "compliance": "Conformidade",
    "containers": "Contêineres",
    "custom": "Personalizada",
}

# The agent's LiveQuery tables (10_.../tables/registry.rs, plus the 9 event tables and pragma_table_info;
# data/livequery_tables.json records the agent commit it was generated from): the only names a pack query may read.
AGENT_TABLES = frozenset(
    {
        "account_events",
        "ai_asset_changes",
        "ai_assets",
        "ai_governance_coverage",
        "ai_governance_status",
        "ai_instructions",
        "ai_inventory_health",
        "ai_mcp_servers",
        "ai_model_files",
        "ai_network_attribution",
        "ai_tool_calls",
        "app_executions",
        "apparmor_profiles",
        "applications",
        "arp_cache",
        "authorized_keys",
        "block_devices",
        "chrome_extensions",
        "container_events",
        "cpu_info",
        "cron_jobs",
        "crontab",
        "deb_package_install_times",
        "deb_packages",
        "disk_encryption",
        "dns_events",
        "dns_resolvers",
        "docker_containers",
        "docker_images",
        "etc_hosts",
        "exec_trust_learned",
        "file",
        "file_capabilities",
        "file_events",
        "grep",
        "group_members",
        "groups",
        "hash",
        "interface_addresses",
        "interface_details",
        "kernel_info",
        "kernel_modules",
        "known_hosts",
        "last",
        "ld_so_preload",
        "listening_ports",
        "log_files",
        "logged_in_users",
        "memory_info",
        "mounts",
        "network_connections",
        "npm_packages",
        "open_sockets",
        "os_version",
        "pci_devices",
        "persistence_files",
        "pragma_table_info",
        "process_envs",
        "process_events",
        "process_memory_map",
        "process_namespaces",
        "process_open_sockets",
        "process_security",
        "processes",
        "python_packages",
        "routes",
        "rpm_packages",
        "security_policy_events",
        "selinux_settings",
        "sensitive_files",
        "shadow_status",
        "shell_history",
        "ssh_key_files",
        "sshd_config",
        "startup_items",
        "sudoers",
        "suid_bin",
        "suid_binaries",
        "sysctl",
        "sysfs_modules",
        "syslog_events",
        "system_info",
        "systemd_service_exec",
        "systemd_timers",
        "systemd_units",
        "unix_listeners",
        "uptime",
        "usb_devices",
        "user_events",
        "users",
        "vscode_extensions",
    }
)
TABLE_FUNCTIONS = frozenset({"json_each", "json_tree"})
# Tables that only agents of the app control and AI governance phases have (agent ``feat/governanca-ia-3a``, PR #270,
# not on the agent's ``main`` yet), and the announcement that proves them (``pack_gates``). A query reading one of them
# never reaches an agent without the gate: the agent would refuse the whole policy (unknown table in a pack SQL).
GATE_AI_INVENTORY = "ai_inventory"  # phases 1b, 1c and 2A: <policy aiInstanceContainment> (d0e81bf) or aiGovernance
GATE_AI_GOVERNANCE = "ai_governance"  # phase 3A: <policy aiGovernance> (9f58b98)
# phase 4B (confiança no exec, contract confianca-exec.md §4.3): the learned set exists in agents that read the v3
# app_control policy (<policy appControlPolicyVersions> with 3).
GATE_EXEC_TRUST = "exec_trust"
# Fase 4A (agente feat/governanca-ia-4a): a atribuição de rede (`ai_network_attribution`) só em quem anuncia
# <policy aiNetworkAttribution> >= 1; um agente da 3A sem a tabela recusaria o pacote inteiro.
GATE_AI_NETWORK = "ai_network"
ALL_GATES = frozenset({GATE_AI_INVENTORY, GATE_AI_GOVERNANCE, GATE_EXEC_TRUST, GATE_AI_NETWORK})
GATED_TABLES: dict[str, str] = {
    "applications": GATE_AI_INVENTORY,
    "app_executions": GATE_AI_INVENTORY,
    "ai_mcp_servers": GATE_AI_INVENTORY,
    "ai_model_files": GATE_AI_INVENTORY,
    "ai_instructions": GATE_AI_INVENTORY,
    "ai_assets": GATE_AI_INVENTORY,
    "ai_inventory_health": GATE_AI_INVENTORY,
    "ai_asset_changes": GATE_AI_INVENTORY,
    "ai_tool_calls": GATE_AI_GOVERNANCE,
    "ai_governance_status": GATE_AI_GOVERNANCE,
    "ai_governance_coverage": GATE_AI_GOVERNANCE,
    "exec_trust_learned": GATE_EXEC_TRUST,
    "ai_network_attribution": GATE_AI_NETWORK,
}


def _policy_attr_int(status_snapshot: dict[str, Any] | None, name: str) -> int:
    policy = (status_snapshot or {}).get("policy")
    raw = policy.get(name) if isinstance(policy, dict) else None
    text = raw.strip() if isinstance(raw, str) else ""
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 4 else 0


def pack_gates(status_snapshot: dict[str, Any] | None) -> frozenset[str]:
    """The gated table sets the agent has, from its last ``computerStatus`` (``GATED_TABLES``). Nothing announced (an
    agent before the app control phases, or no status yet) = none."""
    gates: set[str] = set()
    if _policy_attr_int(status_snapshot, "aiGovernance") >= 1:
        gates |= {GATE_AI_INVENTORY, GATE_AI_GOVERNANCE}
    elif _policy_attr_int(status_snapshot, "aiInstanceContainment") >= 1:
        gates.add(GATE_AI_INVENTORY)
    policy = (status_snapshot or {}).get("policy")
    raw = policy.get("appControlPolicyVersions") if isinstance(policy, dict) else None
    if isinstance(raw, str) and len(raw) <= 64 and 3 in _announced_versions(raw):
        gates.add(GATE_EXEC_TRUST)
    if _policy_attr_int(status_snapshot, "aiNetworkAttribution") >= 1:
        gates.add(GATE_AI_NETWORK)
    return frozenset(gates)


def _announced_versions(raw: str) -> frozenset[int]:
    from openedr.ai_governance_policy import announced_versions

    return announced_versions(raw)


def sql_tables(sql: str) -> frozenset[str]:
    """The table names a (valid) SQL reads after FROM/JOIN, lowercase, without its CTEs."""
    body = _strip_literals_and_comments(sql)
    ctes = {m.group(1).lower() for m in _CTE_RE.finditer(body)}
    return frozenset(
        m.group(1).lower()
        for m in _SOURCE_RE.finditer(body)
        if m.group(1) not in ("(", "qident") and m.group(1).lower() not in ctes
    )


def query_gates(entry: dict[str, Any]) -> frozenset[str]:
    """The gates a pack entry needs: its ``tables`` (the agent's own metadata) and the tables of its SQL."""
    tables = {str(t).lower() for t in entry.get("tables") or []}
    for sql in [entry.get("sql") or "", *(entry.get("discovery") or [])]:
        try:
            tables |= sql_tables(sql)
        except ValueError:
            continue
    return frozenset(GATED_TABLES[t] for t in tables if t in GATED_TABLES)


# The Windows agent's Live Query tables (crates/windows/22_live_query, kept equal to the names of
# data/livequery_tables_windows.json by the tests); its engine has no table-valued functions. Phase 2W adds the AI
# inventory (applications, ai_mcp_servers, ai_instructions, ai_model_files; implemented_unverified in the agent's
# support matrix): an older Windows agent answers "no such table" for them.
WINDOWS_TABLES = frozenset(
    {
        "ai_instructions",
        "ai_mcp_servers",
        "ai_model_files",
        "applications",
        "installed_programs",
        "journal_events",
        "logged_in_users",
        "process_hashes",
        "processes",
        "registry",
        "scheduled_tasks",
        "services",
        "startup_items",
        "wmi_cli_event_consumers",
        "wmi_event_filters",
        "wmi_filter_consumer_binding",
        "wmi_script_event_consumers",
    }
)
_FORBIDDEN = re.compile(
    r"\b(attach|detach|pragma|insert|update|delete|create|drop|alter|vacuum|reindex|analyze|"
    r"load_extension|sqlite_master|sqlite_schema|sqlite_temp_master)\b",
    re.IGNORECASE,
)


def pack_format_for(status_snapshot: dict[str, Any] | None) -> str:
    """The pack format an agent reads, from its last ``computerStatus``: FORMAT when its ``<policy>`` announces
    ``packFormat="openedr-pack/1"``, LEGACY_FORMAT otherwise (an agent built before the rename, or no status yet)."""
    policy = (status_snapshot or {}).get("policy")
    announced = policy.get("packFormat") if isinstance(policy, dict) else None
    return FORMAT if announced == FORMAT else LEGACY_FORMAT


def _os(os_name: str) -> str:
    if os_name not in OS_NAMES:
        raise ValueError(f"platform must be one of {', '.join(OS_NAMES)}")
    return os_name


@lru_cache(maxsize=4)
def default_pack(os_name: str = "linux") -> dict[str, Any]:
    path = _PACK_PATHS[_os(os_name)]
    pack = json.loads(path.read_text())
    if pack.get("format") not in ACCEPTED_FORMATS:
        raise RuntimeError(f"{path}: unexpected format {pack.get('format')!r}")
    return {**pack, "format": FORMAT}


@lru_cache(maxsize=4)
def pack_queries(os_name: str = "linux") -> dict[str, dict[str, Any]]:
    """Default pack queries by name."""
    return {q["name"]: q for q in default_pack(os_name)["queries"]}


def _all_pack_queries() -> dict[str, dict[str, Any]]:
    """Both default packs by name (their names are disjoint)."""
    return {name: q for os_name in OS_NAMES for name, q in pack_queries(os_name).items()}


def _catalog_entry(q: dict[str, Any], os_name: str) -> dict[str, Any]:
    return {
        "name": q["name"],
        "description": q.get("description"),
        "category": q.get("category") or "inventory",
        "interval": q["interval"],
        "snapshot": q["snapshot"],
        "cost": q.get("cost"),
        "privilege": q.get("privilege"),
        # the agent's pack cites the ATT&CK it speaks; the editor shows v20.1 like the rest of the console
        "mitre": attack.canonical_list(q.get("mitre") or []),
        "sql": q["sql"],
        "platform": os_name,
    }


def catalog() -> dict[str, Any]:
    """What the scheduled-queries editor shows (``GET /api/policy-types/scheduled-queries``): ``queries`` is the
    Linux pack (as before), ``windows_queries`` the Windows pack; ``max_queries`` applies to each OS."""
    return {
        "pack": default_pack()["name"],
        "windows_pack": default_pack("windows")["name"],
        "max_queries": MAX_PACK_QUERIES,
        "min_interval": MIN_INTERVAL,
        "max_interval": MAX_INTERVAL,
        "max_sql_bytes": MAX_SQL_BYTES,
        "categories": [{"value": k, "label": v} for k, v in CATEGORIES.items()],
        "platforms": [{"value": "linux", "label": "Linux"}, {"value": "windows", "label": "Windows"}],
        "queries": [_catalog_entry(q, "linux") for q in default_pack()["queries"]],
        "windows_queries": [_catalog_entry(q, "windows") for q in default_pack("windows")["queries"]],
    }


# ------------------------------------------------------------------------------ SQL mirror


def _strip_literals_and_comments(sql: str) -> str:
    """Blank out string literals, quoted identifiers and comments (keeps offsets irrelevant)."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c == "-" and sql.startswith("--", i):
            end = sql.find("\n", i)
            i = n if end < 0 else end
            out.append(" ")
        elif c == "/" and sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            if end < 0:
                raise ValueError("unterminated comment")
            i = end + 2
            out.append(" ")
        elif c in ("'", '"', "`", "["):
            close = "]" if c == "[" else c
            j = i + 1
            while True:
                j = sql.find(close, j)
                if j < 0:
                    raise ValueError("unterminated quote")
                if close != "]" and sql.startswith(close * 2, j):
                    j += 2
                    continue
                break
            # a quoted identifier keeps a neutral placeholder so FROM "x" is still seen as a name
            out.append(" 'lit' " if c == "'" else " qident ")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


_CTE_RE = re.compile(
    r"(?:\bwith\b(?:\s+recursive)?|,)\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\([^)]*\))?\s+as\s*"
    r"(?:not\s+materialized\s*|materialized\s*)?\(",
    re.I,
)
_SOURCE_RE = re.compile(r"\b(?:from|join)\s+([A-Za-z_][A-Za-z0-9_]*|\()", re.I)


def check_read_only_sql(sql: str, os_name: str = "linux") -> None:
    """Conservative mirror of the agent's ``validate_read_only_sql`` (raises ``ValueError``) for the agent of
    ``os_name``: the Linux tables (and ``json_each``/``json_tree``) or the Windows tables."""
    _os(os_name)
    if not sql.strip():
        raise ValueError("SQL is empty")
    if len(sql.encode()) > MAX_SQL_BYTES:
        raise ValueError(f"SQL is longer than {MAX_SQL_BYTES} bytes")
    if "\x00" in sql:
        raise ValueError("SQL contains a NUL byte")
    bare = _strip_literals_and_comments(sql)
    body = bare.strip().rstrip(";").strip()
    if ";" in body:
        raise ValueError("only one statement is allowed")
    first = body.split(None, 1)[0].lower() if body else ""
    if first not in ("select", "with"):
        raise ValueError("the agent runs SELECT (or WITH … SELECT) statements only")
    bad = _FORBIDDEN.search(body)
    if bad:
        raise ValueError(f"{bad.group(1).upper()} is not allowed in a scheduled query")
    ctes = {m.group(1).lower() for m in _CTE_RE.finditer(body)}
    for match in _SOURCE_RE.finditer(body):
        name = match.group(1)
        if name == "(" or name == "qident":
            continue
        lowered = name.lower()
        if os_name == "windows":
            if lowered not in WINDOWS_TABLES and lowered not in ctes:
                raise ValueError(f"no such table on the Windows agent: {name}")
        elif lowered not in AGENT_TABLES and lowered not in TABLE_FUNCTIONS and lowered not in ctes:
            raise ValueError(f"no such table on the agent: {name}")
    if os_name == "windows":
        _lint_windows(sql)


def _lint_windows(sql: str) -> None:
    """Compile (never run) a Windows SQL against the Windows schema and the agent's function allowlist."""
    from openedr import livediscover  # deferred: livediscover pulls in the HTTP layer
    from openedr.http import ApiError

    try:
        result = livediscover.lint(sql, "windows")
    except ApiError as exc:
        raise ValueError(f"the Windows agent would refuse this SQL: {exc.message}") from exc
    if livediscover.CIDR_FUNCTION in result.functions:
        # Only some agents have it (liveQueryCidr): Live Discover gates it per device, a scheduled pack cannot.
        raise ValueError("ip_in_cidr is not allowed in scheduled queries: not every agent has it")


# ------------------------------------------------------------------------------ telemetry_pack


def canonical_overrides(overrides: dict[str, Any]) -> dict[str, Any]:
    """``scheduled_queries.overrides`` with every former query name (``LEGACY_QUERY_NAMES``) replaced by the current
    one, order kept. Raises ``ValueError`` when a former name and its current name are both present: two settings
    for one query, and no way to tell which one the author meant."""
    out: dict[str, Any] = {}
    for name, override in overrides.items():
        current = LEGACY_QUERY_NAMES.get(name, name)
        if current in out:
            raise ValueError(
                f"scheduled_queries.overrides: {name!r} and {current!r} are the same query (former and current name)"
            )
        out[current] = override
    return out


def _custom_platform(q: dict[str, Any]) -> str:
    """A custom query's platform; stored Linux queries have no key (the content predates Windows packs)."""
    return q.get("platform") or "linux"


def validate_scheduled_queries(value: dict[str, Any], os_name: str = "linux") -> list[str]:
    """Check a ``scheduled_queries`` object against the agents' limits (both OSes, always); returns the names
    scheduled on ``os_name``'s agent."""
    _os(os_name)
    mode = value.get("mode")
    if mode not in ("agent_default", "custom"):
        raise ValueError("scheduled_queries.mode must be agent_default or custom")
    overrides = canonical_overrides(value.get("overrides") or {})
    custom = value.get("custom") or []
    queries = _all_pack_queries()
    for name, override in overrides.items():
        if name not in queries:
            raise ValueError(f"scheduled_queries.overrides: {name!r} is not a query of the agent's pack")
        if "interval" in override:
            _interval(override["interval"], f"overrides.{name}")
    scheduled: dict[str, list[str]] = {
        system: [
            n
            for n, q in pack_queries(system).items()
            if overrides.get(n, {}).get("enabled", q.get("enabled", True)) and q["supported"]
        ]
        for system in OS_NAMES
    }
    seen = set(queries)
    for i, q in enumerate(custom):
        where = f"custom[{i}]"
        name = q["name"]
        platform = _custom_platform(q)
        if platform not in OS_NAMES:
            raise ValueError(f"{where}: platform must be one of {', '.join(OS_NAMES)}")
        if not NAME_RE.match(name):
            raise ValueError(f"{where}: name must match [A-Za-z0-9_.-]{{1,64}}")
        if name in seen:
            raise ValueError(f"{where}: the name {name!r} is already used (pack or custom query)")
        if name in LEGACY_QUERY_NAMES:
            raise ValueError(
                f"{where}: the name {name!r} is already used"
                f" (former name of the pack query {LEGACY_QUERY_NAMES[name]!r})"
            )
        seen.add(name)
        _interval(q["interval"], where)
        try:
            check_read_only_sql(q["sql"], platform)
        except ValueError as exc:
            raise ValueError(f"{where} ({name}): {exc}") from exc
        scheduled[platform].append(name)
    if len(scheduled["linux"]) > MAX_PACK_QUERIES:
        raise ValueError(f"{len(scheduled['linux'])} scheduled queries; the agent runs at most {MAX_PACK_QUERIES}")
    if len(scheduled["windows"]) > MAX_PACK_QUERIES:
        raise ValueError(
            f"{len(scheduled['windows'])} scheduled Windows queries; the Windows agent runs at most {MAX_PACK_QUERIES}"
        )
    return scheduled[os_name]


def _interval(value: Any, where: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or not MIN_INTERVAL <= value <= MAX_INTERVAL:
        raise ValueError(f"{where}: interval must be {MIN_INTERVAL}..{MAX_INTERVAL} seconds")


def build_telemetry_pack(
    scheduled: dict[str, Any],
    source: str,
    os_name: str = "linux",
    fmt: str = FORMAT,
    gates: frozenset[str] = ALL_GATES,
) -> dict[str, Any] | None:
    """The ``telemetry_pack`` chunk of ``os_name``'s agent for a ``scheduled_queries`` object (None in
    ``agent_default`` mode): that OS's default pack with the overrides plus that OS's custom queries only, in the
    pack format ``fmt`` (``pack_format_for`` the device), without the queries that read a table the agent does not
    have (``gates``, ``pack_gates`` the device; the default is the agent that has them all)."""
    if fmt not in ACCEPTED_FORMATS:
        raise ValueError(f"pack format must be one of {', '.join(ACCEPTED_FORMATS)}")
    if scheduled.get("mode") != "custom":
        return None
    validate_scheduled_queries(scheduled, os_name)
    overrides = canonical_overrides(scheduled.get("overrides") or {})
    entries: list[dict[str, Any]] = []
    for q in default_pack(os_name)["queries"]:
        if not query_gates(q) <= gates:
            continue
        entry = copy.deepcopy(q)
        override = overrides.get(q["name"], {})
        if "enabled" in override:
            entry["enabled"] = bool(override["enabled"])
        if "interval" in override:
            entry["interval"] = int(override["interval"])
        entries.append(entry)
    for q in scheduled.get("custom") or []:
        if _custom_platform(q) != os_name or not query_gates({"sql": q["sql"]}) <= gates:
            continue
        entries.append(
            {
                "id": f"custom/{q['name']}",
                "pack": "custom",
                "name": q["name"],
                "sql": q["sql"],
                "interval": q["interval"],
                "platform": os_name,
                "removed": True,
                "snapshot": bool(q.get("snapshot", False)),
                "denylist": True,
                "description": q.get("description") or None,
                "discovery": [],
                "supported": True,
                "tables": [],
                "functions": [],
                "category": q.get("category") or "custom",
                "mitre": [],
                "requires": [],
                "enabled": True,
            }
        )
    return {
        "format": fmt,
        "name": "openedr-policy",
        "source": source[:200],
        "decorators_note": None,
        "queries": entries,
    }


def validate_pack_file(content: Any) -> dict[str, Any]:
    """Structural check of a ``telemetry_pack`` chunk, as the agent loads it (``PackFile::from_json`` +
    ``load_local``); the SQL of a scheduled ``windows`` entry is also checked against the Windows schema."""
    if not isinstance(content, dict) or content.get("format") not in ACCEPTED_FORMATS:
        raise ValueError(f"telemetry_pack: format must be one of {', '.join(ACCEPTED_FORMATS)}")
    for key in ("name", "source"):
        if not isinstance(content.get(key), str):
            raise ValueError(f"telemetry_pack: {key} must be a string")
    queries = content.get("queries")
    if not isinstance(queries, list):
        raise ValueError("telemetry_pack: queries must be a list")
    ids: set[str] = set()
    names: set[str] = set()
    required = {"id": str, "pack": str, "name": str, "sql": str, "platform": str}
    flags = ("removed", "snapshot", "denylist", "supported")
    for q in queries:
        if not isinstance(q, dict):
            raise ValueError("telemetry_pack: every query is an object")
        for key, kind in required.items():
            if not isinstance(q.get(key), kind):
                raise ValueError(f"telemetry_pack: query field {key} missing or not a string")
        if any(not isinstance(q.get(f), bool) for f in flags):
            raise ValueError(f"telemetry_pack: {q['name']}: removed/snapshot/denylist/supported must be booleans")
        if not isinstance(q.get("interval"), int) or isinstance(q.get("interval"), bool) or q["interval"] < 0:
            raise ValueError(f"telemetry_pack: {q['name']}: interval must be a non-negative integer")
        if q["id"] in ids:
            raise ValueError(f"telemetry_pack: duplicate id {q['id']}")
        ids.add(q["id"])
        if not q.get("enabled", True) or not q["supported"]:
            continue
        if not NAME_RE.match(q["name"]) or q["name"] in names:
            raise ValueError(f"telemetry_pack: invalid or repeated query name {q['name']!r}")
        names.add(q["name"])
        if len(q["sql"].encode()) > MAX_SQL_BYTES:
            raise ValueError(f"telemetry_pack: {q['name']}: SQL longer than {MAX_SQL_BYTES} bytes")
        if not MIN_INTERVAL <= max(q["interval"], 1) <= MAX_INTERVAL:
            raise ValueError(f"telemetry_pack: {q['name']}: interval outside {MIN_INTERVAL} s to 7 days")
        if q["platform"] == "windows":
            try:
                check_read_only_sql(q["sql"], "windows")
            except ValueError as exc:
                raise ValueError(f"telemetry_pack: {q['name']}: {exc}") from exc
    if len(names) > MAX_PACK_QUERIES:
        raise ValueError(f"telemetry_pack: more than {MAX_PACK_QUERIES} scheduled queries")
    return content
