"""Investigation queries over the data lake (ClickHouse), for one tenant at a time.

Safety rules, enforced here and by tests:

* every query runs through :func:`openedr.clickhouse.tenant_query`: the reader's row policy limits
  the rows to the tenant **and** every SQL also filters ``tenant_id`` explicitly;
* values are always bound parameters; identifiers come only from the fixed registry below (typed
  fields) or are bound as map keys (``columns[{k:String}]``) — user text never becomes SQL;
* time ranges are bounded (``openedr.api.paging.time_range``) and every query has a LIMIT.
"""

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from clickhouse_connect.driver.binding import DT64Param

from openedr import attack, clickhouse
from openedr.http import ApiError

KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
FEED_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_LIMIT = 500
OPS = {"eq", "neq", "contains", "prefix", "in", "gt", "lt", "exists", "cidr"}
# ``cidr``: the narrowest networks a search may ask for. /0 (everything) is no filter; an IPv6 network that holds
# ``::`` is refused because ``::`` stands for "not an address" in the SQL (see _cidr_condition).
CIDR_MIN_PREFIX = {4: 8, 6: 16}
NUMERIC = {"UInt8", "UInt16", "UInt32", "UInt64"}


@dataclass(frozen=True)
class Table:
    name: str
    fields: tuple[tuple[str, str], ...]  # (column, ClickHouse type)
    feed_column: bool = False  # the table holds several feeds (filter on `feed`)

    @property
    def types(self) -> dict[str, str]:
        return dict(self.fields)


_PROC = (
    ("pid", "UInt32"),
    ("ppid", "UInt32"),
    ("uid", "UInt32"),
    ("path", "String"),
    ("cmdline", "String"),
    ("eid", "String"),
    # Detection context (contract deteccao-contexto, ClickHouse 0008)
    ("process_guid", "String"),
    ("parent_guid", "String"),
    ("euid", "UInt32"),
    # Windows: start / exit / image_load / image_unload; empty on Linux (every row is an exec)
    ("action", "String"),
    # Detailed processes (docs/features/processos-detalhados.md, ClickHouse 0015): '' / 4294967295 when the agent did
    # not send them. username is Linux `username` or Windows `user`; sha256 only from the agent's hash cache.
    ("gid", "UInt32"),
    ("egid", "UInt32"),
    ("username", "String"),
    ("groupname", "String"),
    ("user_sid", "String"),
    ("integrity", "String"),
    ("sha256", "String"),
)
_NET = (
    ("pid", "UInt32"),
    ("uid", "UInt32"),
    ("exe", "String"),
    ("direction", "String"),
    ("protocol", "String"),
    ("remote_address", "String"),
    ("remote_port", "UInt16"),
    ("local_port", "UInt16"),
    ("sni", "String"),
    ("count", "UInt32"),
    ("bytes_sent", "UInt64"),
    ("bytes_received", "UInt64"),
    ("container_id", "String"),
    # The process that did it, from agents that send it on this feed (ClickHouse 0013); '' otherwise.
    ("process_guid", "String"),
)
_DNS = (
    ("pid", "UInt32"),
    ("uid", "UInt32"),
    ("exe", "String"),
    ("query", "String"),
    ("query_type", "String"),
    ("resolver", "String"),
    ("count", "UInt32"),
    ("container_id", "String"),
    # The process that did it, from agents that send it on this feed (ClickHouse 0013); '' otherwise.
    ("process_guid", "String"),
)
_FILE = (
    ("pid", "UInt32"),
    ("uid", "UInt32"),
    ("exe", "String"),
    ("action", "String"),
    ("target_path", "String"),
    ("dest_path", "String"),
    ("count", "UInt32"),
    ("container_id", "String"),
    # The process that did it, from agents that send it on this feed (ClickHouse 0013); '' otherwise.
    ("process_guid", "String"),
)
_AUTH = (
    ("uid", "UInt32"),
    ("pid", "UInt32"),
    ("type", "UInt32"),
    ("message", "String"),
    ("path", "String"),
    ("address", "String"),
    ("terminal", "String"),
    ("entity", "String"),
    ("action", "String"),
    ("name", "String"),
    ("exe", "String"),
)
_DET = (
    ("alert_id", "String"),
    ("severity", "String"),
    ("policy_id", "String"),
    ("name", "String"),
    ("mitre", "Array(String)"),
    ("pid", "UInt32"),
    ("ppid", "UInt32"),
    ("uid", "String"),
    ("user", "String"),
    ("exe", "String"),
    ("parent_exe", "String"),
    ("cmdline", "String"),
    ("container_id", "String"),
    ("sha256", "String"),
    ("details", "String"),
    ("subject", "String"),
    ("actions", "String"),
    ("alert_group_id", "String"),
    ("incident_id", "String"),
    ("image_name", "String"),
    ("container_name", "String"),
    ("pod_name", "String"),
    ("namespace", "String"),
    # Detection origin (contract §7.6, ClickHouse 0006)
    ("threat_source", "String"),
    ("threat_type", "String"),
    ("rule_id", "String"),
    ("reputation_score", "String"),
    ("reputation_origin", "String"),
    ("engine_generation", "String"),
    ("scan_type", "String"),
    # Detection context (contract deteccao-contexto, ClickHouse 0008)
    ("process_guid", "String"),
    ("parent_guid", "String"),
    ("process_start", "String"),
    ("parent_cmdline", "String"),
    ("euid", "String"),
    ("euser", "String"),
    ("gid", "String"),
    ("loginuid", "String"),
    ("login_user", "String"),
    ("session_id", "String"),
    ("tty", "String"),
    ("lineage", "String"),
    ("target_kind", "String"),
    ("target_path", "String"),
    ("target_address", "String"),
    ("target_port", "String"),
    ("context_source", "String"),
)
_AV = (
    ("agent_event_id", "String"),
    ("kind", "String"),
    ("threat_name", "String"),
    ("threat_type", "String"),
    ("path", "String"),
    ("sha256", "String"),
    ("succeeded", "String"),
    ("result", "String"),
    ("trigger", "String"),
    ("quarantine_id", "String"),
    ("correlation_id", "String"),
    ("pid", "UInt32"),
    ("severity", "String"),
    ("findings", "String"),
    ("scan_id", "String"),
    ("scan_name", "String"),
    ("files_scanned", "UInt64"),
    ("threats", "UInt64"),
    ("errors", "UInt64"),
    ("duration_s", "UInt64"),
    ("threat_source", "String"),
    ("rule_id", "String"),
    ("reputation_score", "String"),
    ("reputation_origin", "String"),
    ("engine_generation", "String"),
    ("scan_type", "String"),
    # RansomGuard (ClickHouse 0009): the attack group and the main process's context of the ransomware_* rows.
    ("rg_detection_id", "String"),
    ("rg_group", "String"),
    ("rg_mode", "String"),
    ("rg_algorithms", "String"),
    ("rg_files_total", "String"),
    ("rg_remote_clients", "String"),
    ("rg_reason", "String"),
    ("process_guid", "String"),
    ("parent_guid", "String"),
    ("euser", "String"),
    ("login_user", "String"),
    ("target_kind", "String"),
    ("target_path", "String"),
    ("context_source", "String"),
    # Varredura de memória/boot do Windows (ClickHouse 0011): endereço da região ou mbr/vbr<N>@<lba>.
    ("region", "String"),
    # Motor comportamental em sombra (ClickHouse 0012, agent contract comportamental.md §3): kind
    # behavior_observation. The chain itself is not a search column (JSON up to 8 KiB; the device page shows it).
    ("detection_id", "String"),
    ("rule_version", "String"),
    ("rule_title", "String"),
    ("confidence", "String"),
    ("mitre", "String"),
    ("mitre_primary", "String"),
    ("mitre_tactics", "String"),
    ("mode", "String"),
    ("behavior_scope", "String"),
    ("behavior_first_ts", "String"),
    ("behavior_last_ts", "String"),
    ("behavior_pack", "String"),
    ("behavior_chain_rejected", "String"),
    ("behavior_ai_instance", "String"),
    # Controle de aplicativos (ClickHouse 0021; contrato do agente controle-aplicativos.md §5): kind app_control.
    ("app_event", "String"),
    ("app_id", "String"),
    ("app_name", "String"),
    ("app_vendor", "String"),
    ("app_category", "String"),
    ("app_group", "String"),
    ("app_risk", "String"),
    ("app_confidence", "String"),
    ("app_source", "String"),
    ("app_evidence", "String"),
    ("app_action", "String"),
    ("app_decision_source", "String"),
    ("app_rule_id", "String"),
    ("app_protected", "String"),
    ("app_mode", "String"),
    ("app_policy_rev", "String"),
    ("app_uid", "String"),
    ("app_package", "String"),
    ("app_publisher", "String"),
    ("app_trusted_base", "String"),
    # Confiança no exec (ClickHouse 0022; contrato do agente confianca-exec.md §7.1): evento contained e a classe de
    # aplicação (prevention, containment, observation).
    ("app_profile", "String"),
    ("app_provenance", "String"),
    ("app_subject", "String"),
    ("app_interpreter", "String"),
    ("app_enforcement", "String"),
    ("app_previous", "String"),
    ("app_hash_state", "String"),
)

_CONTAINER = (
    ("container_id", "String"),
    ("action", "String"),
    ("pid", "UInt32"),
    ("exe", "String"),
    ("image", "String"),
    ("name", "String"),
)
_SECPOLICY = (
    ("pid", "UInt32"),
    ("uid", "UInt32"),
    ("exe", "String"),
    ("module", "String"),
    ("action", "String"),
    ("detail", "String"),
    # Políticas de controle (ClickHouse 0018; docs/features/politicas-de-controle.md §4).
    ("severity", "String"),
    ("device_category", "String"),
    ("device_vid", "String"),
    ("device_pid", "String"),
    ("device_serial", "String"),
    ("device_instance_id", "String"),
    ("device_name", "String"),
    ("device_exception", "String"),
    ("device_layer", "String"),
    ("device_access", "String"),
    ("device_mode", "String"),
    ("device_policy_rev", "String"),
    ("device_user", "String"),
    ("device_process", "String"),
    ("device_file", "String"),
    ("device_volume", "String"),
    ("device_count", "UInt64"),
    ("disk_volume_id", "String"),
    ("disk_mount", "String"),
    ("disk_volume_kind", "String"),
    ("disk_protector_id", "String"),
    ("disk_protector_type", "String"),
    ("disk_mode", "String"),
    ("disk_policy_rev", "String"),
)
# Linux: o feed device_control (agente sensor_wire::usb_control, ClickHouse 0018).
_DEVICE_CONTROL = (
    ("event_type", "String"),
    ("category", "String"),
    ("vendor_id", "String"),
    ("product_id", "String"),
    ("serial", "String"),
    ("instance_id", "String"),
    ("name", "String"),
    ("exception_id", "String"),
    ("layer", "String"),
    ("reason", "String"),
    ("policy_rev", "String"),
    ("event_ts", "UInt64"),
    ("seq", "UInt64"),
    ("producer", "String"),
)

# Navegador, rede e dados, fase 4A (contrato do agente navegador-rede-dados.md §7 e §8.2, ClickHouse 0024): as
# decisões da extensão gerenciada (só metadados, nunca conteúdo) e a atribuição de rede do agente (bytes e nomes).
_BROWSER_DATA_EVENTS = (
    *(
        (name, "String")
        for name in (
            "install_id",
            "device_ref",
            "browser",
            "browser_version",
            "extension_version",
            "policy_rev",
            "mode",
            "app_id",
            "app_category",
            "host",
            "account_kind",
            "account_domain",
            "direction",
            "action",
            "decision",
            "effective",
            "rule_id",
            "reason",
            "detections",
            "file_ext",
            "file_mime",
            "unsupported",
            "event_uuid",
        )
    ),
    ("managed", "UInt8"),
    ("bytes", "UInt64"),
    ("file_bytes", "UInt64"),
)
_AI_NETWORK = (
    ("window_start", "UInt64"),
    ("window_s", "UInt32"),
    *(
        (name, "String")
        for name in (
            "instance",
            "instance_app",
            "instance_category",
            "instance_source",
            "process_guid",
            "executable",
            "uid",
            "direction",
            "protocol",
            "remote_address",
            "remote_scope",
            "domain",
            "domain_source",
            "domain_confidence",
            "domain_candidates",
            "destination_app",
            "destination_category",
            "attribution",
            "attribution_confidence",
            "limits",
        )
    ),
    ("pid", "UInt64"),
    ("remote_port", "UInt32"),
    ("connections", "UInt64"),
    ("bytes_sent", "UInt64"),
    ("bytes_received", "UInt64"),
)
# Governança ativa de IA, fase 3A (contrato do agente governanca-ativa.md §11, ClickHouse 0020): o registro das
# chamadas de ferramenta (nunca argumentos; arg_keys são só os nomes das chaves).
_AI_TOOL_CALLS = (
    ("consumer", "String"),
    ("seq", "UInt64"),
    ("call_id", "String"),
    ("at", "UInt64"),
    ("channel", "String"),
    ("client", "String"),
    ("client_version", "String"),
    ("session", "String"),
    ("instance", "String"),
    ("uid", "String"),
    ("server", "String"),
    ("server_version", "String"),
    ("tool", "String"),
    ("tool_identity", "String"),
    ("action", "String"),
    ("params_hash", "String"),
    ("resource_hash", "String"),
    ("decision", "String"),
    ("effective", "String"),
    ("reason", "String"),
    ("rule_id", "String"),
    ("policy_rev", "String"),
    ("pending_id", "String"),
    ("approval_id", "String"),
    ("binding_hash", "String"),
    ("forward_state", "String"),
    ("result", "String"),
    ("contingency", "UInt8"),
    ("unknown_fields", "String"),
    ("arg_keys", "String"),
    ("arg_bytes", "UInt64"),
    ("latency_ms", "UInt64"),
    ("changed_fields", "String"),
)

# Windows Server FIM (agent crate 24, ClickHouse 0007).
_FIM = (
    ("record_id", "String"),
    ("change", "String"),
    ("target_kind", "String"),
    ("path", "String"),
    ("old_path", "String"),
    ("value_name", "String"),
    ("size", "UInt64"),
    ("sha256", "String"),
    ("hash_state", "String"),
    ("hash_skip_reason", "String"),
    ("security_changed", "UInt8"),
    ("attributes", "String"),
    ("usn_reasons", "String"),
    ("value_type", "String"),
    ("value_size", "UInt64"),
    ("value_existed", "String"),
    ("value_redacted", "UInt8"),
    ("source", "String"),
    ("attribution", "String"),
    ("attribution_note", "String"),
    ("pid", "UInt32"),
    ("process", "String"),
    ("user", "String"),
    ("user_sid", "String"),
    ("rule", "String"),
    ("rule_origin", "String"),
    ("alert", "UInt8"),
    ("count", "UInt64"),
    ("volume", "String"),
    ("file_id", "String"),
    ("usn", "String"),
    ("observed_ns", "UInt64"),
)

TYPED: dict[str, Table] = {
    "container_events": Table("ev_container", _CONTAINER),
    "security_policy_events": Table("ev_secpolicy", _SECPOLICY),
    "process_events": Table("ev_process", _PROC),
    "network_connections": Table("ev_network", _NET),
    "dns_events": Table("ev_dns", _DNS),
    "file_events": Table("ev_file", _FILE),
    "user_events": Table("ev_auth", _AUTH, feed_column=True),
    "account_events": Table("ev_auth", _AUTH, feed_column=True),
    "detections": Table("ev_detection", _DET),
    "av_events": Table("ev_av", _AV, feed_column=True),
    "av_scans": Table("ev_av", _AV, feed_column=True),
    "fim_events": Table("ev_fim", _FIM),
    "device_control": Table("ev_device_control", _DEVICE_CONTROL),
    "exec_ai_tool_calls": Table("ev_ai_tool_calls", _AI_TOOL_CALLS),
    "browser_data_events": Table("ev_browser_data_events", _BROWSER_DATA_EVENTS),
    "net_ai_attribution": Table("ev_ai_network", _AI_NETWORK),
}
# Tables that carry a `pid` column, for the "related events" pivot.
PID_TABLES = (
    ("process_events", "ev_process"),
    ("network_connections", "ev_network"),
    ("dns_events", "ev_dns"),
    ("file_events", "ev_file"),
    ("detections", "ev_detection"),
)
# Feeds where the guid is optional per row: an agent that does not send it there leaves '' (ClickHouse 0013).
GUID_OPTIONAL_FEEDS = frozenset({"network_connections", "dns_events", "file_events"})
IOC_KINDS = {"ip", "domain", "sha256", "path", "user"}


def schema() -> dict[str, Any]:
    feeds: dict[str, Any] = {
        f: {"typed": True, "fields": [{"name": n, "type": t} for n, t in tbl.fields]} for f, tbl in TYPED.items()
    }
    return {"feeds": feeds, "generic": {"typed": False, "note": "any other feed: filter by the agent's column keys"}}


@dataclass
class Filter:
    field: str
    op: str
    value: Any = None


class Query:
    """Builds one parameterized statement."""

    def __init__(self, tenant_id: str) -> None:
        self.params: dict[str, Any] = {"tenant": tenant_id}
        self.where: list[str] = ["tenant_id = {tenant:String}"]

    def bind(self, value: Any, ch_type: str) -> str:
        name = f"p{len(self.params)}"
        value = _utc(value)
        if isinstance(value, datetime) and ch_type.startswith("DateTime64"):
            # clickhouse_connect formats a plain datetime parameter to the SECOND: a DateTime64 window edge
            # (``received_at`` of the intel exporter's cursor) would move up to 999 ms back, and a row received
            # in that second would fall in two consecutive windows (exported twice) or, at the other edge, in
            # none. DT64Param keeps the microseconds; DateTime64(6) parses them.
            value = DT64Param(value)
            ch_type = "DateTime64(6)"
        self.params[name] = value
        return "{" + f"{name}:{ch_type}" + "}"


def _utc(value: Any) -> Any:
    """clickhouse_connect returns naive datetimes holding UTC values, and binds a naive datetime in
    the HOST's local time zone: always hand it aware UTC values."""
    if isinstance(value, datetime) and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _rows(result: Any) -> list[dict[str, Any]]:
    return [{k: _utc(v) for k, v in zip(result.column_names, r, strict=True)} for r in result.result_rows]


def _condition(q: Query, expr: str, ch_type: str, f: Filter) -> str:
    if f.op not in OPS:
        raise ApiError(400, "invalid_filter", f"unknown operator {f.op!r}")
    numeric = ch_type in NUMERIC
    if f.op == "exists":
        if ch_type.startswith("Array"):
            return f"notEmpty({expr})"
        return f"{expr} != 0" if numeric else f"{expr} != ''"
    if f.op == "in":
        if not isinstance(f.value, list) or not 1 <= len(f.value) <= 100:
            raise ApiError(400, "invalid_filter", "'in' needs a list of 1 to 100 values")
        if numeric:
            return f"{expr} IN {q.bind([_number(v) for v in f.value], 'Array(UInt64)')}"
        if ch_type.startswith("Array"):
            return f"hasAny({expr}, {q.bind([str(v) for v in f.value], 'Array(String)')})"
        return f"{expr} IN {q.bind([str(v)[:1024] for v in f.value], 'Array(String)')}"
    if f.value is None or isinstance(f.value, list | dict):
        raise ApiError(400, "invalid_filter", f"operator {f.op!r} needs a single value")
    if numeric:
        if f.op not in {"eq", "neq", "gt", "lt"}:
            raise ApiError(400, "invalid_filter", f"{f.field} is numeric: use eq, neq, gt, lt, in or exists")
        sym = {"eq": "=", "neq": "!=", "gt": ">", "lt": "<"}[f.op]
        return f"{expr} {sym} {q.bind(_number(f.value), 'UInt64')}"
    if f.op == "cidr":
        if ch_type != "String":
            raise ApiError(400, "invalid_filter", f"{f.field}: cidr needs a text field holding an IP address")
        return _cidr_condition(q, expr, f.value)
    text = str(f.value)[:1024]
    if ch_type.startswith("Array"):
        if f.op not in {"eq", "neq"}:
            raise ApiError(400, "invalid_filter", f"{f.field} is a list: use eq, neq, in or exists")
        return ("" if f.op == "eq" else "NOT ") + f"has({expr}, {q.bind(text, 'String')})"
    if f.op in {"gt", "lt"}:
        raise ApiError(400, "invalid_filter", f"{f.field} is text: gt/lt are not supported")
    p = q.bind(text, "String")
    return {
        "eq": f"{expr} = {p}",
        "neq": f"{expr} != {p}",
        "contains": f"positionCaseInsensitive({expr}, {p}) > 0",
        "prefix": f"startsWith({expr}, {p})",
    }[f.op]


def parse_cidr(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """An IPv4 or IPv6 network (``10.0.0.0/8``, ``2001:db8::/32``; host bits are cleared, a bare address is a /32
    or /128), at most as wide as ``CIDR_MIN_PREFIX``."""
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 64:
        raise ApiError(400, "invalid_filter", "cidr needs a network such as 10.0.0.0/8")
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ApiError(400, "invalid_filter", f"{value!r} is not an IP network (CIDR)") from exc
    if net.prefixlen < CIDR_MIN_PREFIX[net.version]:
        raise ApiError(400, "invalid_filter", f"the network is too wide: at least /{CIDR_MIN_PREFIX[net.version]}")
    if net.version == 6 and ipaddress.IPv6Address("::") in net:
        raise ApiError(400, "invalid_filter", "the network may not hold the unspecified address ::")
    return net


def _cidr_condition(q: Query, expr: str, value: Any) -> str:
    """``isIPAddressInRange`` raises on a value that is not an address (an empty ``remote_address``, a name): such a
    value becomes ``::``, which no accepted network holds (parse_cidr), so the row simply does not match."""
    p = q.bind(str(parse_cidr(value)), "String")
    return f"isIPAddressInRange(if(isIPv4String({expr}) OR isIPv6String({expr}), {expr}, '::'), {p})"


def check_filters(feed: str | None, filters: list[Filter]) -> None:
    """Raises the ApiError ``search_events`` would raise for this feed and these filters, without running anything:
    the saved searches and the data lake catalog are validated by the very code that builds the SQL."""
    if feed is not None and not FEED_RE.match(feed):
        raise ApiError(400, "invalid_request", "invalid feed name")
    _filter_conditions(Query("00000000-0000-0000-0000-000000000000"), TYPED.get(feed or ""), feed, filters)


# The ATT&CK ids of the detections, stored as the agent sent them (v18.1 or v20.1; openedr/attack.py): a technique
# asked for by any of its ids matches every id that means it (T1685 also finds an older agent's T1562.001).
ATTACK_FIELDS = {("ev_detection", "mitre"), ("ev_av", "mitre_primary")}


def _attack_filter(f: Filter) -> tuple[Filter, bool]:
    """``eq``/``neq``/``in`` on an ATT&CK field as ``in`` over every equivalent id, and whether to negate it (``neq``);
    the filter unchanged when no id has another name (an active id without a former one, an unknown id)."""
    if f.op in ("eq", "neq") and isinstance(f.value, str):
        asked = [f.value]
    elif f.op == "in" and isinstance(f.value, list) and all(isinstance(v, str) for v in f.value):
        asked = f.value
    else:
        return f, False
    values = list(dict.fromkeys(e for v in asked for e in attack.equivalents(v.strip()[:32])))
    if set(values) <= set(asked) or len(values) > 100:
        return f, False
    return Filter(f.field, "in", values), f.op == "neq"


def _filter_conditions(q: Query, table: Table | None, feed: str | None, filters: list[Filter]) -> list[str]:
    out = []
    for f in filters:
        if table is not None:
            if f.field not in table.types:
                raise ApiError(400, "invalid_filter", f"unknown field {f.field!r} for {feed}")
            negate = False
            if (table.name, f.field) in ATTACK_FIELDS:
                f, negate = _attack_filter(f)
            cond = _condition(q, f.field, table.types[f.field], f)
            out.append(f"NOT ({cond})" if negate else cond)
        else:
            if not KEY_RE.match(f.field):
                raise ApiError(400, "invalid_filter", "invalid column key")
            out.append(_condition(q, f"columns[{q.bind(f.field, 'String')}]", "String", f))
    return out


def _number(value: Any) -> int:
    try:
        n = int(str(value))
    except ValueError as exc:
        raise ApiError(400, "invalid_filter", f"{value!r} is not a number") from exc
    if not 0 <= n < 2**64:
        raise ApiError(400, "invalid_filter", "number out of range")
    return n


def _row_columns(row: dict[str, Any], fields: tuple[tuple[str, str], ...]) -> dict[str, str]:
    out = {}
    for name, ch_type in fields:
        v = row.get(name)
        out[name] = ",".join(v) if ch_type.startswith("Array") else ("" if v is None else str(v))
    return out


def search_events(
    tenant_id: str,
    *,
    start: datetime,
    end: datetime,
    feed: str | None = None,
    device_id: str | None = None,
    filters: list[Filter] | None = None,
    text: str | None = None,
    limit: int = 100,
    cursor: tuple[datetime, str] | None = None,
    skip_indexes: bool = False,
) -> dict[str, Any]:
    """``skip_indexes``: let the data-skipping indexes work under FINAL (``use_skip_indexes_if_final``, off by
    default because a skipped granule could hide a newer version of a row). Only for filters on a column every
    version of the row shares: a re-delivered event carries the same columns (process_tree_by_guid)."""
    limit = max(1, min(limit, MAX_LIMIT))
    q = Query(tenant_id)
    q.where.append(f"observed_at >= {q.bind(start, 'DateTime')}")
    q.where.append(f"observed_at < {q.bind(end, 'DateTime')}")
    if feed is not None and not FEED_RE.match(feed):
        raise ApiError(400, "invalid_request", "invalid feed name")
    table = TYPED.get(feed or "")
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    if table is not None:
        source = table.name
        if table.feed_column:
            q.where.append(f"feed = {q.bind(feed, 'String')}")
        select_cols = ["event_id", "device_id", "observed_at", "received_at"] + [n for n, _ in table.fields]
    else:
        source = "events"
        if feed:
            q.where.append(f"feed = {q.bind(feed, 'String')}")
        select_cols = ["event_id", "device_id", "observed_at", "received_at", "feed", "time_flag", "columns"]
    q.where.extend(_filter_conditions(q, table, feed, filters or []))
    if text:
        t = q.bind(text[:256], "String")
        if table is not None:
            strings = [n for n, ty in table.fields if ty == "String"]
            q.where.append("(" + " OR ".join(f"positionCaseInsensitive({n}, {t}) > 0" for n in strings) + ")")
        else:
            q.where.append(f"arrayExists(v -> positionCaseInsensitive(v, {t}) > 0, mapValues(columns))")
    if cursor is not None:
        q.where.append(f"(observed_at, event_id) < ({q.bind(cursor[0], 'DateTime')}, {q.bind(cursor[1], 'String')})")
    sql = (
        f"SELECT {', '.join(select_cols)} FROM {clickhouse_db()}.{source} FINAL "  # noqa: S608 - registry identifiers
        f"WHERE {' AND '.join(q.where)} ORDER BY observed_at DESC, event_id DESC LIMIT {limit + 1}"
        + (" SETTINGS use_skip_indexes_if_final = 1" if skip_indexes else "")
    )
    started = time.monotonic()
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    took = round((time.monotonic() - started) * 1000, 1)
    rows = _rows(result)
    items = []
    for r in rows[:limit]:
        if table is not None:
            columns = _row_columns(r, table.fields)
            item_feed, flag = feed, ""
        else:
            columns, item_feed, flag = dict(r["columns"]), r["feed"], r["time_flag"]
        items.append(
            {
                "event_id": _text(r["event_id"]),
                "feed": item_feed,
                "device_id": r["device_id"],
                "observed_at": r["observed_at"],
                "received_at": r["received_at"],
                "time_flag": flag,
                "columns": columns,
            }
        )
    more = rows[limit] if len(rows) > limit else None
    return {
        "items": items,
        "next": (rows[limit - 1]["observed_at"], _text(rows[limit - 1]["event_id"])) if more else None,
        "took_ms": took,
    }


def collect_events(
    tenant_id: str,
    feed: str,
    start: datetime,
    end: datetime,
    limit: int,
    after: tuple[datetime, str] | None,
) -> tuple[list[dict[str, Any]], tuple[datetime, str] | None]:
    """Collector orders by receipt so telemetry arriving late is still visible in the next interval."""
    q = Query(tenant_id)
    q.where.extend(
        [
            f"feed = {q.bind(feed, 'String')}",
            f"received_at >= {q.bind(start, 'DateTime64(3)')}",
            f"received_at < {q.bind(end, 'DateTime64(3)')}",
        ]
    )
    if after is not None:
        q.where.append(f"(received_at, event_id) > ({q.bind(after[0], 'DateTime64(3)')}, {q.bind(after[1], 'String')})")
    result = clickhouse.tenant_query(
        tenant_id,
        "SELECT event_id, device_id, feed, observed_at, received_at, time_flag, columns "  # noqa: S608
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} "
        f"ORDER BY received_at, event_id LIMIT {max(1, min(limit, 500)) + 1}",
        q.params,
    )
    rows = _rows(result)
    items = [{**row, "event_id": _text(row["event_id"]), "columns": dict(row["columns"])} for row in rows[:limit]]
    return items, (items[-1]["received_at"], items[-1]["event_id"]) if len(rows) > limit else None


def _text(v: Any) -> str:
    return v.decode() if isinstance(v, bytes) else str(v)


def clickhouse_db() -> str:
    from openedr.settings import get_settings

    return get_settings().clickhouse_database


def ioc_hits(tenant_id: str, kind: str, value: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
    if kind not in IOC_KINDS:
        raise ApiError(400, "invalid_request", f"type must be one of {', '.join(sorted(IOC_KINDS))}")
    v = value.strip()
    if not 1 <= len(v) <= 1024:
        raise ApiError(400, "invalid_request", "value must have 1 to 1024 characters")
    if kind in {"domain", "sha256"}:
        v = v.lower().rstrip(".")
    q = Query(tenant_id)
    q.where += [
        f"kind = {q.bind(kind, 'String')}",
        f"value = {q.bind(v, 'String')}",
        f"observed_at >= {q.bind(start, 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
    ]
    sql = (
        "SELECT device_id, feed, uniqExact(event_id) AS hits, min(observed_at) AS first_seen, "  # noqa: S608
        f"max(observed_at) AS last_seen FROM {clickhouse_db()}.ioc WHERE {' AND '.join(q.where)} "
        "GROUP BY device_id, feed ORDER BY last_seen DESC LIMIT 500"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    return _rows(result)


def get_event(tenant_id: str, event_id: str) -> dict[str, Any] | None:
    if not re.fullmatch(r"[0-9a-f]{64}", event_id):
        raise ApiError(400, "invalid_request", "event_id must be 64 hex characters")
    q = Query(tenant_id)
    q.where.append(f"event_id = {q.bind(event_id, 'String')}")
    sql = (
        "SELECT event_id, device_id, feed, observed_at, received_at, time_flag, columns "  # noqa: S608
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} LIMIT 1"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    if not result.result_rows:
        return None
    r = dict(zip(result.column_names, result.result_rows[0], strict=True))
    return {
        "event_id": _text(r["event_id"]),
        "feed": r["feed"],
        "device_id": r["device_id"],
        "observed_at": r["observed_at"],
        "received_at": r["received_at"],
        "time_flag": r["time_flag"],
        "columns": dict(r["columns"]),
    }


def related(tenant_id: str, event: dict[str, Any], window: timedelta) -> tuple[list[dict[str, Any]], list[str], bool]:
    """Prefer a process GUID, and label weaker per-feed matches so they are not mistaken for causality."""
    columns = event["columns"]
    guid = str(columns.get("process_guid") or "")
    pid = str(columns.get("pid") or "")
    at: datetime = event["observed_at"]
    out: list[dict[str, Any]] = []
    scopes: set[str] = set()
    truncated = False
    has_pid = pid.isdigit() and pid != "0"
    for feed, _table in PID_TABLES:
        plans: list[tuple[list[Filter], str]]
        if guid and "process_guid" in TYPED[feed].types:
            plans = [([Filter("process_guid", "eq", guid)], "guid")]
            # A file, connection or query names its process only from an agent that sends the guid on that feed: the
            # rows without it are still found by pid, and labelled as such.
            if feed in GUID_OPTIONAL_FEEDS and has_pid:
                plans.append(([Filter("pid", "eq", pid), Filter("process_guid", "eq", "")], "pid"))
        elif has_pid:
            plans = [([Filter("pid", "eq", pid)], "pid")]
        else:
            plans = [([], "device")]
        for filters, scope in plans:
            scopes.add(scope)
            found = search_events(
                tenant_id,
                start=at - window,
                end=at + window + timedelta(seconds=1),
                feed=feed,
                device_id=event["device_id"],
                filters=filters,
                limit=100,
            )
            truncated = truncated or found["next"] is not None
            out.extend(
                {**item, "related_by": scope} for item in found["items"] if item["event_id"] != event["event_id"]
            )
    out.sort(key=lambda item: (item["observed_at"], item["event_id"]))
    return out[:300], sorted(scopes), truncated or len(out) > 300


def _exec(tenant_id: str, device_id: str, pid: int, before: datetime) -> dict[str, Any] | None:
    found = search_events(
        tenant_id,
        start=before - timedelta(days=31) + timedelta(seconds=1),
        end=before + timedelta(seconds=1),
        feed="process_events",
        device_id=device_id,
        filters=[Filter("pid", "eq", pid)],
        limit=1,
    )
    return found["items"][0] if found["items"] else None


def process_tree(tenant_id: str, device_id: str, pid: int, at: datetime) -> dict[str, Any]:
    """The newest exec of ``pid`` before ``at``, its ancestors by ``parent`` pid (the newest exec of
    the parent before the child's), and the processes it started. The agent exports no process
    GUID (pid + time only), so a reused pid can mislead: each hop is the nearest earlier exec."""
    process = _exec(tenant_id, device_id, pid, at)
    if process is None:
        return {"process": None, "ancestors": [], "children": []}
    ancestors: list[dict[str, Any]] = []
    current = process
    for _ in range(16):
        parent_pid = int(current["columns"].get("ppid") or 0)
        if parent_pid <= 1:
            break
        parent = _exec(tenant_id, device_id, parent_pid, current["observed_at"])
        if parent is None or parent["event_id"] in {a["event_id"] for a in ancestors}:
            break
        ancestors.append(parent)
        current = parent
    start = process["observed_at"]
    children = search_events(
        tenant_id,
        start=start,
        end=start + timedelta(days=31),
        feed="process_events",
        device_id=device_id,
        filters=[Filter("ppid", "eq", pid)],
        limit=100,
    )["items"]
    # The parent the walk did not find, named by what the topmost child reported (its guid, else its pid).
    top = ancestors[-1] if ancestors else process
    gap = _gap(top, set()) if len(ancestors) < 16 else None
    return {"process": process, "ancestors": ancestors, "children": list(reversed(children)), "gap": gap}


# Linux `<kboot8>:<pid>:<start_ticks>`; Windows `win:<pid>:<CreateTime>` (contract deteccao-contexto §2).
# Always fullmatch: the '$' of a match() accepts a final '\n'.
GUID_RE = re.compile(r"(?:[0-9a-f]{1,16}|win):[0-9]{1,10}:[0-9]{1,20}")
# Windows `process_events` rows of one guid also include its exit and image loads: the start names the exec.
_NOT_EXEC = {"exit", "image_load", "image_unload"}
# The agent's process inventory (docs/features/inventario-de-processos.md): one row per process already running when
# the sensor started (and once a day), `action = snapshot`. It names the process like an exec (image, command line,
# parent), but it is not the moment the process started: that came before the sensor saw anything.
SNAPSHOT = "snapshot"
TREE_DEPTH = 32
TREE_WINDOW = timedelta(days=31)
# An exec happens after its process started (contract: `start` = btime + start_ticks / CLK_TCK, second precision);
# the slack absorbs the agent's clock moving between the two readings.
START_SLACK = timedelta(days=1)
# FILETIME (100 ns since 1601) of 1970-01-01: the Windows guid carries the process creation in it.
_FILETIME_UNIX_EPOCH = 116_444_736_000_000_000
# Parentless roots: Linux `init` and `kthreadd` (parent 0), Windows `System` (4) and the idle process (0).
_ROOT_PIDS = {0, 1, 2, 4}


def is_snapshot(row: dict[str, Any] | None) -> bool:
    """A row of the agent's process inventory (not an exec seen live)."""
    return row is not None and str((row.get("columns") or {}).get("action") or "").lower() == SNAPSHOT


def guid_pid(guid: str) -> int | None:
    """The pid inside a process guid (``<boot>:<pid>:<start>`` or ``win:<pid>:<create_time>``)."""
    if not GUID_RE.fullmatch(guid):
        return None
    return int(guid.split(":")[1])


def guid_start(guid: str) -> int | None:
    """When the process started (Unix seconds), when the guid says it: only the Windows guid carries a wall-clock
    instant (its CreateTime); the Linux one carries ticks since boot, which need the host's boot time."""
    if not GUID_RE.fullmatch(guid) or not guid.startswith("win:"):
        return None
    ft = int(guid.split(":")[2])
    if ft <= _FILETIME_UNIX_EPOCH:
        return None
    seconds = (ft - _FILETIME_UNIX_EPOCH) // 10_000_000
    return seconds if seconds < 2**32 else None


def _exec_by_guid(
    tenant_id: str, device_id: str, guid: str, before: datetime, started: int | None = None
) -> dict[str, Any] | None:
    """The newest exec of ``guid`` in the 31 days before ``before`` (among its 10 newest rows, the newest that is not
    a Windows exit or image load; else the newest row). With the process start (from the alert's lineage), it is
    first looked for from that start on: same upper bound, so an exec there, or 10 rows there, give the same answer as
    the whole window; only a miss (clock far off, no exec) pays the full window.

    Nothing before ``before``: the oldest row of the guid AFTER it (within 31 days). A process that was already
    running when the sensor started is only in the agent's inventory, taken when the sensor started, which can come
    after the child's exec (the child ran, the sensor restarted, the parent was inventoried). A guid is unique per
    boot, so a later row of it still names the same process."""
    before = _utc(before)
    floor = before - TREE_WINDOW + timedelta(seconds=1)
    starts = [floor]
    if started is not None and 0 < started < 2**32:  # the agent's value: never trusted to be a sane time
        near = datetime.fromtimestamp(started, tz=UTC) - START_SLACK
        if floor < near <= before:
            starts.insert(0, near)
    items: list[dict[str, Any]] = []
    for start in starts:
        items = search_events(
            tenant_id,
            start=start,
            end=before + timedelta(seconds=1),
            feed="process_events",
            device_id=device_id,
            filters=[Filter("process_guid", "eq", guid)],
            limit=10,
            skip_indexes=True,
        )["items"]
        execs = [i for i in items if (i.get("columns") or {}).get("action") not in _NOT_EXEC]
        if execs:
            # the exec seen live over a later inventory row of the same process: it says when the process started
            return next((i for i in execs if not is_snapshot(i)), execs[0])
        if len(items) >= 10:
            return items[0]
    if items:
        return items[0]
    later = search_events(
        tenant_id,
        start=before + timedelta(seconds=1),
        end=before + TREE_WINDOW,
        feed="process_events",
        device_id=device_id,
        filters=[Filter("process_guid", "eq", guid)],
        limit=50,
        skip_indexes=True,
    )["items"]
    later_execs = [i for i in later if (i.get("columns") or {}).get("action") not in _NOT_EXEC]
    return (later_execs or later)[-1] if later else None


def _gap(tail: dict[str, Any] | None, seen: set[str]) -> dict[str, Any] | None:
    """The parent the walk up could not find, named by what its child says (``tail`` = the topmost node found):

    * ``not_recorded``: the child names its parent's guid, but no row of that guid is in the data lake (it was
      already running when the sensor started and the agent sends no inventory, or it left before that, or its rows
      are past the retention);
    * ``no_identity``: the child names its parent only by pid (an agent without process guids).

    None at a root (``init``, ``kthreadd``, ``System``) or when the walk stopped on a cycle or on its depth."""
    if tail is None:
        return None
    c = tail.get("columns") or {}
    parent_guid = str(c.get("parent_guid") or "")
    try:
        ppid = int(c.get("ppid") or 0)
    except (TypeError, ValueError):
        ppid = 0
    if GUID_RE.fullmatch(parent_guid):
        if parent_guid in seen:
            return None
        pid = guid_pid(parent_guid)
        return {"pid": pid, "guid": parent_guid, "start": guid_start(parent_guid), "reason": "not_recorded"}
    try:
        own = int(c.get("pid") or 0)
    except (TypeError, ValueError):
        own = 0
    if ppid in _ROOT_PIDS or own in _ROOT_PIDS:
        return None
    return {"pid": ppid, "guid": "", "start": None, "reason": "no_identity"}


def _unique_children(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per child process, oldest first: the agent inventories a running process again on each sensor start
    and once a day, so a child can have its exec and several inventory rows. The exec wins (the moment it started);
    a child known only from the inventory keeps its oldest row. Rows without a guid stay as they are."""
    chosen: dict[str, dict[str, Any]] = {}
    out: list[dict[str, Any]] = []
    for row in sorted(rows, key=lambda r: (r["observed_at"], r["event_id"])):
        g = str((row.get("columns") or {}).get("process_guid") or "")
        if not g:
            out.append(row)
            continue
        prev = chosen.get(g)
        if prev is None or (is_snapshot(prev) and not is_snapshot(row)):
            chosen[g] = row
    out.extend(chosen.values())
    out.sort(key=lambda r: (r["observed_at"], r["event_id"]))
    return out


def process_tree_by_guid(
    tenant_id: str, device_id: str, guid: str, at: datetime, starts: dict[str, int] | None = None
) -> dict[str, Any]:
    """The tree of one process named by its guid (contract deteccao-contexto §2): the newest exec of that guid
    before ``at`` (a guid can exec more than once; the newest image is the one that ran last), its ancestors by
    ``parent_guid`` and the processes it started (``parent_guid = guid``). A guid is unique per boot: no pid reuse
    can mislead it. An ancestor that was running before the sensor started is found by the agent's inventory row
    (``action = snapshot``); without one (older agent, past the retention) the walk stops there and ``gap`` names
    that parent from its child's row, so the chain never ends silently. The alert's own ``lineage`` also carries
    it (``openedr.alerts.context``). ``starts`` (guid -> process start in Unix seconds, from that lineage) only
    narrows the scans; the tree is the same with or without it."""
    if not GUID_RE.fullmatch(guid):
        raise ApiError(400, "invalid_request", "guid must be <boot>:<pid>:<start_ticks> or win:<pid>:<create_time>")
    starts = starts or {}
    process = _exec_by_guid(tenant_id, device_id, guid, at, starts.get(guid))
    ancestors: list[dict[str, Any]] = []
    current = process
    seen = {guid}
    gap: dict[str, Any] | None = None
    while current is not None and len(ancestors) < TREE_DEPTH:
        parent_guid = current["columns"].get("parent_guid") or ""
        if not GUID_RE.fullmatch(parent_guid) or parent_guid in seen:
            gap = _gap(current, seen)
            break
        seen.add(parent_guid)
        parent = _exec_by_guid(tenant_id, device_id, parent_guid, current["observed_at"], starts.get(parent_guid))
        if parent is None:
            gap = _gap(current, seen - {parent_guid})
            break
        ancestors.append(parent)
        current = parent
    # Children name this exact guid, so the window can start where the process did: its exec, or for a process known
    # only from the inventory, its start (the Windows guid, the alert's lineage) or else the whole window before it.
    if process is None:
        start = at - timedelta(days=1)
    elif is_snapshot(process):
        began = starts.get(guid) or guid_start(guid)
        floor = process["observed_at"] - TREE_WINDOW
        start = max(floor, datetime.fromtimestamp(began, tz=UTC) - START_SLACK) if began else floor
    else:
        start = process["observed_at"]
    children = search_events(
        tenant_id,
        start=start,
        end=max(start, process["observed_at"] if process is not None else start) + TREE_WINDOW,
        feed="process_events",
        device_id=device_id,
        filters=[Filter("parent_guid", "eq", guid)],
        limit=100,
        skip_indexes=True,
    )["items"]
    children = [c for c in children if (c.get("columns") or {}).get("action") not in _NOT_EXEC]
    return {"process": process, "ancestors": ancestors, "children": _unique_children(children), "gap": gap}


BUCKETS = {"5m": "5 MINUTE", "1h": "1 HOUR", "1d": "1 DAY"}


def timeline(tenant_id: str, device_id: str, start: datetime, end: datetime, bucket: str) -> list[dict[str, Any]]:
    if bucket not in BUCKETS:
        raise ApiError(400, "invalid_request", "bucket must be 5m, 1h or 1d")
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(start, 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
    ]
    sql = (
        f"SELECT toStartOfInterval(observed_at, INTERVAL {BUCKETS[bucket]}) AS ts, feed, "  # noqa: S608
        f"uniqExact(event_id) AS count FROM {clickhouse_db()}.events WHERE {' AND '.join(q.where)} "
        "GROUP BY ts, feed ORDER BY ts, feed LIMIT 20000"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    return _rows(result)


def ingest_by_feed(tenant_id: str, since: datetime) -> list[dict[str, Any]]:
    q = Query(tenant_id)
    q.where.append(f"received_at >= {q.bind(since, 'DateTime64(3)')}")
    sql = (
        f"SELECT feed, count() AS rows FROM {clickhouse_db()}.events WHERE {' AND '.join(q.where)} "  # noqa: S608
        "GROUP BY feed ORDER BY rows DESC LIMIT 200"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    return _rows(result)


def action_result(tenant_id: str, device_id: str, action_id: str) -> dict[str, Any] | None:
    """The newest ``action_result`` row the agent sent for this action (14_agent_daemon/sink.rs)."""
    q = Query(tenant_id)
    q.where += [
        "feed = 'action_result'",
        f"device_id = {q.bind(device_id, 'String')}",
        f"columns['action_id'] = {q.bind(action_id, 'String')}",
    ]
    sql = (
        f"SELECT columns, observed_at FROM {clickhouse_db()}.events FINAL "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} ORDER BY observed_at DESC LIMIT 1"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    if not result.result_rows:
        return None
    columns = dict(result.result_rows[0][0])
    data: Any = None
    raw = columns.get("data", "")
    if raw:
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
    live = None
    if isinstance(data, dict) and data.get("type") == "sensor.response.liveQuery":
        live = {
            "columns": data.get("columns") or [],
            "rows": data.get("rows") or [],
            "row_count": (data.get("queryMeta") or {}).get("rowCount"),
        }
    return {
        "status": columns.get("status", ""),
        "reason": columns.get("reason", ""),
        "message": columns.get("message", ""),
        "started_at": columns.get("started_at", ""),
        "finished_at": columns.get("finished_at", ""),
        "data_truncated": columns.get("data_truncated") == "true",
        "live_query": live,
        "data": None if live is not None else data,
    }


# ----------------------------------------------------------------------------- FIM (Windows Server, crate 24)

FIM_CHANGES = (
    "file_create",
    "file_modify",
    "file_delete",
    "file_rename",
    "file_attributes",
    "file_security",
    "dir_create",
    "dir_delete",
    "dir_rename",
    "dir_attributes",
    "dir_security",
    "reg_key_create",
    "reg_key_delete",
    "reg_value_set",
    "reg_value_delete",
    "fim_overflow",
    "fim_rescan",
)
FIM_COLUMNS = tuple(name for name, _ in _FIM)
FIM_SQL_PATH_INDEXES = ("idx_path", "idx_old_path")


def fim_events(
    tenant_id: str,
    device_id: str,
    start: datetime,
    end: datetime,
    *,
    path: str | None = None,
    changes: list[str] | None = None,
    alerts_only: bool = False,
    before: tuple[datetime, str] | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """A device's FIM records, newest first: ``path`` is a case-insensitive substring of the path or old path,
    ``changes`` a subset of :data:`FIM_CHANGES`, ``before`` the keyset cursor (observed_at, event_id)."""
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(start, 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
    ]
    if path:
        # LIKE on lowerUTF8(path)/lowerUTF8(old_path) is what their ngram indexes can skip granules on
        # (positionCaseInsensitive* cannot use them). LIKE metacharacters in the needle are escaped.
        escaped = path[:512].lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        needle = q.bind(f"%{escaped}%", "String")
        q.where.append(f"(lowerUTF8(path) LIKE {needle} OR lowerUTF8(old_path) LIKE {needle})")
    if changes:
        bad = [c for c in changes if c not in FIM_CHANGES]
        if bad:
            raise ApiError(400, "invalid_request", f"unknown change type(s): {', '.join(sorted(bad))}")
        q.where.append(f"change IN {q.bind(list(changes), 'Array(String)')}")
    if alerts_only:
        q.where.append("alert = 1")
    if before is not None:
        at, eid = before
        q.where.append(f"(observed_at, event_id) < ({q.bind(at, 'DateTime')}, {q.bind(eid, 'String')})")
    limit = max(1, min(limit, MAX_LIMIT))
    sql = (
        f"SELECT event_id, observed_at, received_at, {', '.join(FIM_COLUMNS)} "  # noqa: S608 - fixed identifiers
        f"FROM {clickhouse_db()}.ev_fim WHERE {' AND '.join(q.where)} "
        # No FINAL (it disables data skipping): a re-delivered row shares observed_at and event_id, so the
        # newest copy (ReplacingMergeTree version = received_at) is kept with LIMIT 1 BY.
        f"ORDER BY observed_at DESC, event_id DESC, received_at DESC LIMIT 1 BY event_id LIMIT {limit}"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    return [{**r, "event_id": _text(r["event_id"])} for r in _rows(result)]
