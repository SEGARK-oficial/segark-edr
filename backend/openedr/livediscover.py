"""Live Discover: the query library, the agent's LiveQuery schema, typed variables and results.

The agent is the authority (SEGARK agent, repository ``segark-edr-agent``, crate 10): the schema
(``data/livequery_tables.json``) is generated from its table providers and the system library
(``data/live_discover_library.json``) holds only queries that were run against the real agent
(``e2e/live_discover_validate.py`` records the outcome per query).

Safety rules enforced here:

* variables are substituted as **one SQL literal each** (a quoted string with ``'`` doubled, or a
  validated integer); a placeholder inside a string literal or comment is refused, so a value can
  never become SQL syntax;
* an optional variable left empty becomes ``NULL``, which the SQL reads as "all" (``($$x$$ IS NULL OR ...)``);
* a text variable with a match mode (``contains``/``prefix``) becomes a ``LIKE`` pattern with ``\\ % _`` escaped,
  read by the SQL as ``col LIKE $$x$$ ESCAPE '\\'``;
* an ``ip_or_cidr`` variable is read through the console macro ``ip_matches(<column>, $$x$$)``, expanded here into
  an equality, an address-prefix ``LIKE`` (IPv4 /8 /16 /24, IPv6 prefixes of whole non-zero groups) or the agent's
  ``ip_in_cidr`` function (any other prefix: only agents announcing ``liveQueryCidr`` run it);
* :func:`check_template` refuses the shapes that would break these rules (an optional or pattern variable on a
  column the agent requires with ``=``, a pattern without ``ESCAPE``, an ``ip_or_cidr`` outside ``ip_matches``);
* :func:`lint` compiles the SQL against empty stand-ins of the agent's tables with the agent's
  allowlists (read-only, registered tables, allowed functions) to reject what the agent would
  refuse as invalid before an action is signed; it never executes anything;
* result rows come only from the ``action_result`` rows of the action's own device.
"""

import ipaddress
import json
import re
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from openedr.http import ApiError

DATA = Path(__file__).with_name("data")
LIBRARY_FILE = DATA / "live_discover_library.json"
SCHEMA_FILE = DATA / "livequery_tables.json"

MAX_SQL_CHARS = 16384  # actions.LiveQueryPayload
VAR_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
PLACEHOLDER_RE = re.compile(r"\$\$([^$\s]{1,64})\$\$")
VARIABLE_TYPES = (
    "string",
    "integer",
    "path",
    "sha256",
    "md5",
    "ip",
    "username",
    "process_name",
    "port",
    "unix_time",
    "ip_or_cidr",
)
MAX_VARIABLES = 16
# How a text variable is compared: ``exact`` is the typed literal itself (``col = $$x$$``); ``contains`` and
# ``prefix`` (and ``exact`` on a variable that also offers them) are LIKE patterns with the value escaped.
MATCH_MODES = ("exact", "contains", "prefix")
MATCH_TYPES = ("string", "path", "process_name", "username")
LIKE_ESCAPE = "\\"
# The console macro of an ``ip_or_cidr`` variable, never sent to the agent (:func:`substitute` expands it).
IP_MATCH_RE = re.compile(
    r"(?i)\bip_matches\s*\(\s*((?:[A-Za-z_]\w*\.)?[A-Za-z_]\w*)\s*,\s*\$\$([a-z][a-z0-9_]{0,31})\$\$\s*\)"
)
# The agent's CIDR function: Linux and Windows agents announcing ``<capabilities schema="1" liveQueryCidr="true">``.
CIDR_FUNCTION = "ip_in_cidr"
CIDR_CAPABILITY = "liveQueryCidr"
# Functions the console knows before the vendored agent schema lists them (name -> arity of the lint stand-in).
CONSOLE_FUNCTIONS = {CIDR_FUNCTION: 2}
# IPv4 prefixes written as a textual address prefix (``10.1.%``): every agent matches them with LIKE.
IPV4_LIKE_PREFIXES = (8, 16, 24)
# A valid value per type, to compile a saved query whose variables have no default.
SAMPLE_VALUES = {
    "string": "x",
    "integer": "1",
    "path": "/tmp",  # noqa: S108 - a sample value to compile SQL, never opened
    "sha256": "0" * 64,
    "md5": "0" * 32,
    "ip": "127.0.0.1",
    "username": "root",
    "process_name": "sh",
    "port": "22",
    "unix_time": "0",
    "ip_or_cidr": "10.0.0.0/8",
}


PLATFORMS = ("linux", "windows")


@lru_cache(maxsize=2)
def schema(os_name: str = "linux") -> dict[str, Any]:
    if os_name not in PLATFORMS:
        raise ApiError(400, "invalid_platform", "platform must be linux or windows")
    source = SCHEMA_FILE if os_name == "linux" else DATA / "livequery_tables_windows.json"
    doc = json.loads(source.read_text())
    # ip_in_cidr joins the agent's allowlist with the liveQueryCidr capability: the console lists it before the
    # vendored schema is regenerated, so the lint and the schema reference know it (the run is gated per device).
    doc["functions"] = [*doc["functions"], *(f for f in CONSOLE_FUNCTIONS if f not in doc["functions"])]
    return doc


@lru_cache(maxsize=3)
def library(os_name: str = "linux") -> dict[str, Any]:
    """The system library of one platform, or ``"all"``: both in one document, each query with its ``os``."""
    if os_name == "all":
        return _merged_library()
    schema(os_name)  # validate the platform before choosing a static document
    source = LIBRARY_FILE if os_name == "linux" else DATA / "live_discover_library_windows.json"
    doc = json.loads(source.read_text())
    for q in doc["queries"]:
        q.setdefault("engine", "endpoint")
    return doc


def _merged_library() -> dict[str, Any]:
    """Linux and Windows libraries as one catalogue (one request for the console): categories in the libraries'
    order (Linux labels win), each query once with the platforms whose library lists it."""
    categories: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    docs = {os_name: library(os_name) for os_name in PLATFORMS}
    for os_name, doc in docs.items():
        for c in doc["categories"]:
            if all(k["id"] != c["id"] for k in categories):
                categories.append(c)
        for q in doc["queries"]:
            if q["id"] in by_id:
                by_id[q["id"]]["os"].append(os_name)
            else:
                by_id[q["id"]] = {**q, "os": [os_name]}
    linux = docs["linux"]
    return {
        "format": linux["format"],
        "agent_commit": linux["agent_commit"],
        "agent_commits": {os_name: doc.get("agent_commit") for os_name, doc in docs.items()},
        "validated_at": linux.get("validated_at"),
        "categories": categories,
        "queries": list(by_id.values()),
    }


@lru_cache(maxsize=1)
def _library_index() -> dict[str, dict[str, Any]]:
    return {q["id"]: q for os_name in ("linux", "windows") for q in library(os_name)["queries"]}


def system_query(ref: str) -> dict[str, Any] | None:
    return _library_index().get(ref)


def table_names(os_name: str = "linux") -> set[str]:
    return {t["name"] for t in schema(os_name)["tables"]}


# ----------------------------------------------------------------------------- variables


class VariableDef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=32)
    label: str = Field(default="", max_length=80)
    type: str = "string"
    default: str | None = Field(default=None, max_length=1024)
    required: bool = True
    description: str | None = Field(default=None, max_length=300)
    # The comparison the console starts with and, when there is a choice, the ones it offers ("é igual / contém /
    # começa com"). Any mode but exact makes the variable an escaped LIKE pattern (check_template).
    match: str = "exact"
    match_modes: list[str] | None = Field(default=None, min_length=1, max_length=len(MATCH_MODES))

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not VAR_NAME_RE.match(value):
            raise ValueError("variable names are lower-case letters, digits and _ (max 32), starting with a letter")
        return value

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in VARIABLE_TYPES:
            raise ValueError(f"type must be one of {', '.join(VARIABLE_TYPES)}")
        return value

    @field_validator("match")
    @classmethod
    def _match(cls, value: str) -> str:
        if value not in MATCH_MODES:
            raise ValueError(f"match must be one of {', '.join(MATCH_MODES)}")
        return value

    @field_validator("match_modes")
    @classmethod
    def _match_modes(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if any(m not in MATCH_MODES for m in value) or len(set(value)) != len(value):
            raise ValueError(f"match_modes are distinct values of {', '.join(MATCH_MODES)}")
        return [m for m in MATCH_MODES if m in value]

    @model_validator(mode="after")
    def _modes_fit_the_type(self) -> "VariableDef":
        if self.match_modes is not None and self.match not in self.match_modes:
            raise ValueError("match must be one of match_modes")
        if self.uses_like and self.type not in MATCH_TYPES:
            raise ValueError(f"contains/prefix apply to text variables ({', '.join(MATCH_TYPES)})")
        return self

    def modes(self) -> list[str]:
        """The comparisons the analyst may pick (the console starts on :attr:`match`)."""
        return list(self.match_modes or [self.match])

    @property
    def uses_like(self) -> bool:
        """An escaped LIKE pattern in every mode: the SQL must read it as ``LIKE $$x$$ ESCAPE '\\'``."""
        return self.modes() != ["exact"]


_USERNAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?")
_HEX = re.compile(r"[0-9a-fA-F]+")
# The ISO-8601 forms a unix_time accepts (the console checks the same): a date, optionally a time with seconds and
# a fraction, and an offset (``Z`` or ``±hh:mm``) only after a time. Without an offset it is UTC.
ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})?)?")
MAX_UNIX_TIME = 4_102_444_800  # 2100-01-01
_CIDR_RE = re.compile(r"[0-9A-Fa-f:.]+(?:/\d{1,3})?")
_PERCENT_HINT = "write a range as CIDR (10.0.0.0/8), not with %"


def _quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _text(value: str, max_len: int) -> str:
    if len(value) > max_len or any(ord(c) < 32 and c != "\t" for c in value) or "\x7f" in value:
        raise ValueError(f"text up to {max_len} characters without control characters")
    return value


def literal(var_type: str, raw: str) -> str:
    """The SQL literal for ``raw`` as ``var_type`` (ValueError when the value does not fit)."""
    value = raw.strip() if var_type != "string" else raw
    if var_type == "string":
        return _quote(_text(value, 1024))
    if var_type in ("integer", "port", "unix_time"):
        if var_type == "unix_time" and not re.fullmatch(r"-?\d{1,12}", value):
            if not ISO_RE.fullmatch(value):
                raise ValueError("a Unix time (seconds) or an ISO-8601 date")
            try:  # ISO-8601 date/time -> epoch seconds
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("a Unix time (seconds) or an ISO-8601 date") from exc
            value = str(int((parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp()))
        if not re.fullmatch(r"-?\d{1,18}", value):
            raise ValueError("an integer")
        number = int(value)
        if var_type == "port" and not 0 <= number <= 65535:
            raise ValueError("a port between 0 and 65535")
        if var_type == "unix_time" and not 0 <= number <= MAX_UNIX_TIME:
            raise ValueError("a Unix time between 1970 and 2100")
        return str(number)
    if var_type == "path":
        windows_absolute = bool(re.match(r"^[A-Za-z]:[\\/]", value)) or value.startswith("\\\\")
        if not (value.startswith("/") or windows_absolute) or len(value) > 4096 or "\n" in value:
            raise ValueError("an absolute path")
        return _quote(_text(value, 4096))
    if var_type in ("sha256", "md5"):
        size = 64 if var_type == "sha256" else 32
        if len(value) != size or not _HEX.fullmatch(value):
            raise ValueError(f"{size} hexadecimal characters")
        return _quote(value.lower())
    if var_type == "ip":
        if "%" in value:  # also an IPv6 zone (fe80::1%eth0): the agent reports addresses without one
            raise ValueError(f"an IPv4 or IPv6 address ({_PERCENT_HINT})")
        try:
            return _quote(str(ipaddress.ip_address(value)))
        except ValueError as exc:
            raise ValueError("an IPv4 or IPv6 address") from exc
    if var_type == "ip_or_cidr":
        return _quote(network(value).with_prefixlen)
    if var_type == "username":
        if not _USERNAME_RE.fullmatch(value):
            raise ValueError("a user name (letters, digits, _ . -, optionally ending in $)")
        return _quote(value)
    if var_type == "process_name":
        if not value or "/" in value:
            raise ValueError("a process name without '/'")
        return _quote(_text(value, 255))
    raise ValueError(f"unknown type {var_type}")


Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def network(raw: str) -> Network:
    """An ``ip_or_cidr`` value: an address (a /32 or /128) or ``address/prefix`` (host bits are ignored)."""
    value = raw.strip()
    if "%" in value:
        raise ValueError(f"an IP address or a CIDR range ({_PERCENT_HINT})")
    if not _CIDR_RE.fullmatch(value):
        raise ValueError("an IP address or a CIDR range such as 10.0.0.0/8")
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("an IP address or a CIDR range such as 10.0.0.0/8") from exc


def _ipv6_text_prefix(net: ipaddress.IPv6Network) -> str | None:
    """The text every address of ``net`` starts with, when there is one: a prefix of whole groups, none of them
    zero (the agent writes IPv6 compressed, RFC 5952, and a run of zero groups can turn into ``::``)."""
    if net.prefixlen == 0 or net.prefixlen % 16:
        return None
    groups = net.network_address.exploded.split(":")[: net.prefixlen // 16]
    if any(int(g, 16) == 0 for g in groups):
        return None
    return ":".join(format(int(g, 16), "x") for g in groups) + ":"


def needs_cidr_function(net: Network) -> bool:
    """Whether ``net`` compiles to the agent's ``ip_in_cidr`` instead of an equality or an address-prefix LIKE."""
    if net.prefixlen == net.max_prefixlen:
        return False
    if isinstance(net, ipaddress.IPv4Network):
        return net.prefixlen not in IPV4_LIKE_PREFIXES
    return _ipv6_text_prefix(net) is None


def ip_predicate(column: str, net: Network | None) -> str:
    """The SQL of ``ip_matches(column, value)``; ``NULL`` without a value (an optional variable left empty). An IPv4
    address or range also matches its IPv4-mapped IPv6 form (``::ffff:a.b.c.d``), as dual-stack sockets report it."""
    if net is None:
        return "NULL"
    escape = _quote(LIKE_ESCAPE)
    if net.prefixlen == net.max_prefixlen:
        addr = str(net.network_address)
        if isinstance(net, ipaddress.IPv4Network):
            return f"({column} = {_quote(addr)} OR {column} = {_quote('::ffff:' + addr)})"
        return f"{column} = {_quote(addr)}"
    if needs_cidr_function(net):
        return f"{CIDR_FUNCTION}({column}, {_quote(net.with_prefixlen)})"
    if isinstance(net, ipaddress.IPv4Network):
        prefix = ".".join(str(net.network_address).split(".")[: net.prefixlen // 8]) + "."
        return (
            f"({column} LIKE {_quote(prefix + '%')} ESCAPE {escape} "
            f"OR {column} LIKE {_quote('::ffff:' + prefix + '%')} ESCAPE {escape})"
        )
    return f"{column} LIKE {_quote(f'{_ipv6_text_prefix(net)}%')} ESCAPE {escape}"


def like_pattern(value: str, mode: str) -> str:
    """``value`` as the LIKE pattern of ``mode``, with ``\\``, ``%`` and ``_`` escaped (``ESCAPE '\\'``)."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return {"exact": escaped, "contains": f"%{escaped}%", "prefix": f"{escaped}%"}[mode]


def variable_literal(d: VariableDef, raw: str, mode: str) -> str:
    """The literal of ``raw`` for ``d`` compared by ``mode`` (ValueError when the value does not fit)."""
    if not d.uses_like:
        return literal(d.type, raw)
    value = raw if d.type == "string" else raw.strip()
    if not value:
        raise ValueError("a value (leave the field empty to search everything, when the variable is optional)")
    if d.type == "path" and mode == "contains":
        _text(value, 4096)  # a piece of a path need not be absolute
    else:
        literal(d.type, value)  # the value itself fits the type
    return _quote(like_pattern(value, mode))


@dataclass
class Segment:
    kind: str  # "code" | "string" | "ident" | "comment"
    text: str


def segments(sql: str) -> list[Segment]:
    """Split SQL into code, string literals, quoted identifiers and comments (SQLite rules)."""
    out: list[Segment] = []
    i, n, start = 0, len(sql), 0

    def flush(end: int) -> None:
        if end > start:
            out.append(Segment("code", sql[start:end]))

    while i < n:
        c = sql[i]
        if c in ("'", '"', "`", "["):
            flush(i)
            close = {"'": "'", '"': '"', "`": "`", "[": "]"}[c]
            j = i + 1
            while j < n:
                if sql[j] == close:
                    if close != "]" and j + 1 < n and sql[j + 1] == close:  # doubled quote
                        j += 2
                        continue
                    break
                j += 1
            out.append(Segment("string" if c == "'" else "ident", sql[i : j + 1]))
            i = start = j + 1
        elif sql.startswith("--", i):
            flush(i)
            j = sql.find("\n", i)
            j = n if j < 0 else j
            out.append(Segment("comment", sql[i:j]))
            i = start = j
        elif sql.startswith("/*", i):
            flush(i)
            j = sql.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(Segment("comment", sql[i:j]))
            i = start = j
        else:
            i += 1
    flush(n)
    return out


def placeholders(sql: str) -> list[str]:
    """Variable names used as ``$$name$$`` in code; refuses one inside a literal or identifier."""
    names: list[str] = []
    for seg in segments(sql):
        found = PLACEHOLDER_RE.findall(seg.text)
        if not found:
            continue
        if seg.kind in ("string", "ident"):
            raise ApiError(
                400,
                "invalid_variable",
                f"variable $${found[0]}$$ is inside a quoted literal: write it outside the quotes, "
                "e.g. '%' || $$name$$ || '%'",
            )
        if seg.kind == "code":
            for name in found:
                if not VAR_NAME_RE.match(name):
                    raise ApiError(400, "invalid_variable", f"invalid variable name {name!r}")
                if name not in names:
                    names.append(name)
    return names


def substitute(
    sql: str,
    defs: Iterable[VariableDef],
    values: dict[str, str] | None,
    match: dict[str, str] | None = None,
) -> tuple[str, dict[str, str]]:
    """Replace every ``$$name$$`` in code with the literal of its typed value, and every
    ``ip_matches(column, $$name$$)`` with its predicate (:func:`ip_predicate`).

    ``match`` picks the comparison of a variable that offers several (:meth:`VariableDef.modes`); the variable's
    ``match`` otherwise. An optional variable without a value (nor a default) is ``NULL``: "all".
    Returns the final SQL and the values used (for the run record). Raises 400 for unknown,
    missing or invalid values.
    """
    by_name = {d.name: d for d in defs}
    values = dict(values or {})
    match = dict(match or {})
    used = placeholders(sql)
    unknown = [n for n in used if n not in by_name] + [n for n in (*values, *match) if n not in by_name]
    if unknown:
        raise ApiError(400, "unknown_variable", f"variable $${unknown[0]}$$ is not declared")
    literals: dict[str, str] = {}
    networks: dict[str, Network | None] = {}
    applied: dict[str, str] = {}
    for name in used:
        d = by_name[name]
        mode = match.get(name, d.match)
        if mode not in d.modes():
            raise ApiError(
                400, "invalid_variable", f"variable $${name}$$ compares by {', '.join(d.modes())}, not {mode!r}"
            )
        raw = values.get(name)
        if raw is None or raw == "":
            raw = d.default
        if raw is None or raw == "":
            if d.required:
                raise ApiError(400, "missing_variable", f"variable $${name}$$ needs a value")
            literals[name] = "NULL"
            networks[name] = None
            continue
        if not isinstance(raw, str):
            raise ApiError(400, "invalid_variable", f"variable $${name}$$ must be sent as text")
        try:
            literals[name] = variable_literal(d, raw, mode)
            if d.type == "ip_or_cidr":
                networks[name] = network(raw)
        except ValueError as exc:
            raise ApiError(400, "invalid_variable", f"variable $${name}$$ ({d.type}): {exc}") from exc
        applied[name] = raw

    def expand_ip(m: re.Match[str]) -> str:
        column, name = m.group(1), m.group(2)
        if by_name[name].type != "ip_or_cidr":
            raise ApiError(400, "invalid_variable", f"ip_matches(column, $${name}$$) takes an ip_or_cidr variable")
        return ip_predicate(column, networks[name])

    parts = []
    for seg in segments(sql):
        if seg.kind == "code":
            code = IP_MATCH_RE.sub(expand_ip, seg.text)
            parts.append(PLACEHOLDER_RE.sub(lambda m: literals[m.group(1)], code))
        else:
            parts.append(seg.text)
    return "".join(parts), applied


def cidr_ranges(defs: Iterable[VariableDef], values: dict[str, str] | None) -> list[str]:
    """The ``ip_or_cidr`` values (or defaults) that compile to the agent's ``ip_in_cidr``."""
    out: list[str] = []
    for d in defs:
        raw = (values or {}).get(d.name) or d.default
        if d.type != "ip_or_cidr" or not raw:
            continue
        try:
            net = network(raw)
        except ValueError:
            continue
        if needs_cidr_function(net):
            out.append(net.with_prefixlen)
    return out


# ----------------------------------------------------------------------------- lint


@dataclass
class LintResult:
    tables: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)


_SQLITE_FUNCTION, _SQLITE_READ, _SQLITE_SELECT, _SQLITE_RECURSIVE = 31, 20, 21, 33
_lint_local = threading.local()


def _stub(*_: Any) -> None:
    return None


class _StubAggregate:
    def step(self, *_: Any) -> None:
        return None

    def finalize(self) -> None:
        return None


def _connection(os_name: str = "linux") -> sqlite3.Connection:
    cache_key = "conn_" + os_name
    conn = getattr(_lint_local, cache_key, None)
    if conn is None:
        conn = sqlite3.connect(":memory:", check_same_thread=True)
        for t in schema(os_name)["tables"]:
            cols = [*t["columns"], *t["hidden_columns"]]
            body = ", ".join(f'"{c["name"]}" {c["type"]}' for c in cols)
            conn.execute(f'CREATE TABLE "{t["name"]}" ({body})')
        for name in ("regex_match", "regex_split", "split"):
            conn.create_function(name, 3, _stub, deterministic=True)
        for name, arity in CONSOLE_FUNCTIONS.items():
            conn.create_function(name, arity, _stub, deterministic=True)
        # The agent bundles SQLite 3.46 (rusqlite 0.32.1); the platform's own SQLite may be older
        # (Debian bookworm: 3.40) and miss some allowed functions (concat, unhex, timediff...):
        # stand-ins with any arity keep the lint from refusing SQL the agent accepts.
        for name in schema(os_name)["functions"]:
            if not name.isidentifier():
                continue
            try:
                conn.execute(f"EXPLAIN SELECT {name}(1)").fetchall()
            except sqlite3.OperationalError as exc:
                if "no such function" in str(exc):
                    if name in ("string_agg", "group_concat", "count", "sum", "total", "avg"):
                        conn.create_aggregate(name, -1, _StubAggregate)  # type: ignore[arg-type]
                    else:
                        conn.create_function(name, -1, _stub)
        # Load the schema and initialise the eponymous JSON tables now: older SQLite versions
        # read sqlite_master the first time they are used, which the authorizer would refuse.
        for warm_up in (
            "SELECT * FROM sqlite_master",
            "SELECT * FROM json_each('[]')",
            "SELECT * FROM json_tree('[]')",
        ):
            conn.execute(warm_up).fetchall()
        conn.execute("PRAGMA query_only = ON")
        # The agent's engine limits (sql_engine.rs EngineConfig::default).
        conn.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 64 * 1024)
        conn.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 128 if os_name == "windows" else 200)
        conn.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 64 if os_name == "windows" else 100)
        conn.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 8 if os_name == "windows" else 16)
        conn.setlimit(sqlite3.SQLITE_LIMIT_FUNCTION_ARG, 32)
        conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        setattr(_lint_local, cache_key, conn)
    return conn


def lint(sql: str, os_name: str = "linux") -> LintResult:
    """Compile (never run) ``sql`` against the agent's schema and allowlists.

    Raises ``ApiError(400, "invalid_sql")`` with the reason for what the agent would refuse as
    invalid: syntax, unknown table/column/function, a write, more than one statement.
    """
    if not sql.strip():
        raise ApiError(400, "invalid_sql", "empty SQL")
    if len(sql) > MAX_SQL_CHARS:
        raise ApiError(400, "invalid_sql", f"SQL is limited to {MAX_SQL_CHARS} characters")
    if "\x00" in sql:
        raise ApiError(400, "invalid_sql", "SQL contains a NUL byte")
    code = [s.text for s in segments(sql) if s.kind == "code"]
    joined = " ".join(code).strip()
    if ";" in joined.rstrip(" \t\r\n;") or not re.match(r"(?is)^\s*(select|with|values)\b", joined):
        raise ApiError(400, "invalid_sql", "only one SELECT statement (WITH ... SELECT allowed)")
    allowed_tables = table_names(os_name) | ({"json_each", "json_tree"} if os_name == "linux" else set())
    allowed_functions = set(schema(os_name)["functions"])
    result = LintResult()
    denied: list[str] = []

    def authorizer(action: int, arg1: str | None, arg2: str | None, db: str | None, _src: str | None) -> int:
        if action in (_SQLITE_SELECT, _SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        if action == _SQLITE_READ:
            name = (arg1 or "").lower()
            if name in allowed_tables:
                if name not in result.tables:
                    result.tables.append(name)
                return sqlite3.SQLITE_OK
            if db is None and not name.startswith(("sqlite_", "pragma_")):
                return sqlite3.SQLITE_OK  # a CTE or subquery name
            denied.append(f"reading table {arg1!r}")
            return sqlite3.SQLITE_DENY
        if action == _SQLITE_FUNCTION:
            name = (arg2 or "").lower()
            if name in allowed_functions:
                if name not in result.functions:
                    result.functions.append(name)
                return sqlite3.SQLITE_OK
            denied.append(f"function {arg2!r}")
            return sqlite3.SQLITE_DENY
        denied.append("an operation other than SELECT")
        return sqlite3.SQLITE_DENY

    conn = _connection(os_name)
    conn.set_authorizer(authorizer)
    try:
        conn.execute("EXPLAIN " + sql.strip().rstrip(";")).fetchall()
    except sqlite3.ProgrammingError as exc:
        if "binding" in str(exc):  # "?", ":x", "$x", "@x": the agent binds nothing
            raise ApiError(400, "invalid_sql", "SQL parameters are not supported: use $$name$$ variables") from exc
        raise ApiError(400, "invalid_sql", str(exc)[:300]) from exc
    except sqlite3.Error as exc:
        reason = f"not allowed by the agent: {denied[0]}" if denied else str(exc)
        raise ApiError(400, "invalid_sql", reason[:300]) from exc
    except ValueError as exc:  # e.g. "the query contains a null character"
        raise ApiError(400, "invalid_sql", str(exc)[:300]) from exc
    finally:
        conn.set_authorizer(None)
    if os_name == "windows":
        _check_required_constraints(sql, result.tables)
    return result


# Operators the Windows agent pushes down on a mandatory column (crates/windows/22_live_query/live_query.rs,
# `constrained`): without one of them the agent has NO plan for the table and refuses the query.
_REQUIRED_OPS = {"journal_events": ("=", "in")}
_DEFAULT_REQUIRED_OPS = ("=", "in", "like")


def _check_required_constraints(sql: str, tables: list[str]) -> None:
    """Conservative mirror of the agent's mandatory pushdown (``required_any`` in the Windows schema): a
    table that requires ``=``/``IN``/``LIKE`` on a key column (``registry`` on key/path, ``journal_events``
    on subject) must have such a predicate, else the agent refuses the query (an unbounded registry hive
    or journal scan). ``<>``, ``!=``, ``NOT IN``/``NOT LIKE`` and ranges never satisfy it."""
    by_name = {t["name"]: t for t in schema("windows")["tables"]}
    parts: list[str] = []
    for seg in segments(sql):
        if seg.kind == "code":
            parts.append(seg.text)
        elif seg.kind == "string":
            parts.append(" 'lit' ")
        elif seg.kind == "ident":
            parts.append(" " + seg.text[1:-1].replace('""', '"') + " ")
        else:
            parts.append(" ")
    code = "".join(parts)
    for table in tables:
        required = by_name.get(table, {}).get("required_any") or []
        if not required:
            continue
        ops = _REQUIRED_OPS.get(table, _DEFAULT_REQUIRED_OPS)
        cols = "|".join(re.escape(c) for c in required)
        alternatives = []
        if "=" in ops:
            alternatives.append(r"(?<![<>!=])==?(?!=)")
        if "in" in ops:
            alternatives.append(r"(?<!\bnot\s)\bin\b")
        if "like" in ops:
            alternatives.append(r"(?<!\bnot\s)\blike\b")
        op = "|".join(alternatives)
        column = rf"(?<![\w.])(?:[A-Za-z_]\w*\.)?(?:{cols})\b"
        forward = re.compile(rf"{column}\s*(?:{op})", re.I)
        backward = re.compile(rf"'lit'\s*(?<![<>!=])==?\s*{column}", re.I) if "=" in ops else None
        if not forward.search(code) and not (backward and backward.search(code)):
            wanted = ", ".join(o.upper() for o in ops)
            raise ApiError(
                400,
                "invalid_sql",
                f"{table} requires {wanted} on {' or '.join(required)}: the agent refuses unbounded scans",
            )


_FROM_RE = re.compile(r"""(?i)\b(?:from|join)\s+["`\[]?([A-Za-z_]\w*)["`\]]?(?:\s+(?:as\s+)?([A-Za-z_]\w*))?""")
_NOT_ALIAS = {
    "where", "join", "left", "right", "inner", "outer", "cross", "natural", "on", "using", "group", "order",
    "limit", "union", "except", "intersect", "window", "having",
}  # fmt: skip
_COLUMN = r'(?:([A-Za-z_]\w*)\.)?"?([A-Za-z_]\w*)"?'


def _shape(sql: str) -> str:
    """The SQL with comments blanked and quoted identifiers unquoted (string literals stay: ``ESCAPE '\\'``)."""
    parts = []
    for seg in segments(sql):
        if seg.kind == "comment":
            parts.append(" ")
        elif seg.kind == "ident":
            parts.append(seg.text[1:-1])
        else:
            parts.append(seg.text)
    return "".join(parts)


def _required_columns(tables: Iterable[str]) -> dict[str, set[str]]:
    """``required_any`` columns of the tables a query reads (both platforms: names do not collide)."""
    wanted = set(tables)
    out: dict[str, set[str]] = {}
    for os_name in PLATFORMS:
        for t in schema(os_name)["tables"]:
            if t["name"] in wanted and t.get("required_any"):
                out.setdefault(t["name"], set()).update(c.lower() for c in t["required_any"])
    return out


def check_template(sql: str, defs: Iterable[VariableDef], tables: Iterable[str]) -> None:
    """Refuse a template whose variables break the console's contract with the agent (400 ``invalid_variable``):

    * a pattern variable (``contains``/``prefix``) read other than ``<col> LIKE $$x$$ ESCAPE '\\'``;
    * an ``ip_or_cidr`` variable read other than ``ip_matches(<col>, $$x$$)``;
    * an optional or pattern variable compared with a column the agent requires with ``=`` on every query
      (``required_any``: ``file``/``hash`` path and directory, ``grep`` path, Windows ``registry`` key/path,
      ``journal_events`` subject): there is no "all" and no pattern for them, the agent refuses the scan.

    ``$$x$$ IS NULL`` / ``IS NOT NULL`` is always allowed (the "empty = all" guard)."""
    by_name = {d.name: d for d in defs}
    names = placeholders(sql)
    shape = _shape(sql)
    for m in re.finditer(r"(?i)\bip_matches\s*\(", shape):
        if not IP_MATCH_RE.match(shape, m.start()):
            raise ApiError(
                400, "invalid_sql", "ip_matches takes a column and an ip_or_cidr variable: ip_matches(col, $$ip$$)"
            )
    for name in names:
        d = by_name.get(name)
        if d is None:
            continue
        ph = re.escape(f"$${name}$$")
        null_checks = len(re.findall(rf"(?i){ph}\s+is\s+(?:not\s+)?null\b", shape))
        total = len(re.findall(ph, shape))
        if d.type == "ip_or_cidr":
            reads = sum(1 for m in IP_MATCH_RE.finditer(shape) if m.group(2) == name)
            if reads == 0 or null_checks + reads != total:
                raise ApiError(
                    400,
                    "invalid_variable",
                    f"variable $${name}$$ (ip_or_cidr) is read as ip_matches(<column>, $${name}$$): an address or a "
                    "CIDR range is not a literal",
                )
        elif d.uses_like:
            reads = len(re.findall(rf"(?i)\blike\s+{ph}\s+escape\s+'\\'", shape))
            if reads == 0 or null_checks + reads != total:
                raise ApiError(
                    400,
                    "invalid_variable",
                    f"variable $${name}$$ compares by {'/'.join(d.modes())}: write "
                    f"<column> LIKE $${name}$$ ESCAPE '\\' (the value arrives as an escaped pattern)",
                )
    required = _required_columns(tables)
    if not required:
        return
    alias_of: dict[str, str] = {}
    for m in _FROM_RE.finditer(shape):
        table, alias = m.group(1).lower(), m.group(2)
        if table in required:
            alias_of[table] = table
            if alias and alias.lower() not in _NOT_ALIAS:
                alias_of[alias.lower()] = table
    for name in names:
        d = by_name.get(name)
        if d is None or (d.required and not d.uses_like):
            continue
        ph = re.escape(f"$${name}$$")
        forward = re.finditer(rf"(?i){_COLUMN}\s*(?:==?|(?:not\s+)?like|glob|in\s*\(\s*)\s*{ph}", shape)
        backward = re.finditer(rf"(?i){ph}\s*==?\s*{_COLUMN}", shape)
        for m in [*forward, *backward]:
            qualifier, column = (m.group(1) or "").lower(), m.group(2).lower()
            if qualifier:
                candidates = [alias_of[qualifier]] if qualifier in alias_of else []
            else:
                candidates = sorted(set(alias_of.values()))
            for table in candidates:
                if column in required[table]:
                    kind = "optional (empty = all)" if not d.required else f"a {'/'.join(d.modes())} pattern"
                    raise ApiError(
                        400,
                        "invalid_variable",
                        f"variable $${name}$$ is {kind} but filters {table}.{column}, which the agent requires as "
                        f"{column} = '<value>' on every query: make it required and exact",
                    )


def lint_template(sql: str, defs: list[VariableDef]) -> LintResult:
    """Lint a query that still has its ``$$variables$$`` (each at its default or a sample), then
    :func:`check_template` its variables."""
    sample = {d.name: d.default or SAMPLE_VALUES[d.type] for d in defs}
    final, _ = substitute(sql, defs, sample)
    try:
        result = lint(final)
    except ApiError as linux_error:
        try:
            result = lint(final, "windows")
        except ApiError:
            raise linux_error from None
    check_template(sql, defs, result.tables)
    return result


def needs_for(tables: Iterable[str], privilege: str) -> list[str]:
    by_name = {t["name"]: t for t in schema()["tables"]}
    needs: list[str] = []
    for t in tables:
        for need in by_name.get(t, {}).get("needs", []):
            if need != "root" and need not in needs:
                needs.append(need)
    if privilege == "root_required":
        needs.append("root")
    return needs


# ----------------------------------------------------------------------------- results

OUTCOME_LABELS = (
    "pending",
    "running",
    "ok",
    "empty",
    "truncated",
    "invalid",
    "unavailable",
    "too_large",
    "too_expensive",
    "timeout",
    "failed",
    "rejected",
    "expired",
    "cancelled",
)

# Messages of QueryError::Invalid (sql_engine.rs map_err/check_sql_text) and raw SQLite errors.
_INVALID_HINTS = (
    "query refused:",
    "no such",
    "syntax error",
    "unrecognized token",
    "incomplete input",
    "misuse",
    "wrong number of arguments",
    "ambiguous column",
    "operação não permitida",
    "exige restrição",
    "sql vazio",
    "sql excede",
    "byte nul",
    "statement",
    "falha ao preparar",
    "valor ou sql excede",
)
# Messages of QueryError::Unavailable (tables/*.rs TableError::Unavailable/Io).
_UNAVAILABLE_HINTS = (
    "table unavailable:",
    "eventstore",
    "requer root",
    "indisponível",
    "indisponivel",
    "ilegível",
    "ilegivel",
    "sem fonte",
    "não é suportado",
)


def classify(state: str, result: dict[str, Any]) -> str:
    """The run-level outcome of one device's LiveQuery action (see :data:`OUTCOME_LABELS`)."""
    if state in ("requested", "queued", "delivered"):
        return "pending"
    if state == "accepted":
        return "running"
    if state in ("expired", "cancelled", "rejected"):
        return state
    # The action_result row carries the message; until it arrives, the ack summary has it too.
    message = (result.get("result_message") or result.get("summary") or "").lower()
    status = result.get("result_status") or result.get("agent_status") or ""
    if state == "succeeded":
        if result.get("result_data_truncated"):
            return "truncated"
        return "empty" if result.get("result_row_count", 0) == 0 else "ok"
    if status == "timed_out" or "tempo máximo" in message or "query deadline exceeded" in message:
        return "timeout"
    # The agent's SQL budget (operations of the engine) is not the size of the result: a query that reads a whole
    # event store or joins it with itself ends here, and the way out is a window or fewer JOINs, not a LIMIT.
    if any(h in message for h in ("orçamento de recursos", "query resource limit exceeded")):
        return "too_expensive"
    if "resultado truncado" in message:
        return "too_large"
    if any(h in message for h in _UNAVAILABLE_HINTS):
        return "unavailable"
    if any(h in message for h in _INVALID_HINTS):
        return "invalid"
    return "failed"


def parse_live_result(raw: str) -> tuple[list[str], list[list[str]]] | None:
    """``(columns, rows)`` of an agent LiveQuery result (``live_query.rs`` ``to_value``)."""
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("type") != "sensor.response.liveQuery":
        return None
    columns = [str(c.get("name", "")) if isinstance(c, dict) else str(c) for c in data.get("columns") or []]
    rows = [[("" if v is None else str(v)) for v in r] for r in data.get("rows") or [] if isinstance(r, list)]
    return columns, rows


def live_rows_total(raw: str) -> int | None:
    """The rows the query returned when the agent cut its result to the transport cap (agent contract §6.7:
    ``queryMeta.rowsTotal`` with ``truncated``); None for a whole result or an agent that does not say."""
    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        return None
    meta = data.get("queryMeta") if isinstance(data, dict) else None
    if not isinstance(meta, dict) or meta.get("truncated") is not True:
        return None
    total = meta.get("rowsTotal")
    return total if type(total) is int and total >= 0 else None


def fetch_results(
    tenant_id: str, actions: list[tuple[str, str]], since: datetime
) -> dict[str, tuple[list[str], list[list[str]]]]:
    """LiveQuery results of ``(action_id, device_id)`` pairs, one data lake query per call.

    Only a row sent by the action's own device counts (another device cannot inject rows into
    someone else's result)."""
    from openedr import clickhouse
    from openedr.search import Query, clickhouse_db

    if not actions:
        return {}
    expected = dict(actions)
    q = Query(tenant_id)
    q.where += [
        "feed = 'action_result'",
        f"device_id IN {q.bind(sorted(set(expected.values())), 'Array(String)')}",
        f"columns['action_id'] IN {q.bind(sorted(expected), 'Array(String)')}",
        f"observed_at >= {q.bind(since - timedelta(days=1), 'DateTime')}",
    ]
    sql = (
        f"SELECT columns['action_id'] AS action_id, device_id, columns['data'] AS data "  # noqa: S608
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} "
        "ORDER BY observed_at DESC LIMIT 1 BY action_id, device_id"
    )
    out: dict[str, tuple[list[str], list[list[str]]]] = {}
    for action_id, device_id, data in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows:
        if expected.get(action_id) != device_id or action_id in out:
            continue
        parsed = parse_live_result(data)
        if parsed is not None:
            out[action_id] = parsed
    return out
