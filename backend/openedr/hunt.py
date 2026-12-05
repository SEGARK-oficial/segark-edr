"""Hunting with SQL on the data lake (docs/features/hunting-sql.md).

The analyst writes ClickHouse SQL over the hunting views of datalake migration 0017 (``process``, ``file``,
``network``, ``dns``, ``auth``, ``detection``, ``av``, ``fim``, ``events``), with ``$$Name$$`` variables in the style of
Live Discover. Safety, in the order a query meets it:

* :func:`analyze` tokenizes the SQL the way ClickHouse does (string literals with ``\\`` escapes and doubled quotes,
  quoted identifiers, ``--`` and ``/* */`` comments) and refuses: more than one statement, anything not starting with
  ``SELECT``/``WITH``, the keywords and functions of contract §1 (``SETTINGS``, ``FORMAT``, ``INTO OUTFILE``, DDL,
  ``system.``, table functions...), names qualified with a database, tables that are not a hunting view or a CTE of
  the query, and more than 32 KiB. Every refusal carries the line and column;
* :func:`compile_query` rebuilds the SQL from the tokens: comments are dropped, string literals are re-emitted with
  the same boundaries, and every ``$$Name$$`` becomes a bound parameter ``{v_<slug>:<Type>}`` (inside a literal the
  literal becomes ``concat(...)``), so a value never becomes SQL text. The result is wrapped as
  ``SELECT * FROM (<sql>) LIMIT <limit + 1>``;
* the query runs with the tenant's pinned ClickHouse reader (row policy, ``readonly = 2``, 30 s, 100 000 rows, 4 GB),
  in the hunt database (bare names are views; raw tables live in another database), with the window as the query
  settings ``SQL_openedr_from`` / ``SQL_openedr_to`` that every view reads. ``SETTINGS`` is refused in the SQL, so the
  analyst cannot widen it.

A run is asynchronous: :func:`start_run` records a ``hunt_run`` row and runs the query on a worker thread of this API
process; any API worker answers progress (``system.processes``, the reader sees only its own queries) and cancellation
(``KILL QUERY`` by ``query_id``) through ClickHouse, and the result rows land in PostgreSQL (≤ 10 000 rows, ≤ 8 MiB,
kept 24 h).
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import decimal
import hashlib
import ipaddress
import json
import logging
import math
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from openedr import audit, clickhouse
from openedr.http import ApiError
from openedr.logs import log_event
from openedr.models import HuntRun
from openedr.timeutil import iso, to_utc, utc_now

logger = logging.getLogger("openedr.hunt")

DATA = Path(__file__).with_name("data")
SCHEMA_FILE = DATA / "hunt_schema.json"

MAX_SQL_BYTES = 32 * 1024
MAX_ROWS = 10_000
DEFAULT_ROWS = 1000
MAX_WINDOW = dt.timedelta(days=31)
DEFAULT_WINDOW = dt.timedelta(hours=24)
TIMEOUT_S = 30  # the reader's profile (clickhouse.provision_users)
# The query stops a little before the connection's 30 s read timeout, so the answer is ClickHouse's own timeout error
# and not a broken connection.
EXECUTION_TIME_S = 28
MAX_RESULT_BYTES = 8 * 1024 * 1024
RESULT_TTL = dt.timedelta(hours=24)
RUN_RETENTION = dt.timedelta(days=30)  # the run record (without rows) feeds "Executadas recentemente"
MAX_ACTIVE_RUNS_PER_USER = 3
MAX_ACTIVE_RUNS_PER_TENANT = 6  # of EXECUTOR_THREADS: one tenant never takes every worker (audit B5)
EXECUTOR_THREADS = 16
RUNS_PER_MINUTE = 30  # per user (audit M3)
RESULT_BYTES_PER_TENANT_DAY = 512 * 1024 * 1024  # rows kept in PostgreSQL per tenant in 24 h (audit M3)
MAX_VARIABLES = 32
MAX_LIST_ITEMS = 1000
NUMBERS_MAX = 1_000_000
# A run whose worker died (API restart) is closed once nothing can still be running it.
STALE_AFTER = dt.timedelta(seconds=TIMEOUT_S + 90)

VIEWS = ("process", "file", "network", "dns", "auth", "detection", "av", "fim", "events")
INTERNAL_VIEWS = ("_device", "_proc_image", "_proc_context")

VARIABLE_TYPES = ("string", "int", "float", "datetime", "ip", "sha256", "list_string")
CH_TYPES = {
    "string": "String",
    "int": "Int64",
    "float": "Float64",
    "datetime": "DateTime64(3, 'UTC')",
    "ip": "String",
    "sha256": "String",
    "list_string": "Array(String)",
}
VAR_NAME_RE = re.compile(r"^[A-Za-z0-9][^$'\"`\\\r\n\t]{0,62}[^$'\"`\\\r\n\t ]?$")
PLACEHOLDER_RE = re.compile(r"\$\$([^$'\"`\\\r\n\t]{1,64})\$\$")

FORBIDDEN_KEYWORDS = {
    "SETTINGS",
    "FORMAT",
    "INTO",
    "OUTFILE",
    "INSERT",
    "ALTER",
    "CREATE",
    "DROP",
    "TRUNCATE",
    "KILL",
    "SET",
    "OPTIMIZE",
    "ATTACH",
    "DETACH",
    "GRANT",
    "REVOKE",
    "RENAME",
    "EXCHANGE",
    "DELETE",
    "UPDATE",
    "SYSTEM",
    "USE",
}
FORBIDDEN_FUNCTIONS = {
    f.lower()
    for f in (
        "url",
        "urlCluster",
        "remote",
        "remoteSecure",
        "cluster",
        "clusterAllReplicas",
        "file",
        "fileCluster",
        "s3",
        "s3Cluster",
        "gcs",
        "cosn",
        "oss",
        "hdfs",
        "hdfsCluster",
        "mysql",
        "postgresql",
        "jdbc",
        "odbc",
        "mongodb",
        "redis",
        "sqlite",
        "executable",
        "input",
        "generateRandom",
        "dictionary",
        "merge",
        "mergeTreeIndex",
        "view",
        "viewIfPermitted",
        "viewExplain",
        "azureBlobStorage",
        "azureBlobStorageCluster",
        "deltaLake",
        "iceberg",
        "hudi",
        "loop",
        "fuzzJSON",
        "sleep",
        "sleepEachRow",
        "getMacro",
        # Server fingerprinting (audit I2): nothing an analyst needs to hunt.
        "version",
        "revision",
        "buildId",
        "hostName",
        "fqdn",
        "uptime",
        "serverUUID",
        "tcpPort",
        "getServerPort",
        "getOSKernelVersion",
        "zookeeperSessionUptime",
        "filesystemAvailable",
        "filesystemCapacity",
        "filesystemUnreserved",
        "filesystemFree",
        "hasColumnInTable",
        "currentUser",
        "user",
        "currentDatabase",
        "database",
        "currentSchemas",
        "currentRoles",
        "enabledRoles",
        "defaultRoles",
        "currentProfiles",
        "enabledProfiles",
        "defaultProfiles",
        "displayName",
        "getClientHTTPHeader",
        "queryID",
        "initialQueryID",
    )
}
FORBIDDEN_FUNCTION_PREFIXES = ("dictget", "dicthas", "dictisin", "joinget")
# Table functions allowed in FROM/JOIN: harmless generators (numbers/zeros up to NUMBERS_MAX rows).
ALLOWED_TABLE_FUNCTIONS = {"numbers", "numbers_mt", "zeros", "zeros_mt", "values"}
BOUNDED_TABLE_FUNCTIONS = {"numbers", "numbers_mt", "zeros", "zeros_mt"}
# Functions whose parentheses use FROM / IN as syntax, not as a table reference.
SYNTAX_FUNCTIONS = {"extract", "trim", "substring", "substr", "position", "overlay", "locate"}
# Words that end a table expression in FROM/JOIN (anything else after the name is its alias).
CLAUSE_WORDS = {
    "WHERE",
    "PREWHERE",
    "GROUP",
    "ORDER",
    "LIMIT",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "FULL",
    "CROSS",
    "ANY",
    "ALL",
    "ASOF",
    "SEMI",
    "ANTI",
    "ARRAY",
    "GLOBAL",
    "ON",
    "USING",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "HAVING",
    "WINDOW",
    "QUALIFY",
    "SAMPLE",
    "FINAL",
    "AS",
    "PASTE",
    "OFFSET",
}
# Words that close a FROM clause at its own depth.
CLAUSE_END = {
    "WHERE",
    "PREWHERE",
    "GROUP",
    "ORDER",
    "LIMIT",
    "HAVING",
    "WINDOW",
    "QUALIFY",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "OFFSET",
    "SETTINGS",
    "FORMAT",
    "INTO",
}
# Functions whose second argument may be a table name (``x IN tbl``).
IN_FUNCTIONS = {"in", "notin", "globalin", "globalnotin", "nullin", "notnullin", "globalnullin", "globalnotnullin"}


# ----------------------------------------------------------------------------- errors


def _line_col(sql: str, pos: int) -> tuple[int, int]:
    pos = max(0, min(pos, len(sql)))
    line = sql.count("\n", 0, pos) + 1
    return line, pos - (sql.rfind("\n", 0, pos) + 1) + 1


def sql_error(sql: str, pos: int, message: str, token: str | None = None, code: str = "sql_invalid") -> ApiError:
    """A 422 whose ``detail`` points at the line and column (1-based) of ``pos`` in the analyst's SQL."""
    line, column = _line_col(sql, pos)
    detail: dict[str, Any] = {"line": line, "column": column}
    if token is not None:
        detail["token"] = token[:80]
    return ApiError(422, code, message, detail=detail)


# ----------------------------------------------------------------------------- tokenizer


@dataclass
class Token:
    kind: str  # ws | comment | string | qident | ident | number | placeholder | punct
    text: str
    start: int

    @property
    def end(self) -> int:
        return self.start + len(self.text)

    @property
    def word(self) -> str:
        """The keyword spelling of a bare identifier ('' for anything else)."""
        return self.text.upper() if self.kind == "ident" else ""

    @property
    def name(self) -> str:
        """The identifier this token names (quotes removed), '' when it is not an identifier."""
        if self.kind == "ident":
            return self.text
        if self.kind == "qident":
            return _unquote(self.text)
        return ""

    def is_punct(self, chars: str) -> bool:
        return self.kind == "punct" and self.text == chars


def _unquote(text: str) -> str:
    quote, body, out, i = text[0], text[1:-1], [], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            out.append(body[i + 1])
            i += 2
            continue
        if c == quote and i + 1 < len(body) and body[i + 1] == quote:
            out.append(quote)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


_NUMBER_RE = re.compile(r"0[xX][0-9A-Fa-f]+|0[bB][01]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
_WS = " \t\r\n\f\v"
_DIGITS = frozenset("0123456789")
_IDENT_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_IDENT_CHARS = _IDENT_START | _DIGITS


def _scan_quoted(sql: str, i: int) -> int:
    """End (exclusive) of the quoted token opening at ``i``: ``\\`` escapes the next character, a doubled quote is
    one quote (ClickHouse's lexer rules for strings and quoted identifiers)."""
    quote, j, n = sql[i], i + 1, len(sql)
    while j < n:
        c = sql[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            if j + 1 < n and sql[j + 1] == quote:
                j += 2
                continue
            return j + 1
        j += 1
    what = "texto" if quote == "'" else "identificador"
    raise sql_error(sql, i, f"{what} entre aspas sem fechamento", sql[i : i + 20])


def tokenize(sql: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c in _WS:
            j = i
            while j < n and sql[j] in _WS:
                j += 1
            tokens.append(Token("ws", sql[i:j], i))
        elif sql.startswith("--", i):
            j = sql.find("\n", i)
            j = n if j < 0 else j
            tokens.append(Token("comment", sql[i:j], i))
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j < 0:
                raise sql_error(sql, i, "comentário /* sem fechamento */", "/*")
            j += 2
            tokens.append(Token("comment", sql[i:j], i))
        elif c == "'":
            j = _scan_quoted(sql, i)
            tokens.append(Token("string", sql[i:j], i))
        elif c in ('"', "`"):
            j = _scan_quoted(sql, i)
            body = sql[i + 1 : j - 1]
            # ClickHouse decodes escapes in quoted identifiers (`\x6fpenedr` is `openedr`): refuse them instead of
            # trying to decode exactly like the server (audit A1).
            bad = next((k for k, ch in enumerate(body) if ch == "\\" or not (32 <= ord(ch) < 127)), None)
            if bad is not None:
                raise sql_error(
                    sql, i + 1 + bad, "identificadores entre aspas só com caracteres ASCII simples, sem '\\'", sql[i:j]
                )
            tokens.append(Token("qident", sql[i:j], i))
        elif c == "$":
            m = PLACEHOLDER_RE.match(sql, i)
            if not m:
                raise sql_error(
                    sql, i, "'$' só é aceito em variáveis $$Nome$$ (heredoc e parâmetros não são permitidos)", "$"
                )
            j = m.end()
            tokens.append(Token("placeholder", sql[i:j], i))
        elif c in _DIGITS or (c == "." and i + 1 < n and sql[i + 1] in _DIGITS):
            m = _NUMBER_RE.match(sql, i)
            j = m.end() if m else i + 1
            tokens.append(Token("number", sql[i:j], i))
        elif c in _IDENT_START:
            j = i + 1
            while j < n and sql[j] in _IDENT_CHARS:
                j += 1
            tokens.append(Token("ident", sql[i:j], i))
        elif not (32 <= ord(c) < 127):
            # Outside string literals and comments only printable ASCII: a non-breaking or other Unicode space would
            # be a separator to ClickHouse and a stray character to this tokenizer (audit A1).
            raise sql_error(sql, i, f"caractere não permitido fora de textos (U+{ord(c):04X})", c)
        elif c in "#\\":
            raise sql_error(sql, i, f"caractere {c!r} não permitido fora de textos", c)
        else:
            j = i + 1
            tokens.append(Token("punct", c, i))
        i = j
    return tokens


# ----------------------------------------------------------------------------- analysis


@dataclass
class Use:
    """One ``$$Name$$`` in the SQL."""

    name: str
    token: int  # index in Analysis.tokens
    in_string: bool
    like: bool


@dataclass
class Analysis:
    sql: str
    tokens: list[Token]
    drop: set[int]  # token indexes left out of the compiled SQL (trailing ';')
    views: list[str] = field(default_factory=list)
    ctes: list[str] = field(default_factory=list)
    uses: list[Use] = field(default_factory=list)

    @property
    def variables(self) -> list[str]:
        return list(dict.fromkeys(u.name for u in self.uses))

    def like_variables(self) -> set[str]:
        return {u.name for u in self.uses if u.like}


def _db_names() -> set[str]:
    s = clickhouse.get_settings()
    return {
        "system",
        "information_schema",
        "default",
        s.clickhouse_database.lower(),
        clickhouse.hunt_database().lower(),
    }


def analyze(sql: str) -> Analysis:
    """Tokenize and validate the analyst's SQL (contract §1); raises a 422 ``sql_invalid`` with line/column."""
    if not isinstance(sql, str) or not sql.strip():
        raise ApiError(422, "sql_invalid", "escreva uma consulta SELECT", detail={"line": 1, "column": 1})
    if len(sql.encode()) > MAX_SQL_BYTES:
        raise ApiError(
            422, "sql_too_large", f"a consulta passa de {MAX_SQL_BYTES // 1024} KiB", detail={"line": 1, "column": 1}
        )
    if "\x00" in sql:
        raise sql_error(sql, sql.index("\x00"), "caractere nulo na consulta", "\\0")
    tokens = tokenize(sql)
    sig = [k for k, t in enumerate(tokens) if t.kind not in ("ws", "comment")]
    if not sig:
        raise ApiError(422, "sql_invalid", "escreva uma consulta SELECT", detail={"line": 1, "column": 1})
    drop: set[int] = set()
    while sig and tokens[sig[-1]].is_punct(";"):
        drop.add(sig.pop())
    if not sig:
        raise ApiError(422, "sql_invalid", "escreva uma consulta SELECT", detail={"line": 1, "column": 1})
    a = Analysis(sql, tokens, drop)
    toks = [tokens[k] for k in sig]

    def err(pos: int, message: str, tok: Token | None = None) -> ApiError:
        return sql_error(sql, toks[pos].start, message, tok.text if tok else toks[pos].text)

    def at(pos: int) -> Token | None:
        return toks[pos] if 0 <= pos < len(toks) else None

    if toks[0].word not in ("SELECT", "WITH"):
        raise err(0, "a consulta deve começar com SELECT ou WITH")

    # CTE names: `WITH name AS (` and `, name AS (`.
    for pos, t in enumerate(toks):
        nxt, nxt2, prev = at(pos + 1), at(pos + 2), at(pos - 1)
        if (
            t.name
            and nxt is not None
            and nxt.word == "AS"
            and nxt2 is not None
            and nxt2.is_punct("(")
            and prev is not None
            and (prev.word == "WITH" or prev.is_punct(","))
        ):
            a.ctes.append(t.name)
    dbs = _db_names()
    allowed_tables = set(VIEWS) | set(a.ctes)
    aliases: set[str] = set()

    def matching(open_pos: int) -> int:
        depth = 0
        for q in range(open_pos, len(toks)):
            if toks[q].is_punct("("):
                depth += 1
            elif toks[q].is_punct(")"):
                depth -= 1
                if depth == 0:
                    return q
        raise err(open_pos, "parêntese sem fechamento")

    def check_bounded(fn_pos: int, name: str) -> None:
        close = matching(fn_pos + 1)
        args = toks[fn_pos + 2 : close]
        values = [t for t in args if not t.is_punct(",")]
        separators = [t for t in args if t.is_punct(",")]
        if not values or len(separators) != len(values) - 1 or any(t.kind != "number" for t in values):
            raise err(fn_pos, f"{name}() aceita só números inteiros literais")
        for t in values:
            try:
                value = int(t.text, 0)
            except ValueError as exc:
                raise err(fn_pos, f"{name}() aceita só números inteiros literais", t) from exc
            if value > NUMBERS_MAX:
                raise sql_error(sql, t.start, f"{name}() é limitada a {NUMBERS_MAX:,} linhas".replace(",", "."), t.text)

    def table_ref(pos: int, context: str) -> None:
        """The item at ``pos`` must be a hunting view, a CTE of the query, a subquery or an allowed generator."""
        t = at(pos)
        if t is None:
            raise err(len(toks) - 1, "falta o nome da view depois de " + context)
        if t.is_punct("("):
            after = matching(pos) + 1
        elif t.name:
            nxt = at(pos + 1)
            if nxt is not None and nxt.is_punct("."):
                if t.name.lower() in dbs:
                    raise err(pos, f"o banco '{t.name}' não é acessível no hunting: use as views ({', '.join(VIEWS)})")
                raise err(
                    pos, "nomes qualificados não são permitidos: use as views de hunting (" + ", ".join(VIEWS) + ")"
                )
            if nxt is not None and nxt.is_punct("("):
                low = t.name.lower()
                if low not in ALLOWED_TABLE_FUNCTIONS:
                    raise err(pos, f"a função de tabela {t.name}() não é permitida")
                if low in BOUNDED_TABLE_FUNCTIONS:
                    check_bounded(pos, t.name)
                after = matching(pos + 1) + 1
            elif t.name in INTERNAL_VIEWS:
                raise err(pos, f"'{t.name}' é interno; use as views de hunting")
            elif t.name not in allowed_tables:
                hint = next((v for v in VIEWS if v.lower() == t.name.lower()), None)
                why = f" (quis dizer {hint}?)" if hint else ""
                raise err(
                    pos,
                    f"'{t.name}' não é uma view de hunting{why}; use {', '.join(VIEWS)} ou uma CTE da própria consulta",
                )
            else:
                if t.name in VIEWS and t.name not in a.views:
                    a.views.append(t.name)
                after = pos + 1
        else:
            raise err(pos, "esperado o nome de uma view depois de " + context)
        if context == "IN":
            return
        # The alias: `AS name`, or a bare name that is not a keyword of the clause.
        w = at(after)
        if w is not None and w.word == "AS" and (alias := at(after + 1)) is not None and alias.name:
            aliases.add(alias.name)
        elif w is not None and w.name and w.word not in CLAUSE_WORDS:
            aliases.add(w.name)

    def from_clause(start: int) -> None:
        """Every item of the FROM clause opening at ``start`` (the FROM keyword): the first one, the one after each
        comma and after each JOIN at the clause's own depth. A comma after ARRAY JOIN separates its expressions; ARRAY
        is the keyword only when it is not an alias (``AS array``) (audit A1)."""
        table_ref(start + 1, "FROM")
        depth, array_list = 0, False
        q = start + 1
        while q < len(toks):
            t = toks[q]
            if t.is_punct("("):
                depth += 1
            elif t.is_punct(")"):
                if depth == 0:
                    return
                depth -= 1
            elif depth == 0:
                word = t.word
                if word in CLAUSE_END:
                    return
                if word == "JOIN":
                    before, before2 = at(q - 1), at(q - 2)
                    array_list = (
                        before is not None
                        and before.word == "ARRAY"
                        and not (before2 is not None and before2.word == "AS")
                    )
                    if not array_list:
                        table_ref(q + 1, "JOIN")
                elif t.is_punct(",") and not array_list:
                    table_ref(q + 1, "FROM")
            q += 1

    stack: list[str | None] = []
    for pos, t in enumerate(toks):
        prev, nxt = at(pos - 1), at(pos + 1)
        if t.is_punct(";"):
            raise err(pos, "uma instrução por vez: remova o ';' do meio da consulta")
        if t.kind == "punct" and t.text in "{}":
            raise err(pos, "chaves { } não são permitidas (use variáveis $$Nome$$)")
        if t.is_punct("("):
            stack.append(prev.name.lower() if prev is not None and prev.name else None)
            continue
        if t.is_punct(")"):
            if not stack:
                raise err(pos, "parêntese ')' sem abertura")
            stack.pop()
            continue
        word = t.word
        if word in FORBIDDEN_KEYWORDS and not (word == "FORMAT" and nxt is not None and nxt.is_punct("(")):
            raise err(pos, f"{word} não é permitido no hunting (só consultas de leitura, sem opções de execução)")
        if word == "AS" and nxt is not None and nxt.name:
            aliases.add(nxt.name)
        name = t.name
        if name:
            low = name.lower()
            if low == "information_schema":
                raise err(pos, "information_schema não é permitido")
            if name in INTERNAL_VIEWS:
                raise err(pos, f"'{name}' é interno; use as views de hunting")
            if nxt is not None and nxt.is_punct(".") and low in dbs:
                raise err(pos, f"o banco '{name}' não é acessível no hunting: use as views ({', '.join(VIEWS)})")
            if nxt is not None and nxt.is_punct("("):
                if low in FORBIDDEN_FUNCTIONS or low.startswith(FORBIDDEN_FUNCTION_PREFIXES):
                    raise err(pos, f"a função {name}() não é permitida no hunting")
                if low in BOUNDED_TABLE_FUNCTIONS:
                    check_bounded(pos, name)
        in_syntax_fn = bool(stack) and stack[-1] in SYNTAX_FUNCTIONS
        if word == "FROM" and not in_syntax_fn:
            from_clause(pos)
        elif word == "IN" and not in_syntax_fn and nxt is not None and nxt.name:
            after = at(pos + 2)
            if after is None or not after.is_punct("("):
                table_ref(pos + 1, "IN")
    if stack:
        raise sql_error(sql, len(sql), "parêntese '(' sem fechamento", "(")

    # `X.Y`: X must be a view, a CTE or an alias declared in this query; never a database (audit A1). `x.1` is a tuple
    # element, `x.*` every column of a table alias.
    declared = set(VIEWS) | set(a.ctes) | aliases
    for pos, t in enumerate(toks):
        nxt, member = at(pos + 1), at(pos + 2)
        if not (t.name and nxt is not None and nxt.is_punct(".")):
            continue
        if member is not None and member.kind == "number":
            continue
        if t.name not in declared:
            raise err(
                pos,
                f"'{t.name}.' não é uma view, CTE ou apelido desta consulta "
                "(nomes qualificados com banco não são permitidos; para Map use columns['chave'])",
            )

    # Variables: in code, or inside a string literal (the literal becomes concat(...)); never in an identifier.
    for idx, k in enumerate(sig):
        t = tokens[k]
        prev_pos = idx - 1
        before = tokens[sig[prev_pos]] if prev_pos >= 0 else None
        like = before is not None and before.word in ("LIKE", "ILIKE")
        if t.kind == "placeholder":
            a.uses.append(Use(_placeholder_name(t.text), k, False, like))
        elif t.kind == "string":
            for m in PLACEHOLDER_RE.finditer(t.text):
                prefix = t.text[1 : m.start()]
                run = len(prefix) - len(prefix.rstrip("\\"))
                if run % 2:
                    raise sql_error(sql, t.start + m.start(), "variável logo depois de '\\' no texto", m.group(0))
                a.uses.append(Use(m.group(1).strip(), k, True, like))
        elif t.kind == "qident" and PLACEHOLDER_RE.search(t.text):
            raise sql_error(sql, t.start, "variáveis não podem ficar dentro de um identificador entre aspas", t.text)
    for u in a.uses:
        if not VAR_NAME_RE.match(u.name):
            raise sql_error(sql, tokens[u.token].start, f"nome de variável inválido: {u.name!r}", u.name)
    if not a.views and not a.ctes:
        raise err(0, f"a consulta precisa ler uma view de hunting ({', '.join(VIEWS)})")
    return a


def _placeholder_name(text: str) -> str:
    return text[2:-2].strip()


# ----------------------------------------------------------------------------- variables


class VariableDef(BaseModel):
    """A typed variable of a data lake query (library and saved queries)."""

    model_config = ConfigDict(extra="ignore")
    name: str = Field(min_length=1, max_length=64)
    type: str = "string"
    label: str = Field(default="", max_length=120)
    default: Any = None
    description: str | None = Field(default=None, max_length=500)
    required: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not VAR_NAME_RE.match(value):
            raise ValueError("nome de variável: letras, números, espaço e pontuação simples, até 64")
        return value

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in VARIABLE_TYPES:
            raise ValueError(f"type must be one of {', '.join(VARIABLE_TYPES)}")
        return value

    @field_validator("default", mode="before")
    @classmethod
    def _default(cls, value: Any) -> str | None:
        """The console edits the default as text: a number (``1000``) or a list from a file or an old saved query
        becomes the text the form would hold, so the page never receives a value it cannot edit."""
        if value is None or isinstance(value, str):
            return value
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (list, tuple)):
            return ", ".join(str(v) for v in value)
        return str(value)


class VariableValue(BaseModel):
    """A variable as a run sends it: ``{"name", "type", "value"}``."""

    model_config = ConfigDict(extra="ignore")
    name: str = Field(min_length=1, max_length=64)
    type: str = "string"
    value: str | int | float | list[str] | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not VAR_NAME_RE.match(value):
            raise ValueError("nome de variável: letras, números, espaço e pontuação simples, até 64")
        return value

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in VARIABLE_TYPES:
            raise ValueError(f"type must be one of {', '.join(VARIABLE_TYPES)}")
        return value


def slug(name: str) -> str:
    return "v_" + (re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "x")


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _empty(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() == "") or (isinstance(value, list) and not value)


def coerce(name: str, var_type: str, value: Any) -> Any:
    """The bound value of ``value`` as ``var_type`` (422 ``variable_invalid`` when it does not fit)."""

    def bad(why: str) -> ApiError:
        return ApiError(422, "variable_invalid", f"variável $${name}$$ ({var_type}): {why}", detail={"variable": name})

    if var_type == "list_string":
        items = value if isinstance(value, list) else re.split(r"[,\n]", str(value))
        items = [str(i).strip() for i in items if str(i).strip()]
        if len(items) > MAX_LIST_ITEMS:
            raise bad(f"no máximo {MAX_LIST_ITEMS} itens")
        if any(len(i) > 1024 or _CONTROL.search(i) for i in items):
            raise bad("itens de até 1024 caracteres, sem caracteres de controle")
        return items
    if isinstance(value, list):
        raise bad("um valor, não uma lista")
    text = str(value)
    if var_type == "string":
        if len(text) > 1024 or _CONTROL.search(text):
            raise bad("texto de até 1024 caracteres, sem caracteres de controle")
        return text
    text = text.strip()
    if var_type == "int":
        if isinstance(value, bool) or not re.fullmatch(r"-?\d{1,18}", text):
            raise bad("um número inteiro")
        return int(text)
    if var_type == "float":
        try:
            number = float(text)
        except ValueError as exc:
            raise bad("um número") from exc
        if not math.isfinite(number):
            raise bad("um número finito")
        return number
    if var_type == "datetime":
        try:
            parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise bad("data e hora ISO 8601, ex.: 2026-11-30T14:00:00Z") from exc
        parsed = parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)
        return parsed.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M:%S.") + f"{parsed.microsecond // 1000:03d}"
    if var_type == "ip":
        try:
            return str(ipaddress.ip_address(text))
        except ValueError as exc:
            raise bad("um endereço IPv4 ou IPv6") from exc
    if var_type == "sha256":
        if not re.fullmatch(r"[0-9A-Fa-f]{64}", text):
            raise bad("64 caracteres hexadecimais")
        return text.lower()
    raise bad("tipo desconhecido")


@dataclass
class Binding:
    param: str
    ch_type: str
    var_type: str


def bind(
    analysis: Analysis,
    defs: list[VariableDef],
    values: dict[str, Any],
    *,
    sample: bool = False,
) -> tuple[dict[str, Binding], dict[str, Any], dict[str, Any]]:
    """(bindings by variable name, ClickHouse parameters, applied values) for every ``$$Name$$`` of the SQL.

    The value is the one sent, else the definition's default; an empty string used in LIKE is ``'%'`` (everything),
    any other empty value is 422 ``variable_required``. ``sample`` binds a typed placeholder value to
    each variable instead (validation)."""
    by_name = {d.name: d for d in defs}
    like = analysis.like_variables()
    bindings: dict[str, Binding] = {}
    params: dict[str, Any] = {}
    applied: dict[str, Any] = {}
    taken: dict[str, str] = {}
    for name in analysis.variables:
        d = by_name.get(name)
        use = next(u for u in analysis.uses if u.name == name)
        if d is None:
            raise sql_error(
                analysis.sql,
                analysis.tokens[use.token].start,
                f"variável $${name}$$ não declarada: inclua-a na lista de variáveis",
                name,
                code="variable_unknown",
            )
        param = slug(name)
        if taken.get(param, name) != name:
            raise ApiError(
                422, "variable_invalid", f"as variáveis $${taken[param]}$$ e $${name}$$ têm o mesmo nome na SQL"
            )
        taken[param] = name
        if d.type == "list_string" and any(u.in_string for u in analysis.uses if u.name == name):
            raise sql_error(
                analysis.sql,
                analysis.tokens[use.token].start,
                f"a lista $${name}$$ não pode ficar dentro de um texto; use has($${name}$$, coluna)",
                name,
                code="variable_invalid",
            )
        bindings[name] = Binding(param, CH_TYPES[d.type], d.type)
        if sample:
            params[param] = {
                "string": "x",
                "int": 1,
                "float": 1.0,
                "datetime": "2026-01-01 00:00:00.000",
                "ip": "127.0.0.1",
                "sha256": "0" * 64,
                "list_string": ["x"],
            }[d.type]
            continue
        raw = values.get(name)
        if _empty(raw):
            raw = d.default
        if _empty(raw):
            if d.type == "string" and name in like:
                raw = "%"
            else:
                raise ApiError(
                    422, "variable_required", f"a variável $${name}$$ precisa de um valor", detail={"variable": name}
                )
        params[param] = coerce(name, d.type, raw)
        applied[name] = params[param]
    return bindings, params, applied


# ----------------------------------------------------------------------------- compilation


@dataclass
class Compiled:
    sql: str
    pieces: list[tuple[int, int, int, int]]  # (final start, final end, original start, original end)

    def original_pos(self, final_pos: int) -> int:
        for fs, fe, os_, oe in self.pieces:
            if fs <= final_pos < fe:
                return min(os_ + (final_pos - fs), max(os_, oe - 1))
        return self.pieces[-1][3] if self.pieces else 0


def _canonical_string(text: str) -> str:
    """The literal with the same boundaries for ClickHouse: ``''`` becomes ``\\'``, every escape stays as written."""
    body, out, i = text[1:-1], ["'"], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            out.append(body[i : i + 2])
            i += 2
        elif c == "'" and i + 1 < len(body) and body[i + 1] == "'":
            out.append("\\'")
            i += 2
        else:
            out.append(c)
            i += 1
    out.append("'")
    return "".join(out)


def compile_query(analysis: Analysis, bindings: dict[str, Binding], limit: int | None) -> Compiled:
    """The SQL ClickHouse runs: comments dropped, variables as bound parameters, wrapped in ``LIMIT limit + 1``."""
    parts: list[str] = []
    pieces: list[tuple[int, int, int, int]] = []
    size = 0
    prefix = "SELECT * FROM (\n" if limit is not None else ""
    parts.append(prefix)
    size += len(prefix)

    def ref(name: str) -> str:
        b = bindings[name]
        return f"{{{b.param}:{b.ch_type}}}"

    for k, t in enumerate(analysis.tokens):
        if k in analysis.drop:
            continue
        if t.kind == "comment":
            out = "\n" if t.text.startswith("--") else " "
        elif t.kind == "placeholder":
            out = ref(_placeholder_name(t.text))
        elif t.kind == "string" and PLACEHOLDER_RE.search(t.text):
            body, items, last = t.text[1:-1], [], 0
            for m in PLACEHOLDER_RE.finditer(body):
                if m.start() > last:
                    items.append(_canonical_string("'" + body[last : m.start()] + "'"))
                name = m.group(1).strip()
                items.append(ref(name) if bindings[name].var_type == "string" else f"toString({ref(name)})")
                last = m.end()
            if last < len(body):
                items.append(_canonical_string("'" + body[last:] + "'"))
            out = items[0] if len(items) == 1 else "concat(" + ", ".join(items) + ")"
        elif t.kind == "string":
            out = _canonical_string(t.text)
        else:
            out = t.text
        parts.append(out)
        pieces.append((size, size + len(out), t.start, t.end))
        size += len(out)
    if limit is not None:
        parts.append(f"\n) LIMIT {int(limit) + 1}")
    return Compiled("".join(parts), pieces)


# ----------------------------------------------------------------------------- ClickHouse


def _window_settings(frm: dt.datetime, to: dt.datetime) -> dict[str, str]:
    return {
        clickhouse.HUNT_FROM_SETTING: frm.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{frm.microsecond // 1000:03d}Z",
        clickhouse.HUNT_TO_SETTING: to.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{to.microsecond // 1000:03d}Z",
    }


_CH_ERROR_RE = re.compile(
    r"Code: (\d+)\. DB::Exception: (.*?)(?: \(([A-Z_]+)\) \(version [^)]*\))?(?:\s*\(for url.*)?$", re.S
)
_POSITION_RE = re.compile(r"failed at position (\d+)")


def _ch_error(exc: Exception) -> tuple[int, str]:
    text = str(exc)
    m = _CH_ERROR_RE.search(text)
    if not m:
        return 0, text.splitlines()[0][:500] if text else type(exc).__name__
    message = m.group(2).split("Stack trace")[0].strip()
    return int(m.group(1)), message[:1000]


_SYNTAX_RE = re.compile(
    r"Syntax error: failed at position \d+ \((.*?)\)(?: \(line \d+, col \d+\))?:.*?(Expected .*)?$", re.S
)


def _sanitize(message: str) -> str:
    """A ClickHouse message without what the analyst must not see (audit I1): the query dump with the views' own SQL
    ("In scope ..."), database names, internal views and server paths."""
    for cut in (" In scope ", " in scope ", ". Stack trace", " (version "):
        message = message.split(cut)[0]
    s = clickhouse.get_settings()
    for db in (clickhouse.hunt_database(), s.clickhouse_database):
        message = re.sub(rf"`?{re.escape(db)}`?\.", "", message)
    message = re.sub(r"\b_proc_(image|context)\b", "process", message).replace("_device", "device")
    message = re.sub(r"(?<![\w'])/(?:var|etc|usr|opt|home|tmp|root)/[^\s'\"),]*", "<caminho do servidor>", message)
    return message.strip()[:400]


_FRIENDLY = {
    159: ("timeout", f"a consulta passou de {TIMEOUT_S} s: reduza a janela ou filtre mais"),
    241: ("memory_limit", "a consulta passou do limite de memória: agregue ou filtre mais"),
    497: ("access_denied", "acesso negado pelo data lake: o hunting só lê as views de hunting"),
    158: ("too_much_data", "a consulta leria linhas demais: encurte a janela ou filtre mais"),
    307: ("too_much_data", "a consulta leria dados demais: encurte a janela ou filtre mais"),
    396: ("too_much_data", "a consulta leria ou devolveria dados demais: filtre ou agregue mais"),
    201: ("quota_exceeded", "o limite de uso do hunting nesta hora foi atingido: tente mais tarde"),
    202: ("busy", "consultas demais ao mesmo tempo: aguarde uma terminar"),
    60: ("sql_invalid", "tabela desconhecida: use as views de hunting"),
}
_SQL_CODES = (62, 47, 46, 43, 386, 36, 42, 53, 70, 48, 184, 215, 10, 16, 44)
_NAMED = re.compile(r"(?:identifier|Missing columns:|function with name|Function with name) '?([\w.]+)'?")


def _error_from(exc: Exception, compiled: Compiled, sql: str, prefix: int = 0) -> dict[str, Any]:
    """A run's ``error`` from a ClickHouse exception, in Portuguese and sanitized (the original goes to the log); a
    position in the compiled SQL (``prefix`` characters were sent before it) becomes the analyst's line and column."""
    code, message = _ch_error(exc)
    log_event(logger, logging.INFO, "hunt query error", ch_code=code, ch_message=message[:2000])
    pos = _POSITION_RE.search(message)
    syntax = _SYNTAX_RE.search(message)
    if code in _FRIENDLY:
        kind, text = _FRIENDLY[code]
        out: dict[str, Any] = {"code": kind, "message": text}
    elif syntax:
        near = syntax.group(1)
        text = f"erro de sintaxe perto de {near}" if near != "end of query" else "erro de sintaxe no fim da consulta"
        if syntax.group(2):
            text += ". " + syntax.group(2).split(". (")[0].rstrip(".")
        out = {"code": "sql_invalid", "message": _sanitize(text)}
    elif code in _SQL_CODES:
        named = _NAMED.search(message)
        if code == 47 and named:
            text = f"coluna ou nome desconhecido: {named.group(1)}"
        elif code == 46 and named:
            text = f"função desconhecida: {named.group(1)}"
        else:
            text = "consulta inválida: " + _sanitize(message)
        out = {"code": "sql_invalid", "message": _sanitize(text)}
    else:
        out = {"code": "query_failed", "message": "a consulta falhou: " + _sanitize(message)}
    if pos:
        raw = compiled.sql.encode()[: max(0, int(pos.group(1)) - 1 - prefix)].decode(errors="ignore")
        line, column = _line_col(sql, compiled.original_pos(len(raw)))
        out["detail"] = {"line": line, "column": column}
    return out


@dataclass
class AstNode:
    kind: str
    name: str
    children: list[AstNode] = field(default_factory=list)


_AST_LINE = re.compile(r"^(?P<indent> *)(?P<kind>\w+)(?: (?P<rest>.*?))?$")
_AST_SUFFIX = re.compile(r"(?: \(alias [^)]*\))?(?: \(children \d+\))?$")


def parse_ast(text: str) -> AstNode:
    """``EXPLAIN AST`` output (one node per line, indented by depth) as a tree."""
    root = AstNode("Root", "")
    stack: list[tuple[int, AstNode]] = [(-1, root)]
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _AST_LINE.match(line)
        if not m:
            raise ValueError(f"unexpected EXPLAIN AST line: {line[:80]!r}")
        depth = len(m.group("indent"))
        name = _AST_SUFFIX.sub("", m.group("rest") or "")
        node = AstNode(m.group("kind"), name)
        while stack[-1][0] >= depth:
            stack.pop()
        stack[-1][1].children.append(node)
        stack.append((depth, node))
    return root


def _literal_int(node: AstNode) -> int | None:
    m = re.fullmatch(r"U?Int\d+_(\d+)", node.name) if node.kind == "Literal" else None
    return int(m.group(1)) if m else None


def verify_ast(root: AstNode, analysis: Analysis) -> None:
    """The authoritative check (audit A1): what ClickHouse itself parsed. Every table is a hunting view or a CTE of
    the query, unqualified; every table function is an allowed generator with literal bounds; no forbidden function
    under any spelling; no identifier qualified with a database; and the views match what the tokenizer found."""
    dbs = _db_names()
    allowed = set(VIEWS) | set(analysis.ctes)
    seen_views: set[str] = set()
    with_elements = 0

    def refuse(why: str) -> ApiError:
        return ApiError(422, "sql_invalid", why, detail={"line": 1, "column": 1})

    def table(name: str) -> None:
        if "." in name or name not in allowed:
            raise refuse(f"'{name}' não é uma view de hunting nem uma CTE desta consulta")
        if name in VIEWS:
            seen_views.add(name)

    def walk(node: AstNode, parent: AstNode | None) -> None:
        nonlocal with_elements
        if node.kind == "WithElement":
            with_elements += 1
        elif node.kind == "TableIdentifier":
            table(node.name)
        elif node.kind == "Identifier":
            first = node.name.split(".", 1)[0].lower()
            if "." in node.name and first in dbs:
                raise refuse(f"o banco '{first}' não é acessível no hunting")
        elif node.kind == "Function":
            low = node.name.lower()
            if parent is not None and parent.kind == "TableExpression":
                if low not in ALLOWED_TABLE_FUNCTIONS:
                    raise refuse(f"a função de tabela {node.name}() não é permitida")
                if low in BOUNDED_TABLE_FUNCTIONS:
                    args = node.children[0].children if node.children else []
                    values = [_literal_int(a) for a in args]
                    if not values or any(v is None or v > NUMBERS_MAX for v in values):
                        raise refuse(f"{node.name}() aceita só inteiros literais até {NUMBERS_MAX}")
            elif low in FORBIDDEN_FUNCTIONS or low.startswith(FORBIDDEN_FUNCTION_PREFIXES):
                raise refuse(f"a função {node.name}() não é permitida no hunting")
            if low in IN_FUNCTIONS and node.children and len(node.children[0].children) == 2:
                right = node.children[0].children[1]
                if right.kind == "Identifier":
                    table(right.name)
        elif node.kind in ("TableFunction", "Dictionary", "SetQuery", "InsertQuery", "AlterQuery"):
            raise refuse(f"{node.kind} não é permitido no hunting")
        for child in node.children:
            walk(child, node)

    walk(root, None)
    if with_elements != len(analysis.ctes):
        raise refuse("a consulta não foi entendida da mesma forma pelo validador e pelo ClickHouse (CTEs)")
    if seen_views != set(analysis.views):
        raise refuse("a consulta não foi entendida da mesma forma pelo validador e pelo ClickHouse (views)")


def check_with_clickhouse(
    client: Any, settings: dict[str, Any], compiled: Compiled, params: dict[str, Any], analysis: Analysis
) -> None:
    """ClickHouse's own parser on the compiled SQL (``EXPLAIN AST``, nothing is read): a syntax error becomes 422 with
    line/column, and the parsed tree must pass :func:`verify_ast`. Runs before every hunt and every validation."""
    from clickhouse_connect.driver.exceptions import DatabaseError

    prefix = "EXPLAIN AST "
    try:
        raw = client.raw_query(prefix + compiled.sql, parameters=params or None, settings=settings, fmt="TSVRaw")
    except DatabaseError as exc:
        error = _error_from(exc, compiled, analysis.sql, prefix=len(prefix.encode()))
        raise ApiError(
            422, "sql_invalid", error["message"], detail=error.get("detail") or {"line": 1, "column": 1}
        ) from exc
    except Exception as exc:
        raise ApiError(503, "datalake_unavailable", "o data lake não respondeu; tente de novo") from exc
    try:
        root = parse_ast(raw.decode())
    except ValueError as exc:
        log_event(logger, logging.WARNING, "hunt AST not understood", error=str(exc)[:200])
        raise ApiError(422, "sql_invalid", "consulta não suportada", detail={"line": 1, "column": 1}) from exc
    verify_ast(root, analysis)


def explain(tenant_id: str, compiled: Compiled, params: dict[str, Any], analysis: Analysis) -> None:
    """:func:`check_with_clickhouse` with the tenant's hunt client (``/validate``)."""
    client, settings = clickhouse.hunt_client(tenant_id)
    now = utc_now()
    settings.update(_window_settings(now - DEFAULT_WINDOW, now))
    check_with_clickhouse(client, settings, compiled, params, analysis)


# ----------------------------------------------------------------------------- results


def _json_value(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, dt.datetime):
        value = value if value.tzinfo else value.replace(tzinfo=dt.UTC)
        return value.astimezone(dt.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    if isinstance(value, list | tuple | set):
        return [_json_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, decimal.Decimal | uuid.UUID | ipaddress.IPv4Address | ipaddress.IPv6Address):
        return str(value)
    return str(value)


def _plain_type(name: str) -> str:
    inner = name
    for wrapper in ("Nullable(", "LowCardinality("):
        while inner.startswith(wrapper) and inner.endswith(")"):
            inner = inner[len(wrapper) : -1]
    return inner


@dataclass
class Materialized:
    columns: list[dict[str, str]]
    rows: list[list[Any]]
    truncated: bool
    time_column: str | None
    size: int
    summary: dict[str, Any]


def read_result(client: Any, sql: str, params: dict[str, Any], settings: dict[str, Any], limit: int) -> Materialized:
    """Stream the result block by block and stop at ``limit`` rows or 8 MiB (audit M1): the API never holds more
    than one block beyond what it keeps. The server side is bounded too (``LIMIT limit + 1``, ``max_result_bytes``)."""
    rows: list[list[Any]] = []
    size, truncated = 0, False
    with client.query_row_block_stream(sql, parameters=params or None, settings=settings) as stream:
        source = stream.source
        for block in stream:
            for raw in block:
                if len(rows) >= limit:
                    truncated = True
                    break
                row = [_json_value(v) for v in raw]
                row_size = len(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
                if size + row_size > MAX_RESULT_BYTES:
                    truncated = True
                    break
                size += row_size
                rows.append(row)
            if truncated:
                break
        names = list(getattr(source, "column_names", ()) or ())
        types = [getattr(t, "name", str(t)) for t in getattr(source, "column_types", ()) or ()]
        summary = dict(getattr(source, "summary", {}) or {})
    columns = [{"name": n, "type": _plain_type(t)} for n, t in zip(names, types, strict=False)]
    time_column = next((c["name"] for c in columns if c["type"].startswith("DateTime")), None)
    if time_column is not None and len(time_column) > 256:  # the column is VARCHAR(256) (audit B4)
        time_column = None
    return Materialized(columns, rows, truncated, time_column, size, summary)


# ----------------------------------------------------------------------------- runs


@dataclass
class RunRequest:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    ip: str | None
    name: str
    query_ref: str | None
    template: str
    defs: list[VariableDef]
    values: dict[str, Any]
    frm: dt.datetime
    to: dt.datetime
    limit: int
    ref_matches: bool | None = None


def parse_window(frm: str | None, to: str | None) -> tuple[dt.datetime, dt.datetime]:
    """The run's window: ISO 8601 (UTC when no offset), ``to`` defaults to now and ``from`` to 24 h before it."""

    def parse(value: str, which: str) -> dt.datetime:
        try:
            parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise ApiError(422, "invalid_window", f"'{which}' deve ser uma data ISO 8601 (UTC)") from exc
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.UTC)).astimezone(dt.UTC)

    end = parse(to, "to") if to else utc_now()
    start = parse(frm, "from") if frm else end - DEFAULT_WINDOW
    if start >= end:
        raise ApiError(422, "invalid_window", "o início do período deve ser antes do fim")
    if end - start > MAX_WINDOW:
        raise ApiError(422, "invalid_window", f"o período é limitado a {MAX_WINDOW.days} dias")
    return start, end


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


_EXECUTOR: concurrent.futures.ThreadPoolExecutor | None = None
_EXECUTOR_LOCK = threading.Lock()


def _executor() -> concurrent.futures.ThreadPoolExecutor:
    global _EXECUTOR
    with _EXECUTOR_LOCK:
        if _EXECUTOR is None:
            _EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=EXECUTOR_THREADS, thread_name_prefix="hunt")
        return _EXECUTOR


def reap_stale(db: Session, tenant_id: uuid.UUID) -> None:
    """Close the runs of this tenant that no worker can still be running (the API restarted under them)."""
    cutoff = utc_now() - STALE_AFTER
    stale = (
        db.execute(
            select(HuntRun)
            .where(HuntRun.tenant_id == tenant_id, HuntRun.status == "running", HuntRun.started_at < cutoff)
            .with_for_update(skip_locked=True)
        )
        .scalars()
        .all()
    )
    for run in stale:
        run.status = "error"
        run.finished_at = utc_now()
        run.error = {
            "code": "interrupted",
            "message": "a execução foi interrompida (reinício do serviço); execute de novo",
        }
        db.flush()
        elapsed = int((to_utc(run.finished_at) - to_utc(run.started_at)).total_seconds() * 1000)
        record_audit(db, run, run.created_by, None, elapsed)


def _admission(db: Session, req: RunRequest) -> None:
    """The limits of contract §1 and the audit's M3/B5, counted under a per-tenant lock (two requests of the same
    tenant on two API workers cannot both pass the last free slot)."""
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"hunt:{req.tenant_id}"})
    reap_stale(db, req.tenant_id)
    now = utc_now()
    mine, tenant_active = db.execute(
        select(
            func.count().filter(HuntRun.created_by == req.user_id, HuntRun.status == "running"),
            func.count().filter(HuntRun.status == "running"),
        ).where(HuntRun.tenant_id == req.tenant_id)
    ).one()
    if mine >= MAX_ACTIVE_RUNS_PER_USER:
        raise ApiError(
            429,
            "too_many_runs",
            f"no máximo {MAX_ACTIVE_RUNS_PER_USER} consultas em execução por usuário; aguarde ou cancele uma",
        )
    if tenant_active >= MAX_ACTIVE_RUNS_PER_TENANT:
        raise ApiError(
            429,
            "too_many_runs_tenant",
            f"a organização já tem {MAX_ACTIVE_RUNS_PER_TENANT} consultas em execução; aguarde uma terminar",
        )
    recent = db.execute(
        select(func.count()).where(
            HuntRun.tenant_id == req.tenant_id,
            HuntRun.created_by == req.user_id,
            HuntRun.started_at > now - dt.timedelta(minutes=1),
        )
    ).scalar_one()
    if recent >= RUNS_PER_MINUTE:
        raise ApiError(
            429,
            "rate_limited",
            f"no máximo {RUNS_PER_MINUTE} execuções por minuto; aguarde um pouco",
            headers={"Retry-After": "60"},
        )
    stored = db.execute(
        select(func.coalesce(func.sum(HuntRun.result_bytes), 0)).where(
            HuntRun.tenant_id == req.tenant_id, HuntRun.started_at > now - dt.timedelta(days=1)
        )
    ).scalar_one()
    if stored >= RESULT_BYTES_PER_TENANT_DAY:
        raise ApiError(
            429,
            "result_quota",
            f"a organização guardou {RESULT_BYTES_PER_TENANT_DAY // (1024 * 1024)} MiB de resultados nas últimas "
            "24 h: exporte ou aguarde a expiração",
        )


def _run_settings(settings: dict[str, Any], frm: dt.datetime, to: dt.datetime) -> dict[str, Any]:
    out = {**settings, **_window_settings(frm, to)}
    # Within the hunter profile's constraints; with the owner (tests) they are the only limits.
    out.update(
        {
            "max_execution_time": EXECUTION_TIME_S,
            "max_result_bytes": clickhouse.HUNT_LIMITS["max_result_bytes"],
            "max_memory_usage": clickhouse.HUNT_LIMITS["max_memory_usage"],
            "max_threads": clickhouse.HUNT_LIMITS["max_threads"],
            "cancel_http_readonly_queries_on_client_close": 1,
        }
    )
    return out


def start_run(db: Session, req: RunRequest) -> HuntRun:
    """Validate (our tokenizer, then ClickHouse's own parser), admit, record, audit and submit one run."""
    analysis = analyze(req.template)
    bindings, params, applied = bind(analysis, req.defs, req.values)
    compiled = compile_query(analysis, bindings, req.limit)
    client, settings = clickhouse.hunt_client(str(req.tenant_id))
    check_with_clickhouse(client, _run_settings(settings, req.frm, req.to), compiled, params, analysis)
    _admission(db, req)
    run_id = uuid.uuid4()
    now = utc_now()
    run = HuntRun(
        id=run_id,
        tenant_id=req.tenant_id,
        created_by=req.user_id,
        name=req.name[:200],
        query_ref=req.query_ref,
        ref_matches=req.ref_matches,
        sql=req.template,
        sql_sha256=sha256(req.template),
        variables=_json_value(applied),
        window_from=req.frm,
        window_to=req.to,
        row_limit=req.limit,
        status="running",
        query_id=f"hunt-{run_id}",
        views=analysis.views,
        started_at=now,
        expires_at=now + RESULT_TTL,
    )
    db.add(run)
    db.flush()
    # The SQL itself, in the audit trail (kept as long as the audit, not 30 days like hunt_run) (audit B3).
    audit.record(
        db,
        action="hunt.run.start",
        actor_type="user",
        actor_id=str(req.user_id),
        tenant_id=req.tenant_id,
        target_type="hunt_run",
        target_id=str(run_id),
        ip=req.ip,
        detail={
            "name": run.name,
            "query_ref": req.query_ref,
            "ref_matches": req.ref_matches,
            "sql": req.template,
            "sql_sha256": run.sql_sha256,
            "variables": run.variables,
            "from": iso(req.frm),
            "to": iso(req.to),
            "limit": req.limit,
            "views": analysis.views,
        },
    )
    db.commit()
    job = _Job(
        run_id=run_id,
        tenant_id=str(req.tenant_id),
        user_id=req.user_id,
        ip=req.ip,
        template=req.template,
        compiled=compiled,
        params=params,
        frm=req.frm,
        to=req.to,
        limit=req.limit,
        query_id=run.query_id,
    )
    _executor().submit(_execute, job)
    return run


@dataclass
class _Job:
    run_id: uuid.UUID
    tenant_id: str
    user_id: uuid.UUID
    ip: str | None
    template: str
    compiled: Compiled
    params: dict[str, Any]
    frm: dt.datetime
    to: dt.datetime
    limit: int
    query_id: str


def _execute(job: _Job) -> None:
    from clickhouse_connect.driver.exceptions import DatabaseError, OperationalError

    from openedr.db import session_scope

    began = time.monotonic()
    values: dict[str, Any] = {}
    try:
        with session_scope() as db:
            current = db.get(HuntRun, job.run_id)
            if current is None or current.status != "running":
                return  # cancelled before a worker took it
        client, settings = clickhouse.hunt_client(job.tenant_id)
        settings = _run_settings(settings, job.frm, job.to)
        settings["query_id"] = job.query_id
        out = read_result(client, job.compiled.sql, job.params, settings, job.limit)
        values = {
            "status": "done",
            "columns": out.columns,
            "result": out.rows,
            "row_count": len(out.rows),
            "truncated": out.truncated,
            "time_column": out.time_column,
            "result_bytes": out.size,
            "progress": {
                "read_rows": int(out.summary.get("read_rows") or 0),
                "read_bytes": int(out.summary.get("read_bytes") or 0),
                "elapsed_ms": int((time.monotonic() - began) * 1000),
            },
        }
    except DatabaseError as exc:
        code, _ = _ch_error(exc)
        if code == 394:  # QUERY_WAS_CANCELLED
            values = {"status": "cancelled"}
        else:
            values = {"status": "error", "error": _error_from(exc, job.compiled, job.template)}
    except OperationalError:
        values = {
            "status": "error",
            "error": {"code": "datalake_unavailable", "message": "o data lake não respondeu; tente de novo"},
        }
    except ApiError as exc:
        values = {"status": "error", "error": {"code": exc.code, "message": exc.message}}
    except Exception:
        logger.exception("hunt run failed")
        values = {"status": "error", "error": {"code": "internal_error", "message": "erro interno ao executar"}}
    finally:
        if values:
            _finish(job, values, int((time.monotonic() - began) * 1000))


def _finish(job: _Job, values: dict[str, Any], duration_ms: int) -> None:
    """Store the outcome; a failure to store the rows still closes the run (it never stays ``running``) (B4)."""
    from openedr.db import session_scope

    def store(fields: dict[str, Any]) -> None:
        with session_scope() as db:
            changed = db.execute(
                update(HuntRun)
                .where(HuntRun.id == job.run_id, HuntRun.status == "running")
                .values(**fields, finished_at=utc_now())
            ).rowcount
            run = db.get(HuntRun, job.run_id)
            if run is not None and changed:
                record_audit(db, run, job.user_id, job.ip, duration_ms)

    try:
        store(values)
    except Exception:
        logger.exception("hunt run outcome not stored")
        try:
            store({"status": "error", "error": {"code": "internal_error", "message": "o resultado não foi guardado"}})
        except Exception:
            logger.exception("hunt run left running; the reaper closes it")


def record_audit(db: Session, run: HuntRun, user_id: uuid.UUID | None, ip: str | None, duration_ms: int) -> None:
    audit.record(
        db,
        action="hunt.run",
        actor_type="user",
        actor_id=str(user_id) if user_id else None,
        tenant_id=run.tenant_id,
        outcome="success" if run.status in ("done", "cancelled") else "failure",
        target_type="hunt_run",
        target_id=str(run.id),
        ip=ip,
        detail={
            "name": run.name,
            "query_ref": run.query_ref,
            "ref_matches": run.ref_matches,
            "sql_sha256": run.sql_sha256,
            "variables": run.variables,
            "from": iso(run.window_from),
            "to": iso(run.window_to),
            "views": run.views,
            "rows": run.row_count,
            "result_bytes": run.result_bytes,
            "truncated": run.truncated,
            "duration_ms": duration_ms,
            "status": run.status,
            "error": (run.error or {}).get("code"),
        },
    )


def progress(run: HuntRun) -> dict[str, Any] | None:
    """Live progress of a running query (``system.processes``, the hunter's own queries only), or what was stored."""
    if run.status != "running":
        return run.progress
    try:
        client, settings = clickhouse.hunt_client(str(run.tenant_id))
        rows = client.query(
            "SELECT read_rows, read_bytes, elapsed, total_rows_approx FROM system.processes "
            "WHERE query_id = {q:String}",
            parameters={"q": run.query_id},
            settings=settings,
        ).result_rows
    except Exception as exc:  # noqa: BLE001 - progress is a hint; the run itself reports the outcome
        log_event(logger, logging.DEBUG, "hunt progress unavailable", error=type(exc).__name__)
        rows = []
    if not rows:
        elapsed = (utc_now() - to_utc(run.started_at)).total_seconds()
        return {"read_rows": 0, "read_bytes": 0, "elapsed_ms": int(elapsed * 1000), "total_rows_approx": None}
    read_rows, read_bytes, elapsed, total = rows[0]
    return {
        "read_rows": int(read_rows),
        "read_bytes": int(read_bytes),
        "elapsed_ms": int(float(elapsed) * 1000),
        "total_rows_approx": int(total) if total else None,
    }


def cancel(db: Session, run: HuntRun, user_id: uuid.UUID, ip: str | None) -> None:
    """Stop the query in ClickHouse (``KILL QUERY`` by its id, as the tenant's hunter) and close the run."""
    if run.status != "running":
        return
    try:
        client, settings = clickhouse.hunt_client(str(run.tenant_id))
        client.query("KILL QUERY WHERE query_id = {q:String} ASYNC", parameters={"q": run.query_id}, settings=settings)
    except Exception as exc:  # noqa: BLE001 - the run is closed anyway; the worker's write is then a no-op
        log_event(logger, logging.WARNING, "hunt kill failed", error=type(exc).__name__)
    changed = db.execute(
        update(HuntRun)
        .where(HuntRun.id == run.id, HuntRun.status == "running")
        .values(status="cancelled", finished_at=utc_now())
    ).rowcount
    if changed:
        db.refresh(run)
        elapsed = int((utc_now() - to_utc(run.started_at)).total_seconds() * 1000)
        record_audit(db, run, user_id, ip, elapsed)


def purge(db: Session) -> int:
    """Drop the rows of runs past 24 h and the run records past 30 days."""
    now = utc_now()
    expired = db.execute(
        update(HuntRun)
        .where(HuntRun.expires_at < now, HuntRun.result.is_not(None))
        .values(result=None, columns=None, expired=True)
    ).rowcount
    db.execute(delete(HuntRun).where(HuntRun.started_at < now - RUN_RETENTION))
    return int(expired or 0)


# ----------------------------------------------------------------------------- schema


@cache
def schema() -> dict[str, Any]:
    doc = json.loads(SCHEMA_FILE.read_text())
    views = [
        {
            "name": v["name"],
            "title": v["title"],
            "description": v["description"],
            "columns": [*doc["common"], *v["columns"]],
        }
        for v in doc["views"]
    ]
    return {
        "dialect": "clickhouse",
        "views": views,
        "functions_hint": doc["functions_hint"],
        "variable_types": list(VARIABLE_TYPES),
        "limits": {
            "max_rows": MAX_ROWS,
            "default_rows": DEFAULT_ROWS,
            "max_window_days": MAX_WINDOW.days,
            "default_window_hours": int(DEFAULT_WINDOW.total_seconds() // 3600),
            "timeout_s": TIMEOUT_S,
            "max_sql_bytes": MAX_SQL_BYTES,
            "max_active_runs": MAX_ACTIVE_RUNS_PER_USER,
            "result_ttl_hours": int(RESULT_TTL.total_seconds() // 3600),
        },
    }


# ----------------------------------------------------------------------------- library

LIBRARY_FILE = DATA / "hunt_datalake_library.json"
SYSTEM_PREFIX = "system:"
RANGES = ("15m", "1h", "24h", "7d", "30d")

# The unified catalogue (contract §3.7): id, title, description, design-system icon.
CATEGORIES: list[dict[str, str]] = [
    {
        "id": "process",
        "title": "Processos",
        "icon": "processes",
        "description": "Execuções, linhas de comando e árvore.",
    },
    {"id": "file", "title": "Arquivos", "icon": "file", "description": "Criação, mudança e remoção de arquivos."},
    {"id": "network", "title": "Rede", "icon": "globe", "description": "Conexões, portas e destinos."},
    {"id": "dns", "title": "DNS", "icon": "target", "description": "Consultas de nomes e domínios raros."},
    {"id": "auth", "title": "Logins e contas", "icon": "user", "description": "Sessões, falhas de login e contas."},
    {"id": "persistence", "title": "Persistência", "icon": "refresh", "description": "O que sobrevive a reinícios."},
    {"id": "privilege", "title": "Privilégios", "icon": "lock", "description": "Escalada, sudo e credenciais."},
    {"id": "evasion", "title": "Evasão", "icon": "eye", "description": "Disfarce e execução de locais incomuns."},
    {"id": "detection", "title": "Detecções", "icon": "detections", "description": "Alertas do agente e contexto."},
    {"id": "malware", "title": "Malware/AV", "icon": "reputation", "description": "Quarentenas e anomalias."},
    {"id": "container", "title": "Contêineres", "icon": "containers", "description": "Contêineres e imagens."},
    {
        "id": "device",
        "title": "Dispositivo",
        "icon": "devices",
        "description": "Inventário, configuração e conformidade.",
    },
    {
        "id": "windows_registry",
        "title": "Registro (Windows)",
        "icon": "settings",
        "description": "Chaves e valores do registro.",
    },
    {"id": "custom", "title": "Da equipe", "icon": "users", "description": "Consultas salvas pela sua equipe."},
    {
        "id": "recent",
        "title": "Executadas recentemente",
        "icon": "clock",
        "description": "O que você rodou por último.",
    },
]
CATEGORY_IDS = {c["id"] for c in CATEGORIES}
SAVABLE_CATEGORIES = CATEGORY_IDS - {"recent"}
# Live Discover's own categories in the unified catalogue.
LIVE_CATEGORY = {
    "triage": "process",
    "execution": "process",
    "persistence": "persistence",
    "privilege": "privilege",
    "credential_access": "privilege",
    "evasion": "evasion",
    "discovery": "device",
    "lateral_movement": "network",
    "command_and_control": "network",
    "network": "network",
    "containers": "container",
    "vulnerability": "device",
    "compliance": "device",
    "inventory": "device",
}


def live_category(category: str, tables: list[str] | None = None) -> str:
    """A Live Discover category in the unified catalogue (registry tables go to ``windows_registry``)."""
    if any("registry" in t for t in tables or []):
        return "windows_registry"
    if category in CATEGORY_IDS:
        return category
    return LIVE_CATEGORY.get(category, "custom")


@cache
def system_library() -> list[dict[str, Any]]:
    """The data lake system queries (``data/hunt_datalake_library.json``) in the library's shape."""
    doc = json.loads(LIBRARY_FILE.read_text())
    return [
        {
            "ref": SYSTEM_PREFIX + q["id"],
            "source": "datalake",
            "os": q.get("os", ["linux", "windows"]),
            "category": q["category"],
            "title": q["title"],
            "description": q["description"],
            "mitre": q.get("mitre", []),
            "sql": q["sql"],
            "variables": [VariableDef(**v).model_dump() for v in q.get("variables", [])],
            "default_range": q.get("default_range", "24h"),
            "owner": None,
            "visibility": "system",
            "editable": False,
        }
        for q in doc["queries"]
    ]


def system_query(ref: str) -> dict[str, Any] | None:
    return next((q for q in system_library() if q["ref"] == ref), None)
