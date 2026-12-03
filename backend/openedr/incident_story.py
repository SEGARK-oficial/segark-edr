"""História do incidente: the processes around one process (named by its ``process_guid``) and what each one did.

From one process (an alert's actor or a process the analyst picked) the story walks:

* **ancestors** up to the root of the host (Linux ``init``, pid 1; Windows ``wininit``/``services.exe``/``smss``/
  ``csrss``/``winlogon`` or System) whenever the data allows it, each tied to its child in the strongest way available
  (``link_to_parent``, see "The way up" below);
* **descendants** level by level (``parent_guid IN <the previous level>``), several levels deep;
* **siblings**: the other processes each ancestor started in the window (``relation: sibling``), one level only (what
  a sibling started is counted, ``children_total``, never walked), so that "what else did this shell start" is
  answered beside the chain. One aggregated query for every ancestor, at most ``SIBLINGS_PER_PARENT`` per ancestor
  (oldest first) and ``SIBLINGS_MAX`` in all (nearest ancestor first), inside the node budget; what was left out is
  counted (``siblings.omitted``, ``truncated.siblings``);
* per process, the **files, connections and DNS queries** it made and the **detections and behavioral observations**
  hung on it.

How each item is tied to its process is part of the answer (``link``), so a weak tie is never read as causality:

* ``guid`` (strong): the row names the process by its guid. ``ev_process``, ``ev_detection`` and ``ev_av`` carry it;
  ``ev_file``, ``ev_network`` and ``ev_dns`` carry it from an agent that sends it on those feeds (ClickHouse 0013);
* ``pid_window`` (weak): a file, network or DNS row without a guid (every agent released so far) has only pid, exe and
  time. It belongs to a process when its pid is the process's and its time falls in the process's life on that host:
  from its exec to the next exec of the same pid by another process (pid reused), its exit (Windows ``action=exit``)
  or the end of the story window. ``exe_match`` says whether the row's executable is the process's image (a mismatch
  hints at a reused pid the telemetry missed).

The two never mix silently: a row with a guid is only ever tied by it, and ``coverage.sources[].identified`` says how
many rows of each source in the window name their process.

Everything is bounded and the bounds are in the answer (``limits``), with what was cut (``truncated`` for the story,
``total``/``truncated`` per node and kind): ancestors (default and at most 32, the agent's lineage), descendant
levels (4, at most 8), nodes in all (150, at most 500), the time window (6 h each side, at most 72 h), items per node
and kind (20, at most 100) and the prevalence window (30 days, at most 90).

**The way up** (``ancestry``). A pid alone does not name a process: the kernel hands it out again once the process is
gone, and the parent of a process may have started before the agent (a daemon from the boot), so "the newest process
with that pid" can be another one. Each step up therefore takes, in order:

1. ``guid``: the parent named by ``parent_guid`` (the guid carries the pid and the start, so no reuse can mislead it):
   its telemetry exec, else its node in the alert's ``lineage``, else the node of that guid in **another** detection's
   lineage of the device (``source: lineage``), else a node known **only by its guid** (``source: guid``: the pid and,
   on Windows, the creation time read from the guid itself; the image from a detection whose parent it was or from a
   file, connection or DNS row it made, when any). A guid-only node is a process older than the telemetry: what is
   above it is not known (``ancestry.stop = "parent_before_telemetry"``), unless it is pid 1 (Linux ``init``);
2. ``lineage``: no parent guid, but the alert's lineage has the next node (the agent read it from the process table
   and checked that it started before its child);
3. ``ppid`` (weak, drawn dashed): no parent guid at all (older agents, a Windows parent whose pid was reused): the
   newest exec of the parent pid that started at most ``PPID_WINDOW`` before the child, and only if that pid's newest
   row before the child is that exec (on Windows an exit in between means the pid was free when the child started);
4. ``inferred``: a Linux process whose parent pid is 1 hangs on ``init`` (pid 1 in the agent's pid namespace is the
   host's init); the node has no guid of its own (``source: inferred``).

``ancestry`` says whether the walk reached the root (``complete``), why it stopped otherwise (``stop``: ``root``,
``parent_before_telemetry``, ``parent_unknown`` (a parent pid with nothing to tie it to), ``pid_reused`` (the parent pid
belongs to a process that started after the child), ``no_parent``, ``limits``, ``process_not_found``), the pid of the
missing parent (``missing_pid``) and how many steps each kind of tie made (``links``). Every step is bounded: one exec
lookup by guid (two with the start), at most one by pid, and at most ``IDENTITY_LOOKUPS`` lookups of a guid-only parent
per story, each a single UNION ALL with a LIMIT inside ``IDENTITY_WINDOW``.

**The tree beyond the path** (``tree``): whether the story holds any process off the chain to the detection
(``has_more_than_path``, ``off_path``) and, when it holds none, why (``reason``): ``no_other_processes`` (the window
shows none), ``process_telemetry_off`` (no process row of the device in the window nor in the source's retention),
``guid_missing`` (the window's process rows carry no guid: nothing can be tied to its parent) or ``root_from_lineage``
(the process itself is only known from the alert's lineage); ``limits`` when the bounds left the other processes out
(never read as "none"). The console says so instead of offering a "full tree" that is the path again.

**The window and what opened the story.** A story opened from a detection (``focus``) is about that detection: the
window is centred on the moment it fired (``window.anchor = "alert"``), not on the start of its process, which may be
hours or days older (a shell that has been open since the morning). Without a detection it is centred on the process's
start (``"process"``). The ancestry never depends on the window (each parent is looked for before its child's start).
``before_window`` says the process started before the window: what it did earlier is not listed (widen the window).
The detection that opened the story is **always** in the answer (``trigger``), whatever the window and the item limit:
found in its process's list it is marked ``trigger: true``; cut by the limit or outside the window it is read on its
own and given a place; gone from the telemetry (retention, ingestion still behind) it is rebuilt from the console
alert, and ``trigger.source = "alert"`` with ``trigger.reason`` say so.

**Prevalence** per node, over the whole organisation (tenant) in the prevalence window: for the file hash (from a
detection or observation of the node: the process telemetry carries no hash) and the image path, the distinct hosts and
occurrences in the ``ioc`` index (path: ``process_events`` rows only, i.e. executions); for the command line, the
distinct hosts and executions in ``ev_process`` with exactly the same ``cmdline``.

**Confidence** is kept apart from severity: an observation and an L2/W2 alert carry the rule's ``confidence`` (low,
medium, high); the other detections have none (``""``: the console says "não informada").

**Coverage** (``coverage``) says what the story could and could not see in its window, so that "no connection
listed" is never read as "no connection made": per source, the rows the data lake holds for the device in the window
(``rows``, ``identified``, ``first``, ``last``) and whether part of the window is older than that source's retention
(``expired``). The route adds what the agent itself reports about its own delivery (``agent``: sensor state, queue
backlog and losses; the agent's **current** counters, ``as_of``) and what the platform recorded of the device's losses
that can reach the window (``losses``, :mod:`openedr.loss_history`).

Safety rules are :mod:`openedr.search`'s: every query goes through :func:`openedr.clickhouse.tenant_query` and filters
``tenant_id`` explicitly, values are bound parameters, identifiers come from the fixed lists below, every query has a
LIMIT.
"""

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from openedr import behavior, clickhouse, search
from openedr.http import ApiError
from openedr.search import GUID_RE, Filter, Query, clickhouse_db
from openedr.timeutil import iso, utc_now

MAX_ANCESTORS = 32
MAX_DEPTH = 8
MAX_NODES = 500
MAX_WINDOW_HOURS = 72
MAX_ITEMS = 100
MAX_PREVALENCE_DAYS = 90
# ``search.search_events`` pages hold at most 500 rows, and an ``in`` filter at most 100 values.
_CHILD_PAGE = search.MAX_LIMIT
_IN_CHUNK = 100
# Rows read to bound every process's life (its pid's later processes and its exit), whatever the node count.
_LIFE_ROWS = 20_000
# How far before the window a process's life is followed: one that started before the window may have exited before
# it too, and its pid may be another process's by then.
LIFE_LOOKBACK = timedelta(hours=24)
# The detection that opened the story is looked for this far around the alert's time (clock and batching slack).
_TRIGGER_SLACK = timedelta(days=1)
_NOT_EXEC = {"exit", "image_load", "image_unload"}
# A parent "starts after" its child only past this: the exec time and the agent's start are second-precision readings
# of two clocks, and the lineage's start is the process's, not its exec's.
_START_SLACK = timedelta(seconds=2)
_NOT_EXEC_SQL = "action NOT IN ('exit', 'image_load', 'image_unload')"
SHA256_LEN = 64
# Siblings (the other children of the ancestors, in the window): per ancestor and in all, inside the node budget.
SIBLINGS_PER_PARENT = 25
SIBLINGS_MAX = 150
# The way up past the telemetry and the alert's lineage (module doc, "The way up").
PPID_WINDOW = timedelta(hours=24)
IDENTITY_LOOKUPS = 8
IDENTITY_WINDOW = timedelta(days=31)
# Windows processes the chain may legitimately end on: their parent (smss's short-lived instance, System) is gone or
# is the kernel. ``services.exe`` counts too: its parent ``wininit`` adds nothing to an investigation.
WINDOWS_ROOTS = ("wininit.exe", "services.exe", "smss.exe", "csrss.exe", "winlogon.exe", "system")
# FILETIME (100 ns since 1601) to Unix seconds.
_FILETIME_UNIX = 11_644_473_600
ANCESTRY_STOPS = (
    "root",
    "parent_before_telemetry",
    "parent_unknown",
    "pid_reused",
    "no_parent",
    "limits",
    "process_not_found",
)

# Feeds tied by pid + life window: (story key, table, columns of each item).
PID_FEEDS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("files", "ev_file", ("action", "target_path", "dest_path", "count")),
    (
        "network",
        "ev_network",
        (
            "direction",
            "protocol",
            "remote_address",
            "remote_port",
            "local_port",
            "sni",
            "count",
            "bytes_sent",
            "bytes_received",
        ),
    ),
    ("dns", "ev_dns", ("query", "query_type", "resolver", "count")),
)
# What the story reads, and how long the data lake keeps it (datalake/migrations: ``TTL observed_at + INTERVAL n
# DAY``). A window that reaches back past it has lost rows for good.
COVERAGE_SOURCES: tuple[tuple[str, str, int], ...] = (
    ("process", "ev_process", 90),
    ("files", "ev_file", 90),
    ("network", "ev_network", 90),
    ("dns", "ev_dns", 90),
    ("detections", "ev_detection", 365),
)
_DETECTION_COLUMNS = (
    "alert_id",
    "name",
    "severity",
    "policy_id",
    "rule_id",
    "threat_source",
    "mitre",
    "sha256",
    "exe",
    "cmdline",
)
_OBSERVATION_COLUMNS = (
    "detection_id",
    "rule_id",
    "rule_version",
    "rule_title",
    "severity",
    "confidence",
    "mitre",
    "mitre_primary",
    "mitre_tactics",
    "mode",
    "behavior_scope",
    "behavior_first_ts",
    "behavior_last_ts",
    "behavior_pack",
    "path",
    "sha256",
    "process_guid",
    "parent_guid",
    "behavior_chain",
    "behavior_chain_rejected",
)
_OBS_DEDUP = "if(detection_id != '', detection_id, toString(event_id))"


@dataclass(frozen=True)
class Limits:
    ancestors: int = 32
    depth: int = 4
    nodes: int = 150
    window_hours: int = 6
    items: int = 20
    prevalence_days: int = 30

    def __post_init__(self) -> None:
        for name, top, low in (
            ("ancestors", MAX_ANCESTORS, 0),
            ("depth", MAX_DEPTH, 0),
            ("nodes", MAX_NODES, 1),
            ("window_hours", MAX_WINDOW_HOURS, 1),
            ("items", MAX_ITEMS, 1),
            ("prevalence_days", MAX_PREVALENCE_DAYS, 1),
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= top:
                raise ApiError(400, "invalid_request", f"{name} must be {low}..{top}")

    @property
    def window(self) -> timedelta:
        return timedelta(hours=self.window_hours)


@dataclass(frozen=True)
class Focus:
    """The detection that opened the story: the console alert's event and what the alert itself records of it (enough
    to show it when the telemetry no longer has the row)."""

    guid: str  # the alert's actor process
    at: datetime
    event_id: str
    external_id: str = ""
    title: str = ""
    severity: str = ""
    policy_id: str = ""
    mitre: tuple[str, ...] = ()
    sha256: str = ""


@dataclass
class Node:
    guid: str
    parent_guid: str
    relation: str  # root | ancestor | descendant | sibling (another child of an ancestor)
    level: int  # 0 = the process, -1 its parent, 1 its children...
    # telemetry (an ev_process exec) | lineage (an alert's snapshot) | guid (known only by its guid: older than the
    # telemetry) | inferred (Linux init, from a parent pid of 1)
    source: str
    pid: int
    ppid: int
    path: str
    cmdline: str
    uid: str
    user: str
    start: datetime | None
    event_id: str
    execs: int = 1
    end: datetime | None = None
    end_reason: str = "window"  # exit | pid_reused | window
    # The child processes the story knows of (started in its window, plus the chain's next step); None: not known.
    children_total: int | None = None
    items: dict[str, dict[str, Any]] = field(default_factory=dict)
    prevalence: dict[str, Any] = field(default_factory=dict)
    # How the walk up tied this node to its parent (guid | lineage | ppid | inferred); None: by its parent_guid, if any.
    link: str | None = None
    # Its index in the alert's lineage, when it came from (or is in) it: the next index is its parent there.
    lineage_ix: int | None = None
    # From the exec's own telemetry (ClickHouse 0015, docs/features/processos-detalhados.md); '' when not sent.
    # sha256 is the binary's digest from the agent's hash cache; a detection's or observation's digest fills it later.
    sha256: str = ""
    groupname: str = ""
    user_sid: str = ""
    integrity: str = ""


def _utc(value: Any) -> Any:
    if isinstance(value, datetime) and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _int(value: Any) -> int:
    text = str(value or "").strip()
    return int(text) if text.isdigit() and len(text) <= 19 else 0


def _exec_identity(c: dict[str, Any]) -> dict[str, str]:
    """The account, group, integrity and binary hash of an exec row (search columns or an aggregate), '' if absent."""
    return {
        "user": str(c.get("username") or ""),
        "groupname": str(c.get("groupname") or ""),
        "user_sid": str(c.get("user_sid") or ""),
        "integrity": str(c.get("integrity") or ""),
        "sha256": _sha(c.get("sha256")),
    }


def _node_from_exec(e: dict[str, Any], relation: str, level: int) -> Node:
    c = e.get("columns") or {}
    uid = str(c.get("uid") or "")
    return Node(
        guid=str(c.get("process_guid") or ""),
        parent_guid=str(c.get("parent_guid") or ""),
        relation=relation,
        level=level,
        source="telemetry",
        pid=_int(c.get("pid")),
        ppid=_int(c.get("ppid")),
        path=str(c.get("path") or ""),
        cmdline=str(c.get("cmdline") or ""),
        uid="" if uid == "4294967295" else uid,
        start=_utc(e.get("observed_at")),
        event_id=str(e.get("event_id") or ""),
        **_exec_identity(c),
    )


def _node_from_lineage(n: dict[str, Any], parent_guid: str, relation: str, level: int) -> Node:
    started = n.get("start")
    start = None
    if type(started) is int and 0 < started < 2**32:
        start = datetime.fromtimestamp(started, tz=UTC)
    return Node(
        guid=str(n.get("guid") or ""),
        parent_guid=parent_guid,
        relation=relation,
        level=level,
        source="lineage",
        pid=n["pid"] if type(n.get("pid")) is int else 0,
        ppid=n["ppid"] if type(n.get("ppid")) is int else 0,
        path=str(n.get("exe") or ""),
        cmdline=str(n.get("cmdline") or ""),
        uid=str(n["uid"]) if type(n.get("uid")) is int else "",
        user=str(n.get("user") or ""),
        start=start,
        event_id="",
    )


def _guid_parts(guid: str) -> tuple[int, int]:
    """The pid and the start (Linux ticks since boot, Windows FILETIME) a guid carries; (0, 0) for anything else."""
    if not GUID_RE.fullmatch(guid):
        return 0, 0
    _, pid, start = guid.split(":")
    return int(pid), int(start)


def _guid_start(guid: str) -> datetime | None:
    """A Windows guid's creation time. A Linux guid's start is in ticks since a boot the platform does not know."""
    if not guid.startswith("win:"):
        return None
    seconds = _guid_parts(guid)[1] / 10_000_000 - _FILETIME_UNIX
    return datetime.fromtimestamp(seconds, tz=UTC) if 0 < seconds < 2**32 else None


def _node_from_guid(guid: str, relation: str, level: int, identity: dict[str, Any]) -> Node:
    """A process known only by its guid (older than the telemetry), with the image other rows give it, if any."""
    return Node(
        guid=guid,
        parent_guid="",
        relation=relation,
        level=level,
        source="guid",
        pid=_guid_parts(guid)[0],
        ppid=0,
        path=str(identity.get("exe") or ""),
        cmdline=str(identity.get("cmdline") or ""),
        uid="",
        user="",
        start=_guid_start(guid),
        event_id="",
    )


def _is_root(n: Node, windows: bool) -> bool:
    """The node the chain may end on: Linux init (pid 1) or kthreadd (pid 2, parent 0); a Windows root process."""
    if windows:
        name = n.path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return n.pid == 4 or name in WINDOWS_ROOTS
    return n.pid == 1 or (n.pid == 2 and n.ppid == 0 and n.source != "guid")


def _identity(tenant_id: str, device_id: str, guid: str, before: datetime) -> dict[str, Any]:
    """What other rows of the device say of a process known only by its guid, in one query (a UNION ALL, each part
    with its LIMIT, inside ``IDENTITY_WINDOW``): its node in another detection's lineage (with its parent there), the
    image and command line of a detection whose parent it was, or the image of a file, connection or DNS row it made.
    Returns ``{exe, cmdline, ppid, parent_guid, lineage}`` with what was found (empty: nothing)."""
    q = Query(tenant_id)
    common = [
        *q.where,
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(before - IDENTITY_WINDOW, 'DateTime')}",
        f"observed_at < {q.bind(before + _TRIGGER_SLACK, 'DateTime')}",
    ]
    g = q.bind(guid, "String")
    needle = q.bind(json.dumps({"guid": guid})[1:-1], "String")  # "guid": "<guid>" as the agent writes it
    compact = q.bind(json.dumps({"guid": guid}, separators=(",", ":"))[1:-1], "String")
    db = clickhouse_db()
    parts = [
        f"SELECT 'lineage' AS kind, lineage AS a, '' AS b FROM {db}.ev_detection WHERE "  # noqa: S608
        f"{' AND '.join(common)} AND (position(lineage, {compact}) > 0 OR position(lineage, {needle}) > 0) "
        "ORDER BY observed_at DESC LIMIT 3",
        f"SELECT 'parent' AS kind, parent_exe AS a, parent_cmdline AS b FROM {db}.ev_detection WHERE "  # noqa: S608
        f"{' AND '.join(common)} AND parent_guid = {g} AND parent_exe != '' ORDER BY observed_at DESC LIMIT 1",
    ]
    for table in ("ev_file", "ev_network", "ev_dns"):
        parts.append(
            f"SELECT 'feed' AS kind, exe AS a, '' AS b FROM {db}.{table} WHERE "  # noqa: S608
            f"{' AND '.join(common)} AND process_guid = {g} AND exe != '' LIMIT 1"
        )
    sql = " UNION ALL ".join(f"SELECT * FROM ({p})" for p in parts) + f" LIMIT {3 + len(parts)}"  # noqa: S608
    found: dict[str, Any] = {}
    for kind, a, b in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows:
        if kind == "lineage" and "lineage" not in found:
            try:
                chain = [n for n in json.loads(a) if isinstance(n, dict)]
            except (TypeError, ValueError):
                continue
            ix = next((i for i, n in enumerate(chain) if n.get("guid") == guid), None)
            if ix is None:
                continue
            found["lineage"] = chain[ix]
            if ix + 1 < len(chain):
                found["parent_guid"] = str(chain[ix + 1].get("guid") or "")
        elif kind == "parent":
            found.setdefault("exe", str(a))
            found.setdefault("cmdline", str(b))
        elif kind == "feed":
            found.setdefault("exe", str(a))
    return found


def _newest_by_pid(tenant_id: str, device_id: str, pid: int, before: datetime) -> dict[str, Any] | None:
    """The process that held ``pid`` when a child started at ``before``: the newest row of that pid in the
    ``PPID_WINDOW`` before it, if it is an exec (an exit there means the pid was free)."""
    rows = search.search_events(
        tenant_id,
        start=before - PPID_WINDOW,
        end=before + timedelta(seconds=1),
        feed="process_events",
        device_id=device_id,
        filters=[Filter("pid", "eq", pid)],
        limit=10,
        skip_indexes=True,
    )["items"]
    rows = [r for r in rows if (r.get("columns") or {}).get("action") not in ("image_load", "image_unload")]
    if not rows or (rows[0].get("columns") or {}).get("action") == "exit":
        return None
    return rows[0]


def _chunks(values: list[str], size: int) -> list[list[str]]:
    return [values[i : i + size] for i in range(0, len(values), size)]


# ------------------------------------------------------------------------------ the processes


def _ancestors(
    tenant_id: str,
    device_id: str,
    root: Node,
    limits: Limits,
    starts: dict[str, int],
    lineage: list[dict[str, Any]],
    at: datetime,
) -> tuple[list[Node], bool, dict[str, Any]]:
    """Nearest first, up to the root of the host when the data allows it (module doc, "The way up"). Returns the nodes,
    whether more ancestors exist past ``limits.ancestors`` and the ``ancestry`` block (``complete``, ``stop``,
    ``missing_pid``, ``links``)."""
    by_guid = {str(n.get("guid")): n for n in lineage if isinstance(n, dict) and GUID_RE.fullmatch(str(n.get("guid")))}
    ix_of = {str(n.get("guid")): i for i, n in enumerate(lineage) if n.get("guid")}
    parent_of = {}
    for i, n in enumerate(lineage[:-1]):
        nxt = lineage[i + 1]
        if isinstance(n, dict) and isinstance(nxt, dict) and n.get("guid") and nxt.get("guid"):
            parent_of[str(n["guid"])] = str(nxt["guid"])
    windows = root.guid.startswith("win:")
    links: dict[str, int] = {}
    out: list[Node] = []
    seen = {root.guid}
    seen_pids = {root.pid}
    lookups = 0
    if root.lineage_ix is None:
        root.lineage_ix = ix_of.get(root.guid)
    current = root

    def done(stop: str, missing: int = 0, more: bool = False) -> tuple[list[Node], bool, dict[str, Any]]:
        return out, more, {"complete": stop == "root", "stop": stop, "missing_pid": missing or None, "links": links}

    while True:
        if _is_root(current, windows):
            return done("root")
        level = current.level - 1
        parent_guid = current.parent_guid or parent_of.get(current.guid, "")
        node: Node | None = None
        link = "guid"
        if GUID_RE.fullmatch(parent_guid):
            if parent_guid in seen:
                return done("no_parent")
            if len(out) >= limits.ancestors:
                return done("limits", more=True)
            seen.add(parent_guid)
            before = current.start or at
            found = search._exec_by_guid(tenant_id, device_id, parent_guid, before, starts.get(parent_guid))
            if found is not None:
                node = _node_from_exec(found, "ancestor", level)
            elif parent_guid in by_guid:
                node = _node_from_lineage(by_guid[parent_guid], "", "ancestor", level)
            elif lookups < IDENTITY_LOOKUPS:
                lookups += 1
                identity = _identity(tenant_id, device_id, parent_guid, before)
                if "lineage" in identity:
                    node = _node_from_lineage(identity["lineage"], identity.get("parent_guid", ""), "ancestor", level)
                    node.path = node.path or str(identity.get("exe") or "")
                else:
                    node = _node_from_guid(parent_guid, "ancestor", level, identity)
            else:
                node = _node_from_guid(parent_guid, "ancestor", level, {})
            node.lineage_ix = ix_of.get(parent_guid)
            if not node.parent_guid:
                node.parent_guid = parent_of.get(parent_guid, "")
        else:
            nxt = current.lineage_ix + 1 if current.lineage_ix is not None else None
            ppid = current.ppid
            if (
                nxt is not None
                and nxt < len(lineage)
                and type(lineage[nxt].get("pid")) is int
                and (not ppid or lineage[nxt]["pid"] == ppid)
            ):
                # the agent read the parent from its process table and checked it started before the child
                link = "lineage"
                node = _node_from_lineage(lineage[nxt], "", "ancestor", level)
                node.lineage_ix = nxt
                if not node.guid:
                    node.guid = f"lineage:{nxt}:{node.pid}"
                node.parent_guid = str(lineage[nxt + 1].get("guid") or "") if nxt + 1 < len(lineage) else ""
            elif ppid <= 0 or ppid == current.pid:
                return done("no_parent")
            elif ppid in seen_pids:
                return done("no_parent", ppid)
            else:
                found = _newest_by_pid(tenant_id, device_id, ppid, current.start) if current.start else None
                found_guid = str((found or {}).get("columns", {}).get("process_guid") or "")
                if found is not None and found_guid not in seen:
                    link = "ppid"
                    node = _node_from_exec(found, "ancestor", level)
                    if not node.guid:
                        node.guid = f"pid:{ppid}:{node.event_id[:16]}"
                elif not windows and ppid == 1:
                    link = "inferred"
                    node = Node(
                        guid="inferred:1",
                        parent_guid="",
                        relation="ancestor",
                        level=level,
                        source="inferred",
                        pid=1,
                        ppid=0,
                        path="",
                        cmdline="",
                        uid="0",
                        user="",
                        start=None,
                        event_id="",
                    )
                else:
                    return done("parent_unknown", ppid)
            if len(out) >= limits.ancestors:
                return done("limits", more=True)
        if node.start and current.start and node.start > current.start + _START_SLACK:
            # a "parent" that started after its child: its pid was reused
            return done("pid_reused", node.pid)
        if node.source == "guid" and not _is_root(node, windows):
            current.link = link
            links[link] = links.get(link, 0) + 1
            out.append(node)
            seen_pids.add(node.pid)
            return done("parent_before_telemetry", node.pid)
        current.link = link
        links[link] = links.get(link, 0) + 1
        out.append(node)
        seen.add(node.guid)
        seen_pids.add(node.pid)
        current = node


def _children_rows(
    tenant_id: str, device_id: str, parents: list[str], start: datetime, end: datetime
) -> tuple[list[dict[str, Any]], bool]:
    rows: list[dict[str, Any]] = []
    cut = False
    for chunk in _chunks(parents, _IN_CHUNK):
        found = search.search_events(
            tenant_id,
            start=start,
            end=end,
            feed="process_events",
            device_id=device_id,
            filters=[Filter("parent_guid", "in", chunk)],
            limit=_CHILD_PAGE,
            skip_indexes=True,
        )
        rows += found["items"]
        cut = cut or found["next"] is not None
    return rows, cut


def _descendants(
    tenant_id: str, device_id: str, root: Node, limits: Limits, budget: int, start: datetime, end: datetime
) -> tuple[list[Node], bool, bool, dict[str, int]]:
    """Level by level (``parent_guid IN <previous level>``), oldest start first within a level. Returns the nodes,
    whether the node budget cut a level (or a page of children was full), whether the depth stopped the walk and how
    many children each walked process started in the window (absent when a full page left it unknown)."""
    out: list[Node] = []
    seen = {root.guid}
    frontier = [root.guid]
    cut_nodes = False
    counts: dict[str, int] = {}

    def childless(parents: list[str]) -> None:
        counts.update(dict.fromkeys(parents, 0))

    for level in range(1, limits.depth + 1):
        if not frontier:
            return out, cut_nodes, False, counts
        rows, cut = _children_rows(tenant_id, device_id, frontier, start, end)
        cut_nodes = cut_nodes or cut
        level_nodes: dict[str, Node] = {}
        for row in rows:  # newest first: the first row of a guid is its newest image, the last its start
            c = row.get("columns") or {}
            guid = str(c.get("process_guid") or "")
            if c.get("action") in _NOT_EXEC or not GUID_RE.fullmatch(guid) or guid in seen:
                continue
            node = level_nodes.get(guid)
            if node is None:
                level_nodes[guid] = _node_from_exec(row, "descendant", level)
            else:
                node.execs += 1
                node.start = min(filter(None, (node.start, _utc(row.get("observed_at")))))
        if not cut:  # a full page of children: how many each parent started is not known
            childless(frontier)
            for n in level_nodes.values():
                counts[n.parent_guid] = counts.get(n.parent_guid, 0) + 1
        ordered = sorted(level_nodes.values(), key=lambda n: (n.start or end, n.guid))
        room = budget - len(out)
        if len(ordered) > room:
            ordered, cut_nodes = ordered[:room], True
        out += ordered
        seen.update(n.guid for n in ordered)
        frontier = [n.guid for n in ordered]
        if len(out) >= budget:
            # The budget is spent: anything below this level is cut by the node count, not the depth.
            more = bool(frontier) and _has_children(tenant_id, device_id, frontier, start, end)
            if not more:
                childless(frontier)
            last = level == limits.depth
            return out, cut_nodes or (more and not last), more and last, counts
    deeper = bool(frontier) and _has_children(tenant_id, device_id, frontier, start, end)
    if not deeper:
        childless(frontier)
    return out, cut_nodes, deeper, counts


def _siblings(
    tenant_id: str,
    device_id: str,
    ancestors: list[Node],
    known: set[str],
    room: int,
    start: datetime,
    end: datetime,
) -> tuple[list[Node], int]:
    """The other children of the ancestors (nearest first) that started in the window: one aggregated query for all
    of them, at most ``SIBLINGS_PER_PARENT`` per ancestor (oldest start first) and ``min(SIBLINGS_MAX, room)`` in all,
    the processes the story already has (``known``: the chain's next step among them) left out. One level only: what
    each sibling started is counted (``children_total``, one more aggregated query), never walked. Each ancestor gets
    its ``children_total`` (the siblings in the window plus the chain's next step). Returns the siblings and how many
    the caps left out."""
    parents = [a for a in ancestors if GUID_RE.fullmatch(a.guid)]
    if not parents:
        return [], 0
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(start, 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
        f"parent_guid IN {q.bind([a.guid for a in parents], 'Array(String)')}",
        f"process_guid NOT IN {q.bind(sorted(known), 'Array(String)')}",
        f"match(process_guid, {q.bind('^' + GUID_RE.pattern + '$', 'String')})",
        _NOT_EXEC_SQL,
    ]
    per = SIBLINGS_PER_PARENT
    # One row per (ancestor, child) in the window: its start, its newest image (the last exec of the guid) and, by a
    # window over the groups, how many children that ancestor started in all (what the per-ancestor cap leaves out).
    sql = (
        "SELECT parent_guid, process_guid, min(observed_at) AS started, count() AS execs, "  # noqa: S608
        "argMax(pid, observed_at) AS pid, argMax(ppid, observed_at) AS ppid, argMax(uid, observed_at) AS uid, "
        "argMax(path, observed_at) AS path, argMax(cmdline, observed_at) AS cmdline, "
        "argMax(username, observed_at) AS username, argMax(groupname, observed_at) AS groupname, "
        "argMax(user_sid, observed_at) AS user_sid, argMax(integrity, observed_at) AS integrity, "
        "argMaxIf(sha256, observed_at, sha256 != '') AS sha256, "
        "argMax(toString(event_id), observed_at) AS eid, count() OVER (PARTITION BY parent_guid) AS children "
        f"FROM {clickhouse_db()}.ev_process FINAL WHERE {' AND '.join(q.where)} "
        f"GROUP BY parent_guid, process_guid ORDER BY parent_guid, started, process_guid "
        f"LIMIT {per} BY parent_guid LIMIT {per * len(parents)}"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    by_parent: dict[str, list[dict[str, Any]]] = {}
    totals: dict[str, int] = {}
    for r in result.result_rows:
        values = dict(zip(result.column_names, r, strict=True))
        by_parent.setdefault(str(values["parent_guid"]), []).append(values)
        totals[str(values["parent_guid"])] = int(values["children"])
    out: list[Node] = []
    taken = set(known)
    cap = max(0, min(SIBLINGS_MAX, room))
    for parent in parents:
        parent.children_total = totals.get(parent.guid, 0) + 1
        for values in by_parent.get(parent.guid, []):
            guid = str(values["process_guid"])
            if len(out) >= cap or guid in taken:
                continue
            uid = str(values["uid"])
            out.append(
                Node(
                    guid=guid,
                    parent_guid=parent.guid,
                    relation="sibling",
                    level=parent.level + 1,
                    source="telemetry",
                    pid=int(values["pid"]),
                    ppid=int(values["ppid"]),
                    path=str(values["path"]),
                    cmdline=str(values["cmdline"]),
                    uid="" if uid == "4294967295" else uid,
                    start=_utc(values["started"]),
                    event_id=str(values["eid"]),
                    execs=int(values["execs"]),
                    **_exec_identity(values),
                )
            )
            taken.add(guid)
    omitted = sum(totals.values()) - len(out)
    if out:
        _count_children(tenant_id, device_id, out, start, end)
    return out, max(0, omitted)


def _count_children(tenant_id: str, device_id: str, nodes: list[Node], start: datetime, end: datetime) -> None:
    """``children_total`` of each node: the distinct processes it started in the window (one aggregated query)."""
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(start, 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
        f"parent_guid IN {q.bind([n.guid for n in nodes], 'Array(String)')}",
        "process_guid != ''",
        _NOT_EXEC_SQL,
    ]
    sql = (
        "SELECT parent_guid, uniqExact(process_guid) "  # noqa: S608
        f"FROM {clickhouse_db()}.ev_process WHERE {' AND '.join(q.where)} GROUP BY parent_guid LIMIT {len(nodes)}"
    )
    found = {str(g): int(c) for g, c in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows}
    for n in nodes:
        n.children_total = found.get(n.guid, 0)


def _has_children(tenant_id: str, device_id: str, parents: list[str], start: datetime, end: datetime) -> bool:
    for chunk in _chunks(parents, _IN_CHUNK):
        found = search.search_events(
            tenant_id,
            start=start,
            end=end,
            feed="process_events",
            device_id=device_id,
            filters=[Filter("parent_guid", "in", chunk)],
            limit=1,
            skip_indexes=True,
        )
        if found["items"]:
            return True
    return False


def _lives(tenant_id: str, device_id: str, nodes: list[Node], start: datetime, end: datetime) -> None:
    """Each process's life on the host, for the pid + window ties: from its start to the first later process of its
    pid (``pid_reused``), its own exit (``exit``, Windows) or the story's end (``window``).

    The rows are read from the oldest node's start (at most ``LIFE_LOOKBACK`` before the window), not from the window:
    a process that started before it may have ended before it, and its pid may belong to another process by then (its
    life then ends before the window and nothing in the window is tied to it). One row per (pid, process, exit or not)
    with its first moment: a process's thousands of image loads are one row, so the row limit bounds processes, not
    events."""
    pids = sorted({n.pid for n in nodes if n.pid > 0})
    for n in nodes:
        n.end = end
    if not pids:
        return
    oldest = min([n.start for n in nodes if n.start is not None and n.pid > 0] + [start])
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(max(oldest, start - LIFE_LOOKBACK), 'DateTime')}",
        f"observed_at < {q.bind(end, 'DateTime')}",
        f"pid IN {q.bind(pids, 'Array(UInt32)')}",
    ]
    sql = (
        "SELECT pid, process_guid, action = 'exit' AS exited, min(observed_at) AS first_at "  # noqa: S608
        f"FROM {clickhouse_db()}.ev_process FINAL WHERE {' AND '.join(q.where)} "
        f"GROUP BY pid, process_guid, exited ORDER BY first_at, process_guid LIMIT {_LIFE_ROWS}"
    )
    rows = clickhouse.tenant_query(tenant_id, sql, q.params).result_rows
    by_pid: dict[int, list[tuple[datetime, str, bool]]] = {}
    for pid, guid, exited, first_at in rows:
        by_pid.setdefault(int(pid), []).append((_utc(first_at), str(guid), bool(exited)))
    for n in nodes:
        begin = n.start or start
        for at, guid, exited in by_pid.get(n.pid, []):
            if at < begin:
                continue
            if guid == n.guid and exited:
                n.end, n.end_reason = min(at + timedelta(seconds=1), end), "exit"
                break
            if guid != n.guid and at > begin:
                n.end, n.end_reason = min(at, end), "pid_reused"
                break


# ------------------------------------------------------------------------------ what each process did


def _bucket(items: list[dict[str, Any]], total: int) -> dict[str, Any]:
    return {"items": items, "total": max(total, len(items)), "truncated": total > len(items)}


def _pid_window_rows(
    tenant_id: str,
    device_id: str,
    table: str,
    columns: tuple[str, ...],
    windows: list[tuple[int, int, int]],
    per_node: int,
    lo: datetime,
    hi: datetime,
    extra: str = "",
) -> tuple[dict[int, list[dict[str, Any]]], dict[int, int]]:
    """Rows of ``table`` whose pid and time fall in one of ``windows`` ([pid, start, end) in Unix seconds), at most
    ``per_node`` per window (oldest first), and the count per window. Keys are the 1-based window index."""
    if not windows:
        return {}, {}
    q = Query(tenant_id)
    pids = q.bind([w[0] for w in windows], "Array(UInt32)")
    starts = q.bind([w[1] for w in windows], "Array(UInt32)")
    ends = q.bind([w[2] for w in windows], "Array(UInt32)")
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(lo, 'DateTime')}",
        f"observed_at < {q.bind(hi, 'DateTime')}",
        f"has({pids}, pid)",
    ]
    if extra:
        q.where.append(extra)
    node_ix = (
        f"arrayFirstIndex(i -> {pids}[i] = pid AND {starts}[i] <= toUInt32(observed_at) "
        f"AND toUInt32(observed_at) < {ends}[i], arrayEnumerate({pids}))"
    )
    where = " AND ".join(q.where)
    db = clickhouse_db()
    cols = ", ".join(dict.fromkeys(("exe", *columns)))
    sql = (
        f"SELECT * FROM (SELECT {node_ix} AS node_ix, observed_at, toString(event_id) AS eid, {cols} "  # noqa: S608
        f"FROM {db}.{table} FINAL WHERE {where}) WHERE node_ix > 0 "
        f"ORDER BY node_ix, observed_at, eid LIMIT {int(per_node)} BY node_ix LIMIT {int(per_node) * len(windows)}"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    rows: dict[int, list[dict[str, Any]]] = {}
    for r in result.result_rows:
        values = dict(zip(result.column_names, r, strict=True))
        rows.setdefault(int(values.pop("node_ix")), []).append(values)
    count_sql = (
        f"SELECT node_ix, count() FROM (SELECT {node_ix} AS node_ix FROM {db}.{table} FINAL "  # noqa: S608
        f"WHERE {where}) WHERE node_ix > 0 GROUP BY node_ix LIMIT {len(windows)}"
    )
    totals = {int(i): int(c) for i, c in clickhouse.tenant_query(tenant_id, count_sql, q.params).result_rows}
    return rows, totals


def _guid_rows(
    tenant_id: str,
    device_id: str,
    table: str,
    columns: tuple[str, ...],
    guids: list[str],
    per_node: int,
    lo: datetime,
    hi: datetime,
    extra: str = "",
    by_detection: bool = False,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Rows of ``table`` naming one of ``guids`` (``process_guid``), at most ``per_node`` per guid (oldest first), and
    the count per guid. ``by_detection``: one row per ``detection_id`` (an observation re-sent is one observation)."""
    if not guids:
        return {}, {}
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(lo, 'DateTime')}",
        f"observed_at < {q.bind(hi, 'DateTime')}",
        f"process_guid IN {q.bind(guids, 'Array(String)')}",
    ]
    if extra:
        q.where.append(extra)
    where = " AND ".join(q.where)
    db = clickhouse_db()
    cols = ", ".join(c for c in columns if c != "process_guid")
    inner = (
        f"SELECT process_guid, observed_at, toString(event_id) AS eid, {cols} "  # noqa: S608 - fixed identifiers
        f"FROM {db}.{table} FINAL WHERE {where}"
    )
    count_expr = "count()"
    if by_detection:
        inner += (
            " ORDER BY observed_at DESC, eid DESC LIMIT 1 BY process_guid, if(detection_id != '', detection_id, eid)"
        )
        count_expr = f"uniqExact({_OBS_DEDUP})"
    sql = (
        f"SELECT * FROM ({inner}) ORDER BY process_guid, observed_at, eid "  # noqa: S608
        f"LIMIT {int(per_node)} BY process_guid LIMIT {int(per_node) * len(guids)}"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    rows: dict[str, list[dict[str, Any]]] = {}
    for r in result.result_rows:
        values = dict(zip(result.column_names, r, strict=True))
        rows.setdefault(str(values["process_guid"]), []).append(values)
    count_sql = (
        f"SELECT process_guid, {count_expr} FROM {db}.{table} FINAL WHERE {where} "  # noqa: S608
        f"GROUP BY process_guid LIMIT {len(guids)}"
    )
    totals = {str(g): int(c) for g, c in clickhouse.tenant_query(tenant_id, count_sql, q.params).result_rows}
    return rows, totals


def _text(value: Any, limit: int = 1024) -> str:
    return str(value if value is not None else "")[:limit]


# A path or a command line is shown in full: the gateway already bounds a column (``feeds.MAX_VALUE_BYTES``) and the
# agent cuts a command line at 1,024 characters with its own "…". The 1 KiB default cut them again, silently.
_FULL_TEXT = 64 * 1024


def _pid_item(values: dict[str, Any], columns: tuple[str, ...], node: Node, link: str) -> dict[str, Any]:
    exe = _text(values.get("exe"), _FULL_TEXT)
    item: dict[str, Any] = {
        "event_id": str(values["eid"]),
        "observed_at": iso(_utc(values["observed_at"])),
        "link": link,
        "exe": exe,
        "exe_match": bool(exe) and bool(node.path) and exe == node.path,
    }
    for c in columns:
        v = values.get(c)
        item[c] = int(v) if isinstance(v, int) else _text(v)
    return item


def _detection_item(values: dict[str, Any], link: str) -> dict[str, Any]:
    mitre = values.get("mitre")
    return {
        "event_id": str(values["eid"]),
        "observed_at": iso(_utc(values["observed_at"])),
        "link": link,
        "external_id": _text(values.get("alert_id"), 160),
        "name": _text(values.get("name"), 300),
        "severity": _text(values.get("severity"), 16).lower(),
        "policy_id": _text(values.get("policy_id"), 160),
        "rule_id": _text(values.get("rule_id"), 160),
        "threat_source": _text(values.get("threat_source"), 32),
        "mitre": [str(m) for m in mitre][:16] if isinstance(mitre, list | tuple) else [],
        "sha256": _sha(values.get("sha256")),
        "exe": _text(values.get("exe"), _FULL_TEXT),
        "cmdline": _text(values.get("cmdline"), _FULL_TEXT),
        # Filled from the console alert (summary.behavior of an L2/W2): the other detections carry none.
        "confidence": "",
        "alert_id": None,
        "alert_status": None,
        # The detection that opened the story (``_reserve_trigger``).
        "trigger": False,
        "outside_window": False,
    }


def _observation_item(values: dict[str, Any]) -> dict[str, Any]:
    view = behavior.observation_view({k: _text(values.get(k), 16 * 1024) for k in _OBSERVATION_COLUMNS})
    return {
        "event_id": str(values["eid"]),
        "observed_at": iso(_utc(values["observed_at"])),
        "link": "guid",
        "sha256": _sha(values.get("sha256")),
        **view,
    }


def _sha(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if len(text) == SHA256_LEN and all(c in "0123456789abcdef" for c in text) else ""


def _item_order(item: dict[str, Any]) -> tuple[str, str]:
    return (item["observed_at"] or "", item["event_id"])


def _activity(
    tenant_id: str,
    device_id: str,
    nodes: list[Node],
    limits: Limits,
    lo: datetime,
    hi: datetime,
    seen: dict[str, tuple[int, int]] | None = None,
) -> bool:
    """Fills every node's files, network, dns, detections and observations. Returns whether any list was cut.
    ``seen``: per story key, the (rows, rows naming their process) the window holds for the device (``coverage``); it
    only saves queries that cannot return anything."""
    per = limits.items
    seen = seen or {}
    windows: list[tuple[int, int, int]] = []
    owners: list[Node] = []
    for n in nodes:
        begin = max(n.start or lo, lo)
        finish = min(n.end or hi, hi)
        if n.pid > 0 and begin < finish:
            windows.append((n.pid, int(begin.timestamp()), int(finish.timestamp())))
            owners.append(n)
    cut = False
    # The nodes the walk up made without a guid of their own (lineage:, pid:, inferred:) have no rows naming them.
    by_guid = {n.guid: n for n in nodes if GUID_RE.fullmatch(n.guid)}
    guids = list(by_guid)
    for key, table, columns in PID_FEEDS:
        total_rows, named_rows = seen.get(key, (-1, -1))  # unknown: ask both ways
        for n in nodes:
            n.items[key] = _bucket([], 0)
        # Rows that name their process (an agent that sends the guid on this feed): observed, never inferred.
        if named_rows != 0:
            named, named_totals = _guid_rows(tenant_id, device_id, table, ("exe", *columns), guids, per, lo, hi)
            for guid, node in by_guid.items():
                items = [_pid_item(v, columns, node, "guid") for v in named.get(guid, [])]
                node.items[key] = _bucket(items, named_totals.get(guid, len(items)))
        # The rows without a guid are tied by pid inside the process's life, and say so. A row WITH a guid is never
        # tied this way, even to a process the story does not show.
        if total_rows < 0 or named_rows < total_rows:
            rows, totals = _pid_window_rows(
                tenant_id, device_id, table, columns, windows, per, lo, hi, extra="process_guid = ''"
            )
            for ix, owner in enumerate(owners, start=1):
                weak = [_pid_item(v, columns, owner, "pid_window") for v in rows.get(ix, [])]
                if weak:
                    bucket = owner.items[key]
                    merged = sorted(bucket["items"] + weak, key=_item_order)[:per]
                    owner.items[key] = _bucket(merged, bucket["total"] + totals.get(ix, len(weak)))
        cut = cut or any(n.items[key]["truncated"] for n in nodes)
    det_rows, det_totals = _guid_rows(tenant_id, device_id, "ev_detection", _DETECTION_COLUMNS, guids, per, lo, hi)
    # Older agents' detections carry no guid: tied by pid + life window, like the files (weak).
    weak_rows, weak_totals = _pid_window_rows(
        tenant_id, device_id, "ev_detection", _DETECTION_COLUMNS, windows, per, lo, hi, extra="process_guid = ''"
    )
    obs_rows, obs_totals = _guid_rows(
        tenant_id,
        device_id,
        "ev_av",
        _OBSERVATION_COLUMNS,
        guids,
        per,
        lo,
        hi,
        extra=f"kind = '{behavior.OBSERVATION_KIND}'",
        by_detection=True,
    )
    for n in nodes:
        n.items["detections"] = _bucket([], 0)
        n.items["observations"] = _bucket([], 0)
    for guid, node in by_guid.items():
        det = [_detection_item(v, "guid") for v in det_rows.get(guid, [])]
        node.items["detections"] = _bucket(det, det_totals.get(guid, len(det)))
        obs = [_observation_item(v) for v in obs_rows.get(guid, [])]
        node.items["observations"] = _bucket(obs, obs_totals.get(guid, len(obs)))
    for ix, owner in enumerate(owners, start=1):
        weak = [_detection_item(v, "pid_window") for v in weak_rows.get(ix, [])]
        if weak:
            bucket = owner.items["detections"]
            merged = sorted(bucket["items"] + weak, key=_item_order)[:per]
            total = bucket["total"] + weak_totals.get(ix, len(weak))
            owner.items["detections"] = _bucket(merged, total)
    for n in nodes:
        cut = cut or n.items["detections"]["truncated"] or n.items["observations"]["truncated"]
    return cut


# ------------------------------------------------------------------------------ what the window could see


def coverage(tenant_id: str, device_id: str, lo: datetime, hi: datetime, now: datetime | None = None) -> dict[str, Any]:
    """Per source of the story, the rows the data lake holds for the device in the window, how many of them name
    their process (``identified``) and whether the window reaches back past the source's retention. One query (a UNION
    ALL of counts), bounded by the window."""
    now = now or utc_now()
    q = Query(tenant_id)
    device = q.bind(device_id, "String")
    start, end = q.bind(lo, "DateTime"), q.bind(hi, "DateTime")
    tenant = " AND ".join(q.where)
    db = clickhouse_db()
    parts = [
        f"SELECT '{key}' AS source, count() AS n, countIf(process_guid != '') AS named, "  # noqa: S608
        "min(observed_at) AS first_at, max(observed_at) AS last_at "
        f"FROM {db}.{table} WHERE {tenant} AND device_id = {device} AND observed_at >= {start} AND observed_at < {end}"
        for key, table, _ in COVERAGE_SOURCES
    ]
    rows = clickhouse.tenant_query(tenant_id, " UNION ALL ".join(parts) + f" LIMIT {len(parts)}", q.params).result_rows
    found = {str(key): (int(n), int(named), _utc(first), _utc(last)) for key, n, named, first, last in rows}
    sources = []
    for key, _, days in COVERAGE_SOURCES:
        n, named, first, last = found.get(key, (0, 0, None, None))
        horizon = now - timedelta(days=days)
        sources.append(
            {
                "source": key,
                "rows": n,
                # rows that name their process by its guid; the others are tied to one by pid and time
                "identified": named,
                "first": iso(first) if n else None,
                "last": iso(last) if n else None,
                "retention_days": days,
                # all of the window is gone, part of it is, or none
                "expired": "all" if hi <= horizon else "part" if lo < horizon else None,
            }
        )
    return {"sources": sources, "agent": None, "losses": None}


# ------------------------------------------------------------------------------ the detection that opened the story


def _is_trigger(item: dict[str, Any], focus: Focus) -> bool:
    return bool(focus.event_id and item["event_id"] == focus.event_id) or bool(
        focus.external_id and item["external_id"] == focus.external_id
    )


def _trigger_row(tenant_id: str, device_id: str, focus: Focus) -> dict[str, Any] | None:
    """The ``ev_detection`` row of the alert's event, wherever the story window is."""
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(focus.at - _TRIGGER_SLACK, 'DateTime')}",
        f"observed_at < {q.bind(focus.at + _TRIGGER_SLACK, 'DateTime')}",
        f"(toString(event_id) = {q.bind(focus.event_id, 'String')} "
        f"OR (alert_id != '' AND alert_id = {q.bind(focus.external_id, 'String')}))",
    ]
    cols = ", ".join(_DETECTION_COLUMNS)
    sql = (
        f"SELECT process_guid, observed_at, toString(event_id) AS eid, {cols} "  # noqa: S608 - fixed identifiers
        f"FROM {clickhouse_db()}.ev_detection FINAL WHERE {' AND '.join(q.where)} "
        f"ORDER BY toString(event_id) = {q.bind(focus.event_id, 'String')} DESC, observed_at DESC LIMIT 1"
    )
    result = clickhouse.tenant_query(tenant_id, sql, q.params)
    if not result.result_rows:
        return None
    return dict(zip(result.column_names, result.result_rows[0], strict=True))


def _reserve_trigger(
    tenant_id: str, device_id: str, nodes: list[Node], focus: Focus, per: int, lo: datetime, hi: datetime
) -> dict[str, Any]:
    """Makes sure the detection that opened the story is in it (see the module docstring) and says where it is and
    where it came from. A place is made for it in its process's list when the item limit or the window left it out;
    the list keeps its size (the newest other detection gives way) and its order."""
    answer: dict[str, Any] = {
        "event_id": focus.event_id,
        "observed_at": iso(focus.at),
        "node": None,
        "source": None,
        "in_window": lo <= focus.at < hi,
        "reason": None,
    }
    for n in nodes:
        for item in n.items["detections"]["items"]:
            if _is_trigger(item, focus):
                item["trigger"] = True
                answer.update(node=n.guid, source="telemetry", observed_at=item["observed_at"])
                return answer
    by_guid = {n.guid: n for n in nodes if n.guid}
    row = _trigger_row(tenant_id, device_id, focus)
    if row is not None:
        guid = str(row.get("process_guid") or "")
        owner = by_guid.get(guid) or by_guid.get(focus.guid)
        item = _detection_item(row, "guid" if guid and owner is not None and guid == owner.guid else "alert")
        answer.update(source="telemetry", observed_at=item["observed_at"])
        at = _utc(row["observed_at"])
        answer["in_window"] = lo <= at < hi
    else:
        # The telemetry no longer has the row (retention) or does not have it yet (ingestion behind): the console
        # alert is what remains of it.
        owner = by_guid.get(focus.guid)
        item = {
            **_detection_item({"eid": focus.event_id, "observed_at": focus.at}, "alert"),
            "external_id": focus.external_id,
            "name": focus.title[:300],
            "severity": focus.severity.lower(),
            "policy_id": focus.policy_id,
            "mitre": list(focus.mitre)[:16],
            "sha256": _sha(focus.sha256),
        }
        answer.update(source="alert", reason="not_in_telemetry")
    if owner is None:
        # The detection's process is not one of this story's (a story opened on another process of the alert).
        answer["reason"] = answer["reason"] or "process_not_in_story"
        return answer
    item["trigger"], item["outside_window"] = True, not answer["in_window"]
    bucket = owner.items["detections"]
    others = bucket["items"][: per - 1] if len(bucket["items"]) >= per else bucket["items"]
    merged = sorted([*others, item], key=lambda d: (d["observed_at"] or "", d["event_id"]))
    # In the window it was already counted (the limit cut it); outside it, it is one more than the window's count.
    owner.items["detections"] = _bucket(merged, bucket["total"] + (0 if answer["in_window"] else 1))
    answer["node"] = owner.guid
    return answer


# ------------------------------------------------------------------------------ prevalence


def _prevalence(tenant_id: str, nodes: list[Node], start: datetime, end: datetime) -> None:
    """Distinct hosts and occurrences of each node's hash, image path and command line in the whole tenant."""
    shas: dict[int, str] = {}
    for n in nodes:
        # A detection's or observation's digest is read at the event; the exec's comes from the agent's cache.
        for kind in ("detections", "observations"):
            found = next((i["sha256"] for i in n.items.get(kind, {}).get("items", []) if i.get("sha256")), "")
            if found:
                shas[id(n)] = found
                break
        else:
            if n.sha256:
                shas[id(n)] = n.sha256
    sha_values = sorted(set(shas.values()))
    paths = sorted({n.path[:1024] for n in nodes if n.path})
    # whole (up to the column bound): a cut value never matched the stored command line in the prevalence query
    cmdlines = sorted({n.cmdline[:_FULL_TEXT] for n in nodes if n.cmdline})
    ioc: dict[tuple[str, str], tuple[int, int]] = {}
    if sha_values or paths:
        q = Query(tenant_id)
        q.where += [
            f"observed_at >= {q.bind(start, 'DateTime')}",
            f"observed_at < {q.bind(end, 'DateTime')}",
            f"((kind = 'sha256' AND value IN {q.bind(sha_values or [''], 'Array(String)')}) OR "
            f"(kind = 'path' AND feed = 'process_events' AND value IN {q.bind(paths or [''], 'Array(String)')}))",
        ]
        sql = (
            "SELECT kind, value, uniqExact(device_id), uniqExact(event_id) "  # noqa: S608
            f"FROM {clickhouse_db()}.ioc WHERE {' AND '.join(q.where)} GROUP BY kind, value "
            f"LIMIT {len(sha_values) + len(paths)}"
        )
        for kind, value, hosts, hits in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows:
            ioc[(str(kind), str(value))] = (int(hosts), int(hits))
    by_cmdline: dict[str, tuple[int, int]] = {}
    if cmdlines:
        q = Query(tenant_id)
        q.where += [
            f"observed_at >= {q.bind(start, 'DateTime')}",
            f"observed_at < {q.bind(end, 'DateTime')}",
            f"cmdline IN {q.bind(cmdlines, 'Array(String)')}",
            "action NOT IN ('exit', 'image_load', 'image_unload')",
        ]
        sql = (
            "SELECT cmdline, uniqExact(device_id), uniqExact(event_id) "  # noqa: S608
            f"FROM {clickhouse_db()}.ev_process WHERE {' AND '.join(q.where)} GROUP BY cmdline LIMIT {len(cmdlines)}"
        )
        for cmdline, hosts, hits in clickhouse.tenant_query(tenant_id, sql, q.params).result_rows:
            by_cmdline[str(cmdline)] = (int(hosts), int(hits))

    def entry(value: str, counts: tuple[int, int] | None) -> dict[str, Any] | None:
        if not value:
            return None
        hosts, hits = counts or (0, 0)
        return {"value": value, "hosts": hosts, "occurrences": hits}

    for n in nodes:
        sha = shas.get(id(n), "")
        n.prevalence = {
            "sha256": entry(sha, ioc.get(("sha256", sha))),
            "path": entry(n.path[:1024], ioc.get(("path", n.path[:1024]))),
            "cmdline": entry(n.cmdline[:_FULL_TEXT], by_cmdline.get(n.cmdline[:_FULL_TEXT])),
        }


# ------------------------------------------------------------------------------ the story


def _view(n: Node) -> dict[str, Any]:
    return {
        "guid": n.guid,
        "parent_guid": n.parent_guid,
        "relation": n.relation,
        "level": n.level,
        "source": n.source,
        "link_to_parent": n.link or ("guid" if n.parent_guid else None),
        "pid": n.pid,
        "ppid": n.ppid,
        "path": n.path,
        "cmdline": n.cmdline,
        "uid": n.uid,
        "user": n.user,
        "groupname": n.groupname,
        "user_sid": n.user_sid,
        "integrity": n.integrity,
        "sha256": n.sha256,
        "start": iso(n.start),
        "end": iso(n.end),
        "end_reason": n.end_reason,
        "event_id": n.event_id,
        "execs": n.execs,
        "children_total": n.children_total,
        **n.items,
        "prevalence": n.prevalence,
    }


TREE_REASONS = ("no_other_processes", "process_telemetry_off", "guid_missing", "root_from_lineage", "limits")


def _has_process_rows(tenant_id: str, device_id: str, now: datetime) -> bool:
    """Whether the data lake holds any process row of the device within that source's retention (one row read)."""
    days = next(d for key, _, d in COVERAGE_SOURCES if key == "process")
    q = Query(tenant_id)
    q.where += [
        f"device_id = {q.bind(device_id, 'String')}",
        f"observed_at >= {q.bind(now - timedelta(days=days), 'DateTime')}",
    ]
    sql = f"SELECT 1 FROM {clickhouse_db()}.ev_process WHERE {' AND '.join(q.where)} LIMIT 1"  # noqa: S608
    return bool(clickhouse.tenant_query(tenant_id, sql, q.params).result_rows)


def tree_view(
    nodes: list[Node],
    root: Node | None,
    trigger_node: str | None,
    process_rows: tuple[int, int],
    any_process_row: Callable[[], bool],
    cut: bool = False,
) -> dict[str, Any]:
    """Whether the story holds processes off the chain to the detection (the ancestors, the process and, when the
    detection hangs on a descendant, the way down to it) and, when it holds none, why. Read from what the story found
    and from the process source of ``coverage`` (``process_rows``: rows of the device in the window, rows with a
    guid); ``any_process_row`` (asked only when the window has none) says whether the device sends process telemetry
    at all, and ``cut`` that the bounds left other processes out (``limits``: never "no other process")."""
    by_guid = {n.guid: n for n in nodes}
    chain = {n.guid for n in nodes if n.relation in ("root", "ancestor")}
    owner = by_guid.get(trigger_node or "")
    for _ in range(MAX_DEPTH + 1):
        if owner is None or owner.guid in chain or owner.relation != "descendant":
            break
        chain.add(owner.guid)
        owner = by_guid.get(owner.parent_guid)
    off_path = sum(1 for n in nodes if n.guid not in chain)
    reason = None
    if not off_path:
        rows, named = process_rows
        root_seen = root is not None and root.source == "telemetry"  # its exec is in the lake: the feed is on
        if cut:
            reason = "limits"
        elif rows == 0 and not root_seen and not any_process_row():
            reason = "process_telemetry_off"
        elif rows > 0 and named == 0:
            reason = "guid_missing"
        elif root is not None and root.source == "lineage":
            reason = "root_from_lineage"
        else:
            reason = "no_other_processes"
    return {"has_more_than_path": off_path > 0, "off_path": off_path, "reason": reason}


def build(
    tenant_id: str,
    device_id: str,
    guid: str,
    at: datetime,
    limits: Limits | None = None,
    *,
    starts: dict[str, int] | None = None,
    lineage: list[dict[str, Any]] | None = None,
    focus: Focus | None = None,
) -> dict[str, Any]:
    """The story of the process ``guid`` (newest exec before ``at``) on one device. ``starts`` (guid -> process start
    in Unix seconds) and ``lineage`` (nearest first, [0] = the process) come from the alert when there is one, and
    ``focus`` is that alert's detection: the window is centred on it and it is always in the answer."""
    if not GUID_RE.fullmatch(guid):
        raise ApiError(400, "invalid_request", "guid must be <boot>:<pid>:<start_ticks> or win:<pid>:<create_time>")
    limits = limits or Limits()
    starts = starts or {}
    lineage = [n for n in (lineage or []) if isinstance(n, dict)]
    at = _utc(at)
    found = search._exec_by_guid(tenant_id, device_id, guid, at, starts.get(guid))
    root: Node | None = None
    if found is not None:
        root = _node_from_exec(found, "root", 0)
    else:
        own = next((n for n in lineage if n.get("guid") == guid), None)
        if own is not None:
            ix = lineage.index(own)
            parent = lineage[ix + 1].get("guid", "") if ix + 1 < len(lineage) else ""
            root = _node_from_lineage(own, str(parent or ""), "root", 0)
            root.lineage_ix = ix
    started = root.start if root is not None and root.start else None
    if focus is not None:
        focus = replace(focus, at=_utc(focus.at))
        anchor, pivot = "alert", focus.at
    else:
        anchor, pivot = "process", started or at
    lo, hi = pivot - limits.window, pivot + limits.window
    prev_end = utc_now()
    prev_start = prev_end - timedelta(days=limits.prevalence_days)
    seen = coverage(tenant_id, device_id, lo, hi)
    counts = {str(s["source"]): (int(s["rows"]), int(s["identified"])) for s in seen["sources"]}
    answer: dict[str, Any] = {
        "root": guid,
        "found": root is not None,
        "window": {"from": iso(lo), "to": iso(hi), "anchor": anchor, "anchor_at": iso(pivot)},
        # The process started before the window: what it did before ``window.from`` is not in the story.
        "before_window": bool(started and started < lo),
        "trigger": None,
        "coverage": seen,
        "prevalence_window": {"from": iso(prev_start), "to": iso(prev_end)},
        "limits": asdict(limits),
        "truncated": {"ancestors": False, "nodes": False, "depth": False, "items": False, "siblings": False},
        "siblings": {"shown": 0, "omitted": 0, "per_parent": SIBLINGS_PER_PARENT, "max": SIBLINGS_MAX},
        "tree": None,
        "ancestry": {"complete": False, "stop": "process_not_found", "missing_pid": None, "links": {}},
        "nodes": [],
    }

    def any_process_row() -> bool:
        return _has_process_rows(tenant_id, device_id, prev_end)

    if root is None:
        answer["tree"] = tree_view([], None, None, counts.get("process", (0, 0)), any_process_row)
        if focus is not None:
            answer["trigger"] = {
                "event_id": focus.event_id,
                "observed_at": iso(focus.at),
                "node": None,
                "source": None,
                "in_window": True,
                "reason": "process_not_found",
            }
        return answer
    ancestors, more_up, ancestry = _ancestors(tenant_id, device_id, root, limits, starts, lineage, at)
    if len(ancestors) > limits.nodes - 1:  # the node count also bounds the ancestry (nearest kept)
        ancestors, more_up = ancestors[: limits.nodes - 1], True
        ancestry = {**ancestry, "complete": False, "stop": "limits"}
    answer["ancestry"] = ancestry
    budget = limits.nodes - 1 - len(ancestors)
    # What the process started, in the window (from its own start when that is inside it).
    children_from = max(root.start or lo, lo)
    descendants, cut_nodes, deeper, child_counts = _descendants(
        tenant_id, device_id, root, limits, budget, children_from, hi
    )
    for n in (root, *descendants):
        n.children_total = child_counts.get(n.guid)
    # What else the ancestors started in the window, with what is left of the node budget.
    known = {n.guid for n in (*ancestors, root, *descendants)}
    room = budget - len(descendants)
    # The host's root (init, wininit...) started everything on the host: its other children are not "what else this
    # chain did" and are left out (counted nowhere).
    windows = root.guid.startswith("win:")
    branches = [a for a in ancestors if not _is_root(a, windows)]
    siblings, omitted = _siblings(tenant_id, device_id, branches, known, room, lo, hi)
    nodes = [*reversed(ancestors), root, *descendants, *siblings]
    _lives(tenant_id, device_id, nodes, lo, hi)
    cut_items = _activity(tenant_id, device_id, nodes, limits, lo, hi, counts)
    if focus is not None:
        answer["trigger"] = _reserve_trigger(tenant_id, device_id, nodes, focus, limits.items, lo, hi)
    _prevalence(tenant_id, nodes, prev_start, prev_end)
    answer["truncated"] = {
        "ancestors": more_up,
        "nodes": cut_nodes,
        "depth": deeper,
        "items": cut_items,
        "siblings": omitted > 0,
    }
    answer["siblings"] = {**answer["siblings"], "shown": len(siblings), "omitted": omitted}
    trigger_node = (answer["trigger"] or {}).get("node")
    answer["tree"] = tree_view(
        nodes, root, trigger_node, counts.get("process", (0, 0)), any_process_row, omitted > 0 or cut_nodes or deeper
    )
    answer["nodes"] = [_view(n) for n in nodes]
    return answer
