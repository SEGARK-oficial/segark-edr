"""Inventário contínuo de ativos de IA na console (governança de IA, fase 2A).

Contrato do agente ``docs/contratos/controle-aplicativos.md`` §6.1. O pacote padrão do agente Linux agenda duas
consultas, e cada uma chega como um feed de pacote (``docs/AGENT_FEEDS.md`` §8) guardado em ``events``:

* ``inv_ai_asset_changes`` (``ai_asset_changes WHERE consumer = 'pack'``): as mudanças **já reconciliadas no
  agente**, uma linha por ``added``/``changed``/``removed``, com a impressão digital anterior. O agente só remove um
  ativo depois de duas varreduras completas da fonte dele: fonte truncada, ilegível ou com erro de formato nunca gera
  remoção. A plataforma não reinterpreta nada: dobra as linhas por ``(host, asset_id)`` e a última mudança diz o
  estado (:func:`assets`); a linha do tempo é a lista das mudanças (:func:`changes`).
* ``inv_ai_inventory_health`` (``ai_inventory_health WHERE complete = 0``, diferencial com ``removed``): as fontes
  incompletas aparecem (``added``) quando pioram e saem (``removed``) quando se recuperam; a primeira execução depois
  de reiniciar o agente reemite tudo (``snapshot``). Uma fonte está incompleta agora quando a última linha dela não é
  ``removed`` e não é anterior ao último ``snapshot`` do host (:func:`health`).

O estado das fontes vem junto de cada ativo (``source_incomplete``): a console mostra a fonte incompleta, nunca a
ausência como remoção. A janela é a retenção do data lake (90 dias): um ativo sem mudança há mais tempo sai desta
visão (a varredura completa no host, pelo LiveQuery, o mostra). Data lake fora do ar: ``available: false``.
"""

import hashlib
import re
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from openedr.http import ApiError
from openedr.models import Device
from openedr.timeutil import iso, utc_now

CHANGES_FEED = "inv_ai_asset_changes"
HEALTH_FEED = "inv_ai_inventory_health"
WINDOW_DAYS = 90
HEALTH_SCAN_MAX = 50_000
PAGE_MAX = 500
ASSET_TYPES = ("mcp_server", "instruction", "model")
CHANGES = ("added", "changed", "removed")
RISKS = ("high", "medium", "low", "none")
SOURCE_STATUSES = ("complete", "truncated", "unreadable", "parse_error")
_ASSET_COLUMNS = (
    "asset_type",
    "client",
    "name",
    "path",
    "scope",
    "uid",
    "user",
    "risk",
    "fingerprint",
    "previous_fingerprint",
    "first_seen",
    "last_seen",
    "source",
    "source_status",
    "scan_id",
    # fase 5 (contrato do agente cadeia-suprimentos-ia.md §2–§5): hash, garantia, sinais, análise, procedência e os
    # aspectos que mudaram; agentes anteriores não mandam ('' / vazio)
    "sha256",
    "identity",
    "signals",
    "analysis",
    "analyzer",
    "provenance",
    "changed_aspects",
)
_LIMITS = {
    "path": 1024,
    "name": 256,
    "scope": 1024,
    "source": 1100,
    "fingerprint": 128,
    "previous_fingerprint": 128,
    "provenance": 16384,
    "signals": 1024,
    "changed_aspects": 256,
}
IDENTITIES = ("verified", "pinned", "name_only", "unknown")
ANALYSES = ("complete", "truncated", "timeout", "unsupported", "unknown_format", "error")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _text(value: Any, key: str) -> str:
    text = value if isinstance(value, str) else ""
    return "" if _CONTROL.search(text) else text[: _LIMITS.get(key, 128)]


def _one_of(value: Any, allowed: tuple[str, ...]) -> str:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if text in allowed else ""


def _uint(value: Any) -> int | None:
    text = str(value or "").strip()
    return int(text) if text.isdigit() and len(text) <= 19 else None


def _asset(columns: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {k: _text(columns.get(k), k) for k in _ASSET_COLUMNS}
    out["asset_type"] = _one_of(columns.get("asset_type"), ASSET_TYPES) or out["asset_type"][:32]
    out["risk"] = _one_of(columns.get("risk"), RISKS)
    out["source_status"] = _one_of(columns.get("source_status"), SOURCE_STATUSES)
    for key in ("first_seen", "last_seen"):
        n = _uint(columns.get(key))
        out[key] = iso(datetime.fromtimestamp(n, tz=UTC)) if n is not None and n < 2**33 else None
    uid = _uint(columns.get("uid"))
    out["uid"] = uid
    sha = str(columns.get("sha256") or "").strip().lower()
    out["sha256"] = sha if _SHA256.match(sha) else None
    out["identity"] = _one_of(columns.get("identity"), IDENTITIES)
    out["analysis"] = _one_of(columns.get("analysis"), ANALYSES)
    out["analyzer"] = out["analyzer"][:64]
    out["signals"] = _tokens(out["signals"], 24)
    out["changed_aspects"] = _tokens(out["changed_aspects"], 8)
    from openedr.ai_supply_chain import clean_provenance

    out["provenance"] = clean_provenance(out["provenance"])
    return out


def _tokens(value: str, limit: int) -> list[str]:
    """Lista separada por vírgula de nomes curtos (razões, aspectos)."""
    return [t for t in (x.strip() for x in value.split(",")) if t and len(t) <= 64 and t.replace("_", "").isalnum()][
        :limit
    ]


def bom_ref(device_id: str, asset_id: str) -> str:
    """Referência estável e opaca do ativo na AI-BOM (o ``asset_id`` traz caminho com o home do usuário)."""
    return "asset-" + hashlib.sha256(f"{device_id}\x00{asset_id}".encode()).hexdigest()[:32]


def _lake(tenant_id: str, sql: str, params: dict[str, Any]) -> Any:
    from openedr import clickhouse

    return clickhouse.tenant_query(tenant_id, sql, params).result_rows


def _since(days: int) -> datetime:
    return utc_now() - timedelta(days=days)


def hostnames(db: Session, tenant_id: uuid.UUID, ids: set[str]) -> dict[str, str]:
    wanted = []
    for value in ids:
        try:
            wanted.append(uuid.UUID(value))
        except ValueError:
            continue
    if not wanted:
        return {}
    rows = db.execute(
        select(Device.id, Device.hostname).where(Device.tenant_id == tenant_id, Device.id.in_(wanted), Device.visible())
    )
    return {str(i): h for i, h in rows}


# ----------------------------------------------------------------------------- health


def health(tenant_id: str, device_id: str | None = None, devices: set[str] | None = None) -> list[dict[str, Any]]:
    """The incomplete sources now, per host (raises ApiError when the data lake fails); ``devices`` keeps a few."""
    from openedr.search import Query, clickhouse_db

    q = Query(tenant_id)
    q.where += [f"feed = '{HEALTH_FEED}'", f"observed_at >= {q.bind(_since(WINDOW_DAYS), 'DateTime')}"]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    if devices is not None:
        q.where.append(_in_devices(q, sorted(devices)))
    sql = (
        "SELECT device_id, observed_at, columns['_op'], columns['source'], columns['status'], columns['parent'] "  # noqa: S608
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} "
        f"ORDER BY device_id, observed_at LIMIT {HEALTH_SCAN_MAX}"
    )
    rows = _lake(tenant_id, sql, q.params)
    last_snapshot: dict[str, datetime] = {}
    for device, at, op, *_ in rows:
        if op == "snapshot":
            last_snapshot[device] = max(at, last_snapshot.get(device, at))
    state: dict[tuple[str, str], dict[str, Any]] = {}
    for device, at, op, source, status, parent in rows:
        source = _text(source, "source")
        if not source:
            continue
        key = (str(device), source)
        current = state.get(key)
        if op == "removed":
            state.pop(key, None)
            continue
        state[key] = {
            "device_id": str(device),
            "source": source,
            "status": _one_of(status, SOURCE_STATUSES[1:]) or "unreadable",
            "parent": _text(parent, "source"),
            "since": current["since"] if current else at,
            "last_reported": at,
        }
    out = []
    for (device, _source), item in state.items():
        snap = last_snapshot.get(device)
        if snap is not None and item["last_reported"] < snap:
            continue  # the agent re-emitted its full state after that row and this source was not in it
        out.append({**item, "since": iso(item["since"]), "last_reported": iso(item["last_reported"])})
    out.sort(key=lambda i: (i["device_id"], i["source"]))
    return out


# ----------------------------------------------------------------------------- assets

# The index of the current assets is folded in ClickHouse (one row per host and asset, its last change), so the
# filter, the order, the counts and the page run there: no ceiling on the number of assets, and Python only holds one
# page. Text is normalized as `_text` and `_one_of` do, or the list would order and find what it does not show.
_CTRL = r"[\\x00-\\x1f\\x7f-\\x{9f}]"
_LAST = "(observed_at, event_id)"
_INDEX_COLUMNS = ("change", "asset_type", "risk", "client", "name", "path", "user", "source")
SORTS = ("risk", "name", "host", "last_change")
DEFAULT_ORDER = {"risk": "desc", "last_change": "desc", "name": "asc", "host": "asc"}
# Device ids sent with a statement: chunks under ClickHouse's 128 KiB per parameter, and a ceiling under its 1 MiB per
# request. Only the smaller side of the filter is sent, so it takes twice as many hosts to reach it; past it the
# answer says ``truncated``.
DEVICES_CHUNK = 2_000
DEVICES_MAX = 10_000


def _in_devices(q: Any, ids: list[str]) -> str:
    """``device_id IN (ids)``, in chunks."""
    parts = [
        f"device_id IN {q.bind(ids[i : i + DEVICES_CHUNK], 'Array(String)')}" for i in range(0, len(ids), DEVICES_CHUNK)
    ]
    return f"({' OR '.join(parts)})" if parts else "0"


def _only_devices(q: Any, wanted: set[str], present: set[str]) -> tuple[str, bool]:
    """The condition that keeps ``wanted`` out of the devices ``present`` in the data, by its smaller side, and
    whether the ceiling cut it (never by showing a device that is not wanted)."""
    keep, drop = sorted(wanted & present), sorted(present - wanted)
    if not drop:
        return "1", False
    if len(drop) <= len(keep) and len(drop) <= DEVICES_MAX:
        return f"NOT {_in_devices(q, drop)}", False
    return _in_devices(q, keep[:DEVICES_MAX]), len(keep) > DEVICES_MAX


def _token(expr: str, allowed: tuple[str, ...]) -> str:
    values = ", ".join(f"'{a}'" for a in allowed)
    return f"if(lower(trim({expr})) IN ({values}), lower(trim({expr})), '')"


def _index_sql(q: Any, device_id: str | None) -> str:
    """One row per (host, asset) with its last change, the columns the list filters and orders by, and the event that
    has the rest. Re-delivered events are the same row, so the fold needs no FINAL."""
    from openedr.search import clickhouse_db

    where = [
        *q.where,
        f"feed = '{CHANGES_FEED}'",
        f"observed_at >= {q.bind(_since(WINDOW_DAYS), 'DateTime')}",
        "columns['asset_id'] != ''",
    ]
    if device_id:
        where.append(f"device_id = {q.bind(device_id, 'String')}")
    raw = {c: f"tupleElement(t, {i})" for i, c in enumerate(_INDEX_COLUMNS, start=1)}
    text = {
        c: f"if(match({raw[c]}, '{_CTRL}'), '', substringUTF8({raw[c]}, 1, {_LIMITS.get(c, 128)}))"
        for c in ("client", "name", "path", "user")
    }
    texts = ", ".join(f"{sql} AS {c}" for c, sql in text.items())
    picks = ", ".join(f"columns['{c}']" for c in _INDEX_COLUMNS)
    return (
        f"SELECT device_id, asset_id, ev, last_at, first_at, n, {_token(raw['change'], CHANGES)} AS change, "  # noqa: S608
        f"{_token(raw['asset_type'], ASSET_TYPES)} AS asset_type, {_token(raw['risk'], RISKS)} AS risk, "
        f"{raw['source']} AS source, {texts} FROM ("
        f"SELECT device_id, columns['asset_id'] AS asset_id, argMax(event_id, {_LAST}) AS ev, "
        f"argMax(tuple({picks}), {_LAST}) AS t, max(observed_at) AS last_at, min(observed_at) AS first_at, "
        f"uniqExact(event_id) AS n FROM {clickhouse_db()}.events WHERE {' AND '.join(where)} "
        "GROUP BY device_id, asset_id)"
    )


def _incomplete_sql(q: Any, device_id: str | None) -> str:
    """The incomplete sources now, as (device_id, source): the rule of :func:`health`, for ClickHouse to join."""
    from openedr.search import clickhouse_db

    where = [
        *q.where,
        f"feed = '{HEALTH_FEED}'",
        f"observed_at >= {q.bind(_since(WINDOW_DAYS), 'DateTime')}",
    ]
    if device_id:
        where.append(f"device_id = {q.bind(device_id, 'String')}")
    source = f"if(match(columns['source'], '{_CTRL}'), '', columns['source'])"
    return (
        "SELECT device_id, source FROM (SELECT device_id, source, op, at, "  # noqa: S608
        "max(snap) OVER (PARTITION BY device_id) AS last_snap FROM ("
        f"SELECT device_id, {source} AS source, argMax(columns['_op'], {_LAST}) AS op, max(observed_at) AS at, "
        "maxIf(observed_at, columns['_op'] = 'snapshot') AS snap "
        f"FROM {clickhouse_db()}.events WHERE {' AND '.join(where)} GROUP BY device_id, source)) "
        "WHERE source != '' AND op != 'removed' AND at >= last_snap"
    )


def incomplete_by_host(tenant_id: str, device_id: str | None = None) -> dict[str, int]:
    """How many sources are incomplete now, per host (the rows of :func:`health`)."""
    from openedr.search import Query

    q = Query(tenant_id)
    sql = f"SELECT device_id, count() FROM ({_incomplete_sql(q, device_id)}) GROUP BY device_id"  # noqa: S608
    return {str(d): int(n) for d, n in _lake(tenant_id, sql, q.params)}


def _details(tenant_id: str, page: list[tuple[Any, ...]]) -> dict[str, dict[str, Any]]:
    """Every column of the events a page shows, by event id."""
    from openedr.search import Query, clickhouse_db

    if not page:
        return {}
    q = Query(tenant_id)
    times = [r[3] for r in page]
    q.where += [
        f"feed = '{CHANGES_FEED}'",
        _in_devices(q, sorted({str(r[0]) for r in page})),
        f"observed_at >= {q.bind(min(times), 'DateTime')}",
        f"observed_at <= {q.bind(max(times), 'DateTime')}",
        f"toString(event_id) IN {q.bind(sorted({str(r[2]) for r in page}), 'Array(String)')}",
    ]
    cols = ", ".join(f"columns['{c}']" for c in _ASSET_COLUMNS)
    sql = (
        f"SELECT toString(event_id), {cols} FROM {clickhouse_db()}.events "  # noqa: S608
        f"WHERE {' AND '.join(q.where)} LIMIT 1 BY device_id, event_id"
    )
    return {
        str(ev): _asset(dict(zip(_ASSET_COLUMNS, (str(v) for v in values), strict=True)))
        for ev, *values in _lake(tenant_id, sql, q.params)
    }


def _host_page(hosts: list[tuple[str, int]], limit: int, offset: int) -> tuple[list[str], int]:
    """The hosts (already in order, each with its rows) that cover a page, and the offset inside the first one."""
    picked: list[str] = []
    seen, start = 0, 0
    for device, n in hosts:
        if seen + n <= offset:
            seen += n
            continue
        if seen >= offset + limit:
            break
        if not picked:
            start = offset - seen
        picked.append(device)
        seen += n
    return picked, start


def clients_by_host(tenant_id: str) -> list[dict[str, Any]]:
    """The current assets per host and client (``client`` is empty for what belongs to no client, such as a model on
    disk): how many, how many of high risk, whose, and since when. The very rows of :func:`assets`."""
    from openedr.search import Query

    q = Query(tenant_id)
    sql = (
        "SELECT device_id, client, count(), countIf(risk = 'high'), min(first_at), max(last_at), "  # noqa: S608
        f"groupUniqArrayIf(64)(user, user != '') FROM ({_index_sql(q, None)}) WHERE change != 'removed' "
        "GROUP BY device_id, client"
    )
    return [
        {
            "device_id": str(device),
            "client": str(client),
            "assets": int(n),
            "high": int(high),
            "first": first,
            "last": last,
            "users": [str(u) for u in users],
        }
        for device, client, n, high, first, last, users in _lake(tenant_id, sql, q.params)
    ]


def assets(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    device_id: str | None = None,
    asset_type: str | None = None,
    risk: str | None = None,
    client: str | None = None,
    q: str | None = None,
    removed: bool = False,
    limit: int = PAGE_MAX,
    offset: int = 0,
    sort: str = "last_change",
    order: str | None = None,
) -> dict[str, Any]:
    """The current AI assets (last change not ``removed``; ``removed=True`` lists the removed ones), each with its
    host and the health of its source now. ``counts`` uses the very predicates of the filters (the tiles open what
    they count): per type over the rows that pass the other filters. ``total`` and ``counts`` are of the whole
    filtered set, never of the page; ties are broken by (``device_id``, ``asset_id``)."""
    from openedr.search import Query

    tenant = str(tenant_id)
    limit, offset = max(1, min(limit, PAGE_MAX)), max(0, offset)
    order = order or DEFAULT_ORDER[sort]
    direction = "DESC" if order == "desc" else "ASC"
    needle = (q or "").strip().lower()

    def filters(qy: Any) -> list[str]:
        out = [f"change {'=' if removed else '!='} 'removed'"]
        if risk:
            out.append(f"risk = {qy.bind(risk, 'String')}")
        if client:
            out.append(f"client = {qy.bind(client, 'String')}")
        return out

    def matches(qy: Any) -> str:
        if not needle:
            return "1"
        n = qy.bind(needle, "String")
        return "(" + " OR ".join(f"position(lowerUTF8({c}), {n}) > 0" for c in ("name", "path", "client", "user")) + ")"

    # 1. the counts, per host and type: the search also looks at the hostname, which only Postgres knows
    qy = Query(tenant)
    sql = (
        "SELECT device_id, asset_type, count(), countIf(hit), countIf(risk = 'high'), countIf(risk = 'high' AND hit), "  # noqa: S608
        "countIf(bad), countIf(bad AND hit) FROM (SELECT device_id, asset_type, risk, "
        f"toUInt8({matches(qy)}) AS hit, (device_id, source) IN ({_incomplete_sql(qy, device_id)}) AS bad "
        f"FROM ({_index_sql(qy, device_id)}) WHERE {' AND '.join(filters(qy))}) GROUP BY device_id, asset_type"
    )
    groups = _lake(tenant, sql, qy.params)
    incomplete = incomplete_by_host(tenant, device_id)
    present = {str(g[0]) for g in groups}
    names = hostnames(db, tenant_id, present | set(incomplete))
    by_name = {d for d in present if needle and d in names and needle in names[d].lower()}
    by_type: Counter[str] = Counter()
    per_host: Counter[str] = Counter()
    high = bad = 0
    hosts: set[str] = set()
    for device, kind, n, n_hit, h, h_hit, b, b_hit in groups:
        device = str(device)
        if device not in names:
            continue  # deleted or hidden device
        if device not in by_name:
            n, h, b = n_hit, h_hit, b_hit
        if not n:
            continue
        hosts.add(device)
        by_type[kind] += int(n)
        high += int(h)
        bad += int(b)
        if not asset_type or kind == asset_type:
            per_host[device] += int(n)
    total = sum(per_host.values())

    # 2. the page
    truncated = False
    rows: list[Any] = []
    if offset < total:
        qy = Query(tenant)
        where = filters(qy)
        if asset_type:
            where.append(f"asset_type = {qy.bind(asset_type, 'String')}")
        start = offset
        if sort == "host":
            ranked = sorted(per_host.items(), key=lambda i: i[0])
            ranked.sort(key=lambda i: names[i[0]].lower(), reverse=order == "desc")
            picked, start = _host_page(ranked, limit, offset)
            where.append(_in_devices(qy, picked))
            ids, ranks = qy.bind(picked, "Array(String)"), qy.bind(list(range(len(picked))), "Array(UInt32)")
            by = f"transform(device_id, {ids}, {ranks}, toUInt32({len(picked)}))"
        else:
            only, truncated = _only_devices(qy, set(per_host), present)
            where.append(only)
            by = {
                "risk": "transform(risk, ['high', 'medium', 'low', 'none'], [4, 3, 2, 1], 0)",
                "name": "lowerUTF8(name)",
                "last_change": "last_at",
            }[sort] + f" {direction}"
        if needle:
            named, cut = _only_devices(qy, by_name, set(per_host))
            where.append(f"({matches(qy)} OR {named})")
            truncated = truncated or cut
        sql = (
            "SELECT device_id, asset_id, toString(ev), last_at, first_at, n, change "  # noqa: S608
            f"FROM ({_index_sql(qy, device_id)}) WHERE {' AND '.join(where)} "
            f"ORDER BY {by}, device_id, asset_id LIMIT {limit} OFFSET {start}"
        )
        rows = _lake(tenant, sql, qy.params)
    details = _details(tenant, rows)
    shown = {str(r[0]) for r in rows}
    sources = (
        {(h["device_id"], h["source"]): h for h in health(tenant, device_id, devices=shown & set(incomplete))}
        if shown & set(incomplete)
        else {}
    )
    items = []
    for device, asset_id, ev, last_at, first_at, n, change in rows:
        detail = details.get(str(ev))
        if detail is None:
            continue  # the retention dropped the event between the two reads
        device = str(device)
        source = sources.get((device, detail["source"]))
        clean_id = _text(asset_id, "path")[:512]
        items.append(
            {
                "device_id": device,
                "asset_id": clean_id,
                "change": change,
                "last_change_at": iso(last_at),
                "first_reported": iso(first_at),
                "changes": int(n),
                **detail,
                "bom_ref": bom_ref(device, clean_id),
                "hostname": names[device],
                "source_incomplete": {"status": source["status"], "since": source["since"]} if source else None,
            }
        )
    return {
        "available": True,
        "window_days": WINDOW_DAYS,
        "truncated": truncated,
        "total": total,
        "limit": limit,
        "offset": offset,
        "sort": sort,
        "order": order,
        "counts": {
            "all": sum(by_type.values()),
            "by_type": {t: by_type.get(t, 0) for t in ASSET_TYPES},
            "high_risk": high,
            "source_incomplete": bad,
            "hosts": len(hosts),
        },
        "items": items,
        "incomplete_sources": sum(n for d, n in incomplete.items() if d in names),
    }


# ----------------------------------------------------------------------------- changes


def _changes_where(
    qy: Any,
    days: int,
    device_id: str | None = None,
    change: str | None = None,
    asset_type: str | None = None,
    asset_id: str | None = None,
    risk: str | None = None,
) -> None:
    if not 1 <= days <= WINDOW_DAYS:
        raise ApiError(400, "invalid_request", f"days must be 1..{WINDOW_DAYS}")
    qy.where += [
        f"feed = '{CHANGES_FEED}'",
        f"observed_at >= {qy.bind(_since(days), 'DateTime')}",
        "columns['asset_id'] != ''",
    ]
    if device_id:
        qy.where.append(f"device_id = {qy.bind(device_id, 'String')}")
    if change:
        qy.where.append(f"columns['change'] = {qy.bind(change, 'String')}")
    if asset_type:
        qy.where.append(f"columns['asset_type'] = {qy.bind(asset_type, 'String')}")
    if asset_id:
        qy.where.append(f"columns['asset_id'] = {qy.bind(asset_id, 'String')}")
    if risk:
        qy.where.append(f"{_token("columns['risk']", RISKS)} = {qy.bind(risk, 'String')}")


def changes_summary(db: Session, tenant_id: uuid.UUID, days: int) -> dict[str, Any]:
    """The changes of the window per kind, high risk and day (UTC): the ``total`` of :func:`changes` for each filter."""
    from openedr.search import Query, clickhouse_db

    tenant = str(tenant_id)
    qy = Query(tenant)
    _changes_where(qy, days)
    risk = _token("columns['risk']", RISKS)
    sql = (
        f"SELECT device_id, toDate(observed_at, 'UTC'), columns['change'], uniqExact(event_id), "  # noqa: S608
        f"uniqExactIf(event_id, {risk} = 'high') FROM {clickhouse_db()}.events WHERE {' AND '.join(qy.where)} "
        "GROUP BY 1, 2, 3"
    )
    groups = _lake(tenant, sql, qy.params)
    names = hostnames(db, tenant_id, {str(g[0]) for g in groups})
    totals: Counter[str] = Counter()
    high = 0
    per_day: dict[str, Counter[str]] = {}
    for device, day, change, n, n_high in groups:
        if str(device) not in names:
            continue
        high += int(n_high)
        if change in CHANGES:
            totals[change] += int(n)
            per_day.setdefault(day.isoformat(), Counter())[change] += int(n)
    first, last = _since(days).date(), utc_now().date()
    series = []
    while first <= last:
        day = per_day.get(first.isoformat(), Counter())
        series.append({"day": first.isoformat(), **{c: day.get(c, 0) for c in CHANGES}})
        first += timedelta(days=1)
    return {**{c: totals.get(c, 0) for c in CHANGES}, "high_risk": high, "series": series}


def changes(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    days: int = 30,
    device_id: str | None = None,
    change: str | None = None,
    asset_type: str | None = None,
    asset_id: str | None = None,
    risk: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """The reconciled changes, newest first, with the previous fingerprint. Deleted hosts are left out, as in
    :func:`assets`."""
    from openedr.search import Query, clickhouse_db

    tenant = str(tenant_id)
    qy = Query(tenant)
    _changes_where(qy, days, device_id, change, asset_type, asset_id, risk)
    sql = (
        f"SELECT device_id, uniqExact(event_id) FROM {clickhouse_db()}.events WHERE {' AND '.join(qy.where)} GROUP BY 1"  # noqa: S608
    )
    per_host = {str(d): int(n) for d, n in _lake(tenant, sql, qy.params)}
    names = hostnames(db, tenant_id, set(per_host))
    total = sum(n for d, n in per_host.items() if d in names)
    rows: list[Any] = []
    truncated = False
    if offset < total:
        only, truncated = _only_devices(qy, set(names), set(per_host))
        qy.where.append(only)
        cols = ", ".join(f"columns['{c}']" for c in ("asset_id", "change", *_ASSET_COLUMNS))
        sql = (
            f"SELECT observed_at, toString(event_id), device_id, {cols} FROM {clickhouse_db()}.events FINAL "  # noqa: S608
            f"WHERE {' AND '.join(qy.where)} ORDER BY observed_at DESC, event_id "
            f"LIMIT {int(limit)} OFFSET {int(offset)}"
        )
        rows = _lake(tenant, sql, qy.params)
    items = []
    for observed_at, event_id, device, asset, chg, *values in rows:
        items.append(
            {
                "observed_at": iso(observed_at),
                "event_id": event_id,
                "device_id": str(device),
                "hostname": names.get(str(device)),
                "asset_id": _text(asset, "path")[:512],
                "change": _one_of(chg, CHANGES),
                "bom_ref": bom_ref(str(device), _text(asset, "path")[:512]),
                **_asset(dict(zip(_ASSET_COLUMNS, (str(v) for v in values), strict=True))),
            }
        )
    return {
        "available": True,
        "days": days,
        "total": total,
        "truncated": truncated,
        "limit": limit,
        "offset": offset,
        "items": items,
    }


# ----------------------------------------------------------------------------- AI instances (behaviour)


def instances(db: Session, tenant_id: uuid.UUID, days: int = 7, device_id: str | None = None) -> list[dict[str, Any]]:
    """The AI agent instances the behavioural engine saw doing something (``mark_origin`` detections with
    ``behavior_ai_instance``), one row per (host, instance): the starting point of a containment."""
    from openedr import behavior
    from openedr.search import Query, clickhouse_db

    if not 1 <= days <= WINDOW_DAYS:
        raise ApiError(400, "invalid_request", f"days must be 1..{WINDOW_DAYS}")
    tenant = str(tenant_id)
    q = Query(tenant)
    q.where += [
        f"kind = '{behavior.OBSERVATION_KIND}'",
        "behavior_ai_instance != ''",
        f"observed_at >= {q.bind(_since(days), 'DateTime')}",
    ]
    if device_id:
        q.where.append(f"device_id = {q.bind(device_id, 'String')}")
    sql = (
        "SELECT device_id, behavior_ai_instance, uniqExact(detection_id), groupUniqArray(16)(rule_id), "  # noqa: S608
        "argMax(detection_id, observed_at), argMax(rule_id, observed_at), argMax(rule_title, observed_at), "
        "argMax(severity, observed_at), argMax(path, observed_at), min(observed_at), max(observed_at) "
        f"FROM {clickhouse_db()}.ev_av FINAL WHERE {' AND '.join(q.where)} "
        "GROUP BY device_id, behavior_ai_instance ORDER BY max(observed_at) DESC LIMIT 500"
    )
    rows = _lake(tenant, sql, q.params)
    names = hostnames(db, tenant_id, {str(r[0]) for r in rows})
    out = []
    for device, inst, detections, rules, last_det, rule, title, severity, path, first, last in rows:
        instance = behavior.ai_instance(str(inst))
        if not instance or str(device) not in names:
            continue
        view = behavior.observation_view(
            {
                "detection_id": str(last_det),
                "rule_id": str(rule),
                "rule_title": str(title),
                "severity": str(severity),
                "path": str(path),
            }
        )
        out.append(
            {
                "device_id": str(device),
                "hostname": names[str(device)],
                "instance": instance,
                "pid": int(instance.split(":")[1]),
                "detections": int(detections),
                "rules": sorted(r for r in (str(x) for x in rules) if behavior.RULE_ID_RE.fullmatch(r)),
                "last_detection_id": view["detection_id"],
                "last_rule_id": view["rule_id"],
                "last_rule_title": view["rule_title"],
                "severity": view["severity"],
                "path": view["path"],
                "first_seen": iso(first),
                "last_seen": iso(last),
            }
        )
    return out
