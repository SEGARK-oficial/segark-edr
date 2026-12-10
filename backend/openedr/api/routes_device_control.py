"""Inventário de periféricos do controle de dispositivos (docs/features/politicas-de-controle.md §4).

* ``GET /api/device-control/devices``: os periféricos vistos na janela, agrupados por identidade.
* ``GET /api/device-control/events``: os eventos normalizados, mais recentes primeiro, com cursor.

Os dois feeds viram um só vocabulário: Windows ``ev_secpolicy`` (``module = 'device_control'``, ``action`` = evento,
colunas ``device_*``) e Linux ``ev_device_control`` (``event_type``, sem usuário, modo nem acesso). Só os eventos
conhecidos (:data:`EVENTS`) entram; um evento novo do agente fica de fora até ser mapeado aqui. A normalização
(VID/PID em minúsculas e 4 hexadecimais, a chave da identidade, o resultado agregado) roda em SQL, uma vez, e o
inventário, o filtro ``key`` e o filtro ``result`` usam as mesmas expressões.

Identidade (``key``): ``usb:<vid>:<pid>:<serial minúsculo>`` quando há VID (``bt:...`` com o mesmo formato quando o
instance id do Windows começa com ``BTH``: o VID de Bluetooth é o do fabricante e não pode colidir com um USB);
senão ``inst:<instance_id minúsculo>``. Evento sem VID nem instance_id não tem identidade: aparece nos eventos
(``key`` = ``inst:``), não no inventário.

Resultado (``result``), conferido com o código do agente:
* ``connected`` do Windows é chegada, não decisão: sai em TODA chegada, junto com o ``blocked``/``read_only`` do mesmo
  passe e com o mesmo ``time``. Ele conta em ``events`` e ``last_seen`` e aparece em ``/events`` com ``result`` ''
  (vazio), mas não entra em ``allowed`` nem em ``last_result``. No Linux ``connected`` só sai quando o dispositivo foi
  permitido sem exceção, então continua ``allowed``. Um dispositivo só com chegadas tem ``last_result`` ''.
* ``would_*`` em imposição que falhou não é auditoria: ``not_enforced`` (Windows: ``device_mode`` = enforce ou
  ``device_layer`` em failed/owned_full/protected_uplink/unsupported; Linux: ``reason`` não vazio). ``audit`` fica só
  para o modo auditoria de verdade.
* ``layer``/``reason`` vão nos eventos (Windows: ``device_layer``, sem ``reason``; Linux: ``layer`` e ``reason``).

Horário: no Linux o item do feed leva o horário do ENVIO (``observed_at``); o do evento está em ``event_ts``. Os
horários, a ordenação e o cursor usam ``at`` (``event_ts`` quando válido, senão ``observed_at``); a janela filtra a
coluna crua ``observed_at`` (a chave de ordenação da tabela).

Limitação: o desempate de ``journal_seq`` do Windows não existe aqui, a coluna não chega a ``ev_secpolicy`` (só em
``events.columns``). O ``last_result`` ignora ``connected``, então o desempate no mesmo segundo não é preciso.

Janela: ``days`` de 1 a 31, o teto de ``paging.MAX_RANGE`` que a busca usa (31 dias), não os 90 que o contrato
pedia: são consultas agregadas sobre a mesma tabela e o mesmo teto evita que esta rota seja o caminho para
contornar o limite da busca. Papel: analyst, como ``POST /api/search/events``; a primeira página de cada consulta é
auditada (``device_control.inventory`` / ``device_control.events``).
"""

import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from openedr import clickhouse, search
from openedr.api.paging import MAX_RANGE, decode_cursor, encode_cursor, parse_time
from openedr.api.routes_devices import tenant_device
from openedr.api.routes_search import _audit_query, _hostnames, _ts
from openedr.api.security import Principal, require_role
from openedr.db import get_db
from openedr.http import ApiError
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["device-control"])

MAX_DAYS = MAX_RANGE.days
# Evento do agente -> resultado agregado.
RESULT_OF = {
    "blocked": "blocked",
    "write_denied": "blocked",
    "read_only": "read_only",
    "would_block": "audit",
    "would_read_only": "audit",
    "connected": "allowed",  # só no Linux; no Windows vira '' (ver :func:`_result_sql`)
    "allowed_by_exception": "allowed",
    "access_requested": "requested",
}
EVENTS = tuple(RESULT_OF)
RESULTS = ("blocked", "read_only", "audit", "not_enforced", "allowed", "requested")
# Camadas do Windows em que o ``would_*`` é uma imposição que não aconteceu (events.rs, engine.rs).
WIN_NOT_ENFORCED_LAYERS = ("failed", "owned_full", "protected_uplink", "unsupported")
NO_IDENTITY = "inst:"


def _days(days: int) -> int:
    if days < 1:
        raise ApiError(400, "invalid_request", "days must be at least 1")
    if days > MAX_DAYS:
        raise ApiError(400, "range_too_wide", f"time range is limited to {MAX_DAYS} days")
    return days


def _hex4(column: str) -> str:
    """VID/PID: minúsculas, sem ``0x``, 4 hexadecimais; o que não for isso vira ''."""
    v = f"replaceRegexpOne(lowerUTF8(trimBoth({column})), '^0x', '')"
    return f"if(match({v}, '^[0-9a-f]{{1,4}}$'), leftPad({v}, 4, '0'), '')"


def _result_sql() -> str:
    cases = ", ".join(f"event = '{e}', '{r}'" for e, r in RESULT_OF.items())  # constantes do módulo, não entrada
    layers = ", ".join(f"'{x}'" for x in WIN_NOT_ENFORCED_LAYERS)
    win = f"platform = 'windows' AND (mode = 'enforce' OR layer IN ({layers}))"
    failed = f"(({win}) OR (platform = 'linux' AND reason != ''))"
    return (
        "multiIf(platform = 'windows' AND event = 'connected', '', "
        f"event IN ('would_block', 'would_read_only') AND {failed}, 'not_enforced', {cases}, '')"
    )


def _source(q: search.Query, start: Any, end: Any, device_id: str | None) -> str:
    """Os dois feeds com as mesmas colunas, filtrados por tenant, janela e (opcional) dispositivo."""
    db = search.clickhouse_db()
    events = q.bind(list(EVENTS), "Array(String)")
    window = [f"observed_at >= {q.bind(start, 'DateTime')}", f"observed_at < {q.bind(end, 'DateTime')}"]
    if device_id:
        window.append(f"device_id = {q.bind(device_id, 'String')}")
    where = " AND ".join([*q.where, *window])
    return (
        "SELECT 'windows' AS platform, device_id, observed_at AS at, received_at, toString(event_id) AS event_id, "  # noqa: S608
        "toString(action) AS event, toString(device_category) AS category, device_vid AS raw_vid, "
        "device_pid AS raw_pid, device_serial AS serial, device_instance_id AS instance_id, device_name AS name, "
        "device_user AS user, device_exception AS exception_id, toString(device_access) AS access, "
        "toString(device_mode) AS mode, device_policy_rev AS policy_rev, toString(device_layer) AS layer, "
        "'' AS reason "
        f"FROM {db}.ev_secpolicy WHERE {where} AND module = 'device_control' AND action IN {events} "
        "UNION ALL "
        # O horário do item é o do envio; o do evento está em event_ts (descartado se vier depois do envio).
        "SELECT 'linux', device_id, if(event_ts > 0 AND event_ts <= toUnixTimestamp(observed_at), "
        "toDateTime(event_ts, 'UTC'), observed_at), received_at, toString(event_id), toString(event_type), "
        "toString(category), vendor_id, product_id, serial, instance_id, name, '', exception_id, '', '', policy_rev, "
        "toString(layer), reason "
        f"FROM {db}.ev_device_control WHERE {where} AND event_type IN {events}"
    )


def _normalized(source: str) -> str:
    """A origem com ``vid``, ``pid``, ``key`` e ``result`` calculados uma vez."""
    return (
        f"SELECT *, {_hex4('raw_vid')} AS vid, {_hex4('raw_pid')} AS pid, {_result_sql()} AS result, "  # noqa: S608
        "if(vid != '', concat(if(platform = 'windows' AND startsWith(upperUTF8(trimBoth(instance_id)), 'BTH'), "
        "'bt:', 'usb:'), vid, ':', pid, ':', lowerUTF8(trimBoth(serial))), "
        f"concat('{NO_IDENTITY}', lowerUTF8(trimBoth(instance_id)))) AS key "
        f"FROM ({source})"
    )


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("/device-control/devices")
def inventory(
    request: Request,
    days: Annotated[int, Query()] = 30,
    q: Annotated[str | None, Query(max_length=128)] = None,
    category: Annotated[str | None, Query(max_length=64)] = None,
    device_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    days = _days(days)
    if device_id is not None:
        tenant_device(db, principal, device_id)  # 404 para o dispositivo de outro tenant
    end = utc_now()
    start = end - timedelta(days=days)
    tenant = str(principal.tenant_id)
    sq = search.Query(tenant)
    source = _source(sq, start, end, str(device_id) if device_id else None)
    having = ["1"]
    needle = (q or "").strip()
    if needle:
        like = sq.bind(f"%{_escape_like(needle.lower())}%", "String")
        # No grupo (não na linha): o nome muda ao longo do tempo e as contagens são do periférico inteiro.
        having = [
            "countIf(" + " OR ".join(f"lowerUTF8({c}) LIKE {like}" for c in ("name", "vid", "pid", "serial")) + ") > 0"
        ]
    if category:
        having.append(f"last_category = {sq.bind(category.strip(), 'String')}")
    cnt = ", ".join(f"uniqExactIf(event_id, result = '{r}') AS {r}" for r in RESULTS)
    sql = (
        # Os apelidos agregados têm prefixo ``g_``: um apelido com o nome de uma coluna (name, pid...) a esconderia
        # dentro das outras agregações.
        "SELECT key, any(vid) AS g_vid, argMax(pid, at) AS g_pid, argMax(serial, at) AS g_serial, "  # noqa: S608
        "argMaxIf(instance_id, at, instance_id != '') AS g_instance_id, "
        "argMaxIf(name, at, name != '') AS g_name, "
        "argMaxIf(category, at, category != '') AS last_category, "
        "arraySort(groupUniqArray(platform)) AS platforms, uniqExact(device_id) AS hosts, "
        f"uniqExact(event_id) AS events, {cnt}, "
        # last_result: só decisões (o connected do Windows tem result '').
        "argMaxIf(result, (at, received_at), result != '') AS last_result, max(at) AS last_seen, "
        "argMax(device_id, at) AS last_device_id, "
        "argMaxIf(user, at, user != '') AS last_user "
        f"FROM ({_normalized(source)}) WHERE key != '{NO_IDENTITY}' "
        f"GROUP BY key HAVING {' AND '.join(having)} "
        f"ORDER BY last_seen DESC, key LIMIT {limit + 1}"
    )
    rows = search._rows(clickhouse.tenant_query(tenant, sql, sq.params))
    truncated = len(rows) > limit
    rows = rows[:limit]
    hosts = _hostnames(db, principal.tenant_id, {r["last_device_id"] for r in rows})
    # Uma página só (sem cursor): audita toda consulta.
    _audit_query(
        db,
        principal,
        request,
        "device_control.inventory",
        {
            "days": days,
            "device_id": str(device_id) if device_id else None,
            "q": bool(needle),
            "category": category,
            "results": len(rows),
        },
    )
    items = [
        {
            "key": r["key"],
            "vid": r["g_vid"],
            "pid": r["g_pid"],
            "serial": r["g_serial"],
            "instance_id": r["g_instance_id"],
            "name": r["g_name"],
            "category": r["last_category"],
            "platforms": list(r["platforms"]),
            "hosts": r["hosts"],
            "events": r["events"],
            **{k: r[k] for k in RESULTS},
            "last_result": r["last_result"],
            "last_seen": _ts(r["last_seen"]),
            "last_device_id": r["last_device_id"],
            "last_hostname": hosts.get(r["last_device_id"]),
            "last_user": r["last_user"] or None,
        }
        for r in rows
    ]
    return {"items": items, "from": iso(to_utc(start)), "to": iso(to_utc(end)), "truncated": truncated}


@router.get("/device-control/events")
def events(
    request: Request,
    days: Annotated[int, Query()] = 7,
    device_id: uuid.UUID | None = None,
    key: Annotated[str | None, Query(max_length=300)] = None,
    result: Annotated[str | None, Query(max_length=16)] = None,
    limit: Annotated[int, Query(ge=1, le=search.MAX_LIMIT)] = 100,
    cursor: str | None = None,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    days = _days(days)
    if result is not None and result not in RESULTS:
        raise ApiError(400, "invalid_request", f"result must be one of {', '.join(RESULTS)}")
    after = decode_cursor(cursor, 2)
    position = None
    if after is not None:
        at = parse_time(after[0], "cursor")
        if at is None:
            raise ApiError(400, "invalid_cursor", "malformed cursor")
        position = (at, after[1])
    if device_id is not None:
        tenant_device(db, principal, device_id)
    end = utc_now()
    start = end - timedelta(days=days)
    tenant = str(principal.tenant_id)
    sq = search.Query(tenant)
    source = _source(sq, start, end, str(device_id) if device_id else None)
    where = ["1"]
    if key:
        where.append(f"key = {sq.bind(key.strip().lower(), 'String')}")
    if result:
        where.append(f"result = {sq.bind(result, 'String')}")
    if position is not None:
        at, eid = sq.bind(position[0], "DateTime"), sq.bind(position[1], "String")
        where.append(f"(at, event_id) < ({at}, {eid})")
    sql = (
        "SELECT platform, device_id, at, event_id, event, result, category, vid, pid, serial, instance_id, "  # noqa: S608
        f"name, user, exception_id, access, mode, policy_rev, layer, reason, key FROM ({_normalized(source)}) "
        f"WHERE {' AND '.join(where)} "
        # Sem FINAL (desliga o skip de dados): o reenvio compartilha observed_at e event_id, e a cópia mais nova
        # (versão = received_at) fica com LIMIT 1 BY.
        f"ORDER BY at DESC, event_id DESC, received_at DESC LIMIT 1 BY event_id LIMIT {limit + 1}"
    )
    rows = search._rows(clickhouse.tenant_query(tenant, sql, sq.params))
    more = len(rows) > limit
    rows = rows[:limit]
    hosts = _hostnames(db, principal.tenant_id, {r["device_id"] for r in rows})
    if cursor is None:
        _audit_query(
            db,
            principal,
            request,
            "device_control.events",
            {
                "days": days,
                "device_id": str(device_id) if device_id else None,
                "key": bool(key),
                "result": result,
                "results": len(rows),
            },
        )
    last = rows[-1] if rows and more else None
    return {
        "items": [
            {
                "observed_at": _ts(r["at"]),
                "device_id": r["device_id"],
                "hostname": hosts.get(r["device_id"]),
                "platform": r["platform"],
                "event": r["event"],
                "result": r["result"],
                "category": r["category"] or None,
                "vid": r["vid"],
                "pid": r["pid"],
                "serial": r["serial"],
                "instance_id": r["instance_id"],
                "name": r["name"],
                "user": r["user"] or None,
                "exception_id": r["exception_id"] or None,
                "access": r["access"] or None,
                "mode": r["mode"] or None,
                "policy_rev": r["policy_rev"] or None,
                "layer": r["layer"] or None,
                "reason": r["reason"] or None,
                "key": r["key"],
            }
            for r in rows
        ],
        "next_cursor": encode_cursor(_ts(last["at"]), last["event_id"]) if last else None,
    }
