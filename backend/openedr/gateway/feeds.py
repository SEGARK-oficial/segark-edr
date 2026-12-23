"""Decoding and validation of telemetry batches (contract §6.1, §7.1).

A batch is ``{"batchId": u64, "items": [{"query", "timestamp", "columns": {str: str}}]}``,
compressed with zlib (``Content-Encoding: deflate``). Structural errors reject the whole batch
(400/413, which the agent moves to its dead-letter queue). A malformed *item* never takes the rest
of the batch down: it is persisted under the ``_invalid`` feed with the reason, so nothing is
dropped silently.
"""

import hashlib
import json
import re
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from openedr.http import ApiError

QUERY_RE = re.compile(r"^[A-Za-z0-9_.:/\-]{1,128}$")
MAX_COLUMNS = 512
MAX_COLUMN_NAME = 128
MAX_VALUE_BYTES = 64 * 1024
# The ``data`` of an ``action_result`` row (agent contract §6.7): the agent's own cap, 128 KiB of JSON text. Above it
# the agent cuts a LiveQuery result at whole rows (``queryMeta.rowsTotal``) or sends it empty; at the column cap above,
# a 64-128 KiB result would be rejected whole into ``_invalid`` and the run would wait for a result that never comes.
ACTION_RESULT_FEED = "action_result"
ACTION_RESULT_DATA_MAX = 128 * 1024
# Contract K6: the AV event's optional `ml` (ELF features, score, model, mode) is kept opaque, at most 8 KiB.
# It may come as a JSON object or as its JSON text; anything larger or not an object is dropped (the row
# itself is kept: an agent bug in the ML block must not cost the detection).
ML_COLUMN = "ml"
ML_MAX_BYTES = 8 * 1024
# Anti-tamper (agent branch feat/anti-tamper-pacote): ``requestedBy`` ({uid, user, tty, pid, comm, cmdline}) of a
# SENSOR-STOPPING / SENSOR-TAMPER-* row may come as a JSON object: kept as its compact JSON text (<= 4 KiB, the
# alert parser reads it), never a reason to reject the row; anything else that is not text is dropped.
OBJECT_COLUMNS = frozenset({"requestedBy", "requested_by"})
OBJECT_MAX_BYTES = 4 * 1024
MAX_TIMESTAMP = 2**32 - 1  # ClickHouse DateTime upper bound (2106)
INVALID_FEED = "_invalid"
# Investigação de conversas com IA (docs/features/investigacao-conversas-ia.md §1.1): o feed durável
# ``ai_conversation_event`` do agente (contrato do agente conversas-ia.md §7), desviado de ``events`` no gateway. O
# ``content`` vem cortado no teto da política (até 1 MiB) antes da máscara: o teto da coluna é o da ingestão.
CONVERSATION_FEED = "ai_conversation_event"
CONVERSATION_CONTENT_MAX = 1024 * 1024 + 64 * 1024

# Feeds whose rows carry their own stable id: a re-sent alert (new batch, same alert) must
# collapse onto the same row.
# Feed -> the column(s) whose values identify a row across re-deliveries (event_id derives from them, so a
# re-sent row collapses in the ReplacingMergeTree tables). A tuple needs every column present.
# fim_events: the agent's local record id plus the record's own time (a record re-sent after a timeout that
# happened after the WAL commit is the same row; a store reset that reuses ids still differs in time).
# Sensor event tables: the agent's ``eid`` (``<boot_id>:<seq>:<i>``) is stable, and after a crash it re-sends
# rows already sealed in its queue with the same eid in a NEW batch (at-least-once, telemetria-perdas §3).
# A row without eid (an older agent) keeps the batch-derived id.
NATURAL_KEYS: dict[str, str | tuple[str, ...]] = {
    "detections": "alert_id",
    "av_events": "event_id",
    "av_scans": "event_id",
    "fim_events": ("record_id", "observed_ns"),
    # Linux: o feed device_control (docs/features/politicas-de-controle.md §4) numera cada evento por produtor.
    "device_control": ("producer", "seq"),
    # Governança ativa de IA (contrato do agente governanca-ativa.md §11): cada linha do registro do broker é uma
    # mudança de estado de uma chamada; call_id + seq a identificam em qualquer reenvio.
    "exec_ai_tool_calls": ("call_id", "seq"),
    # Atribuição de rede da fase 4A (contrato do agente navegador-rede-dados.md §8.2): uma linha por janela, instância,
    # processo, destino e nome; reenviada no mesmo lote ou no seguinte, a mesma chave colapsa.
    "net_ai_attribution": (
        "window_start",
        "process_guid",
        "pid",
        "direction",
        "remote_address",
        "remote_port",
        "domain",
    ),
    **{
        table: "eid"
        for table in (
            "process_events",
            "user_events",
            "syslog_events",
            "file_events",
            "network_connections",
            "dns_events",
            "account_events",
            "security_policy_events",
            "container_events",
        )
    },
}


# Windows rows of these feeds have no ``eid``: the uploader (agent crate 13_cloud_agent) adds ``win_subject`` and
# ``journal_seq`` (the record's sequence in its journal subject) instead. A row without ``eid`` but with both is
# identified by them plus the item's own time (the journal's), so a resend in a NEW batch collapses onto the same row;
# the time keeps a journal reset that reuses sequence numbers from colliding (as fim_events does with observed_ns).
# A row WITH ``eid`` (Linux sensors) keeps the ``eid`` key: the behaviour of those events does not change.
JOURNAL_KEYED_FEEDS = frozenset({"security_policy_events"})
JOURNAL_KEY = ("win_subject", "journal_seq")


@dataclass
class FeedItem:
    feed: str
    # None only for an `_invalid` item of a batch without one valid item: the gateway gives it the batch's receive
    # time, the same on every attempt (`feed_batch_attempt.first_received_at`).
    observed_at: datetime | None
    columns: dict[str, str]
    natural_key: str | None


@dataclass
class DecodedBatch:
    batch_id: int
    items: list[FeedItem]
    body_sha256: str
    uncompressed_bytes: int
    invalid_items: int


def inflate(body: bytes, content_encoding: str | None, declared: str | None, limit: int) -> bytes:
    encoding = (content_encoding or "identity").strip().lower()
    if encoding in ("identity", ""):
        data = body
    elif encoding in ("deflate", "gzip"):
        wbits = zlib.MAX_WBITS if encoding == "deflate" else zlib.MAX_WBITS | 16
        decompressor = zlib.decompressobj(wbits)
        try:
            data = decompressor.decompress(body, limit + 1)
        except zlib.error as exc:
            raise ApiError(400, "invalid_encoding", f"invalid {encoding} stream") from exc
        if len(data) > limit or decompressor.unconsumed_tail:
            raise ApiError(413, "payload_too_large", f"uncompressed batch exceeds {limit} bytes")
        if not decompressor.eof:
            raise ApiError(400, "invalid_encoding", f"truncated {encoding} stream")
    else:
        raise ApiError(415, "unsupported_encoding", "Content-Encoding must be deflate, gzip or identity")
    if len(data) > limit:
        raise ApiError(413, "payload_too_large", f"batch exceeds {limit} bytes")
    if declared is not None:
        try:
            expected = int(declared)
        except ValueError as exc:
            raise ApiError(400, "invalid_request", "X-Uncompressed-Length must be an integer") from exc
        if expected < 0 or expected > limit:
            raise ApiError(413, "payload_too_large", "X-Uncompressed-Length above the limit")
        if expected != len(data):
            raise ApiError(400, "invalid_request", "X-Uncompressed-Length does not match the body")
    return data


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    return None


def normalize_ml(value: Any) -> str | None:
    """The `ml` block as compact JSON text (<= 8 KiB), or None when unusable (contract K6)."""
    if isinstance(value, str):
        if len(value) > ML_MAX_BYTES * 2:
            return None
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if not isinstance(value, dict):
        return None
    text = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return text if len(text.encode()) <= ML_MAX_BYTES else None


def _validate_item(raw: Any) -> tuple[FeedItem | None, str | None]:
    if not isinstance(raw, dict):
        return None, "item is not an object"
    query = raw.get("query")
    if not isinstance(query, str) or not QUERY_RE.match(query):
        return None, "invalid query name"
    ts = raw.get("timestamp")
    if isinstance(ts, bool) or not isinstance(ts, int | float) or not 0 <= ts <= MAX_TIMESTAMP:
        return None, "invalid timestamp"
    cols = raw.get("columns", {})
    if not isinstance(cols, dict):
        return None, "columns is not an object"
    if len(cols) > MAX_COLUMNS:
        return None, "too many columns"
    columns: dict[str, str] = {}
    for key, value in cols.items():
        if not isinstance(key, str) or not 0 < len(key) <= MAX_COLUMN_NAME:
            return None, "invalid column name"
        if key == ML_COLUMN:
            ml = normalize_ml(value)
            if ml is not None:
                columns[key] = ml
            continue
        if key in OBJECT_COLUMNS and isinstance(value, dict | list):
            packed = json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False, default=str)
            if len(packed.encode()) <= OBJECT_MAX_BYTES:
                columns[key] = packed
            continue
        text = _as_text(value)
        if text is None:
            if value is None:
                continue  # contract: NULL columns are simply absent
            return None, f"column {key[:32]} is not text"
        cap = MAX_VALUE_BYTES
        if (query, key) == (ACTION_RESULT_FEED, "data"):
            cap = ACTION_RESULT_DATA_MAX
        elif (query, key) == (CONVERSATION_FEED, "content"):
            cap = CONVERSATION_CONTENT_MAX
        if len(text.encode()) > cap:
            return None, f"column {key[:32]} too large"
        columns[key] = text
    natural = None
    key_columns = NATURAL_KEYS.get(query)
    if isinstance(key_columns, str):
        key_columns = (key_columns,)
    if key_columns and all(columns.get(k) for k in key_columns):
        natural = "|".join(columns[k][:256] for k in key_columns)
    elif query in JOURNAL_KEYED_FEEDS and all(columns.get(k) for k in JOURNAL_KEY):
        natural = "journal|" + "|".join(columns[k][:256] for k in JOURNAL_KEY) + f"|{int(ts)}"
    return FeedItem(query, datetime.fromtimestamp(int(ts), UTC), columns, natural), None


def decode_batch(data: bytes, header_batch_id: str | None, max_items: int) -> DecodedBatch:
    try:
        doc = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(400, "invalid_json", "batch is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ApiError(400, "invalid_batch", "batch must be an object")
    batch_id = doc.get("batchId")
    if isinstance(batch_id, bool) or not isinstance(batch_id, int) or not 0 <= batch_id < 2**64:
        raise ApiError(400, "invalid_batch", "batchId must be an unsigned 64-bit integer")
    if header_batch_id is not None and header_batch_id.strip() != str(batch_id):
        raise ApiError(400, "invalid_batch", "X-Batch-Id does not match batchId")
    raw_items = doc.get("items")
    if not isinstance(raw_items, list):
        raise ApiError(400, "invalid_batch", "items must be a list")
    if len(raw_items) > max_items:
        raise ApiError(413, "payload_too_large", f"batch has more than {max_items} items")
    parsed = [(_validate_item(raw), raw) for raw in raw_items]
    valid_times = [item.observed_at for (item, _), _ in parsed if item is not None and item.observed_at is not None]
    # Deterministic time for invalid items, so a re-delivered batch maps to the same rows. Without a valid item, the
    # gateway uses the batch's receive time (never this process's clock: a resend would get another time).
    fallback = max(valid_times) if valid_times else None
    items: list[FeedItem] = []
    invalid = 0
    for (item, error), raw in parsed:
        if item is None:
            invalid += 1
            snippet = json.dumps(raw, default=str)[:4096]
            if isinstance(raw, dict) and raw.get("query") == CONVERSATION_FEED:
                # o conteúdo de uma conversa com IA nunca entra na telemetria genérica, nem como item inválido
                snippet = json.dumps({"query": CONVERSATION_FEED, "content": "omitido"})
            items.append(FeedItem(INVALID_FEED, fallback, {"error": error or "invalid", "raw": snippet}, None))
        else:
            items.append(item)
    return DecodedBatch(
        batch_id=batch_id,
        items=items,
        body_sha256=hashlib.sha256(data).hexdigest(),
        uncompressed_bytes=len(data),
        invalid_items=invalid,
    )


def event_id(device_id: str, batch: DecodedBatch, index: int, item: FeedItem) -> str:
    if item.natural_key is not None:
        material = f"{device_id}|{item.feed}|{item.natural_key}"
    else:
        material = f"{device_id}|{batch.batch_id}|{batch.body_sha256}|{index}"
    return hashlib.sha256(material.encode()).hexdigest()


# The agent's queue keeps batches for up to 14 days; anything outside this window is a clock problem
# (or tampering). Such rows are stored at the receive time and flagged instead of being dropped by
# the TTL or scattered over arbitrary partitions (N-02, N-04).
MAX_AGE = 15 * 86400
MAX_FUTURE = 86400


def guard_time(observed: datetime | None, received: datetime) -> tuple[datetime, int, str]:
    """(observed_at, observed_raw, time_flag) of one row. ``received`` must be the batch's receive time of its FIRST
    attempt: a clamped ``observed_at`` is in the sort key, so another receive time on a resend is another row (F2)."""
    if observed is None:
        return datetime.fromtimestamp(int(received.timestamp()), UTC), int(received.timestamp()), ""
    raw = int(observed.timestamp())
    now = int(received.timestamp())
    if now - MAX_AGE <= raw <= now + MAX_FUTURE:
        return observed, raw, ""
    return datetime.fromtimestamp(now, UTC), raw, "clamped"


def needs_reference_time(items: list[FeedItem], received: datetime) -> bool:
    """True when a row of the batch takes its time from ``received`` (clamped, or an ``_invalid`` item without a
    valid neighbour): that receive time must then be the same on every attempt of the batch."""
    return any(item.observed_at is None or guard_time(item.observed_at, received)[2] for item in items)
