"""Keyset cursors and time ranges shared by the investigation endpoints."""

import base64
import binascii
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from openedr.http import ApiError
from openedr.timeutil import utc_now

MAX_RANGE = timedelta(days=31)
DEFAULT_RANGE = timedelta(hours=24)


def encode_cursor(*values: Any) -> str:
    raw = json.dumps([v.isoformat() if isinstance(v, datetime) else v for v in values], separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def decode_cursor(cursor: str | None, arity: int) -> list[Any] | None:
    if not cursor:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        values = json.loads(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, binascii.Error) as exc:
        raise ApiError(400, "invalid_cursor", "malformed cursor") from exc
    if not isinstance(values, list) or len(values) != arity or not all(isinstance(v, str) for v in values):
        raise ApiError(400, "invalid_cursor", "malformed cursor")
    return values


def parse_time(value: str | None, field: str) -> datetime | None:
    if value is None or value == "":
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ApiError(400, "invalid_request", f"{field} must be an ISO-8601 time") from exc
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def time_range(start: str | None, end: str | None, *, limit: timedelta = MAX_RANGE) -> tuple[datetime, datetime]:
    """``[from, to)``; default the last 24 hours; at most ``limit`` wide."""
    to = parse_time(end, "to") or utc_now()
    frm = parse_time(start, "from") or to - DEFAULT_RANGE
    if frm >= to:
        raise ApiError(400, "invalid_request", "from must be before to")
    if to - frm > limit:
        raise ApiError(400, "range_too_wide", f"time range is limited to {limit.days} days")
    return frm, to
