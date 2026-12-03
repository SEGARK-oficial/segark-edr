"""Saved data lake searches: the search definition and how it runs (docs/features/busca-no-data-lake.md).

A *definition* is what the console's historical search builder holds, as JSON:

* ``{"kind": "events", "feed", "device_id", "filters", "text", "range", "limit", "columns"}`` — one feed (or all)
  of the data lake, the same filters ``openedr.search.search_events`` takes;
* ``{"kind": "ioc", "ioc": {"type", "value"}, "range"}`` — an indicator lookup (``openedr.search.ioc_hits``).

``range`` is relative (``{"preset": "7d"}``: resolved when the search runs) or absolute (``{"preset": "custom",
"from", "to"}``), at most 31 days like the console. Results are always newest first (keyset pagination on
``observed_at``): there is no ordering to save.

The definition is validated here with the very code that builds the SQL (``search.check_filters``): a saved search,
or a catalog entry (``openedr.datalake_library``), that is accepted is one the search endpoint accepts.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, field_validator, model_validator

from openedr import search
from openedr.http import ApiError
from openedr.models import SavedSearch
from openedr.timeutil import iso, to_utc, utc_now

NAME_MAX = 120
DESCRIPTION_MAX = 1000
TAGS_MAX = 10
TAG_RE = re.compile(r"^[\w][\w .:/-]{0,31}$")
DEFINITION_MAX_BYTES = 16 * 1024
MAX_PER_OWNER = 200
MAX_FILTERS = 20
MAX_COLUMNS = 12
MAX_SPAN = timedelta(days=31)
PRESETS: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}
VISIBILITIES = ("private", "tenant")
FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

Scalar = str | int | float | bool


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class FilterDef(_Strict):
    field: str = Field(min_length=1, max_length=64, pattern=FIELD_RE.pattern)
    op: str
    value: Scalar | list[Scalar] | None = None

    @model_validator(mode="after")
    def _shape(self) -> FilterDef:
        if self.op not in search.OPS:
            raise ValueError(f"unknown operator {self.op!r}")
        if self.op == "exists":
            self.value = None
        elif self.op == "in":
            if not isinstance(self.value, list) or not 1 <= len(self.value) <= 100:
                raise ValueError("'in' needs a list of 1 to 100 values")
            if any(len(str(v)) > 1024 for v in self.value):
                raise ValueError("a value has more than 1024 characters")
        else:
            if self.value is None or isinstance(self.value, list) or str(self.value).strip() == "":
                raise ValueError(f"operator {self.op!r} needs one value")
            if len(str(self.value)) > 1024:
                raise ValueError("a value has more than 1024 characters")
        return self


class RangeDef(_Strict):
    preset: Literal["1h", "6h", "24h", "7d", "30d", "custom"] = "24h"
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None

    @model_validator(mode="after")
    def _window(self) -> RangeDef:
        if self.preset != "custom":
            if self.from_ is not None or self.to is not None:
                raise ValueError("from/to are only for the custom window")
            return self
        if self.from_ is None:
            raise ValueError("a custom window needs from")
        if self.from_.tzinfo is None or (self.to is not None and self.to.tzinfo is None):
            raise ValueError("from/to need a time zone (ISO-8601 with Z or an offset)")
        if self.to is not None and self.to <= self.from_:
            raise ValueError("to must be after from")
        if self.to is not None and self.to - self.from_ > MAX_SPAN:
            raise ValueError("the window is limited to 31 days")
        return self

    def resolve(self, now: datetime | None = None) -> tuple[datetime, datetime]:
        now = now or utc_now()
        if self.preset != "custom":
            return now - PRESETS[self.preset], now
        start = to_utc(self.from_)  # type: ignore[arg-type]
        end = to_utc(self.to) if self.to else now
        if end - start > MAX_SPAN:  # an open custom window grows with time: clamp it like the console does
            raise ApiError(400, "range_too_wide", "time range is limited to 31 days")
        return start, end


class IocDef(_Strict):
    type: Literal["ip", "domain", "sha256", "path", "user"]
    value: str = Field(min_length=1, max_length=1024)

    @field_validator("value")
    @classmethod
    def _strip(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("value is empty")
        return value


class EventsDefinition(_Strict):
    v: Literal[1] = 1
    kind: Literal["events"]
    feed: str | None = Field(default=None, max_length=64)
    device_id: uuid.UUID | None = None
    filters: list[FilterDef] = Field(default_factory=list, max_length=MAX_FILTERS)
    text: str | None = Field(default=None, max_length=256)
    range: RangeDef = Field(default_factory=RangeDef)
    limit: int = Field(default=100, ge=1, le=search.MAX_LIMIT)
    columns: list[str] = Field(default_factory=list, max_length=MAX_COLUMNS)

    @field_validator("feed", "text", mode="before")
    @classmethod
    def _blank(cls, value: Any) -> Any:
        return (value.strip() or None) if isinstance(value, str) else value

    @field_validator("columns")
    @classmethod
    def _columns(cls, value: list[str]) -> list[str]:
        if any(not FIELD_RE.match(c) for c in value):
            raise ValueError("a column name is invalid")
        return list(dict.fromkeys(value))


class IocDefinition(_Strict):
    v: Literal[1] = 1
    kind: Literal["ioc"]
    ioc: IocDef
    range: RangeDef = Field(default_factory=lambda: RangeDef(preset="7d"))


Definition = Annotated[EventsDefinition | IocDefinition, Field(discriminator="kind")]
_ADAPTER: TypeAdapter[EventsDefinition | IocDefinition] = TypeAdapter(Definition)


def _first_error(exc: ValidationError) -> str:
    err = exc.errors()[0]
    where = ".".join(str(p) for p in err.get("loc", ()))
    msg = str(err.get("msg", "invalid")).removeprefix("Value error, ")
    return f"{where}: {msg}" if where else msg


def parse_definition(raw: Any) -> EventsDefinition | IocDefinition:
    """The definition, validated like the search endpoints validate a query (400 ``invalid_definition``)."""
    if not isinstance(raw, dict):
        raise ApiError(400, "invalid_definition", "definition must be an object")
    if len(json.dumps(raw, default=str, separators=(",", ":"))) > DEFINITION_MAX_BYTES:
        raise ApiError(400, "invalid_definition", "definition is larger than 16 KiB")
    try:
        parsed = _ADAPTER.validate_python(raw)
    except ValidationError as exc:
        raise ApiError(400, "invalid_definition", _first_error(exc)) from exc
    if isinstance(parsed, EventsDefinition):
        try:
            search.check_filters(parsed.feed, [search.Filter(f.field, f.op, f.value) for f in parsed.filters])
        except ApiError as exc:
            raise ApiError(400, "invalid_definition", exc.message) from exc
        table = search.TYPED.get(parsed.feed or "")
        if table is not None:
            unknown = [c for c in parsed.columns if c not in table.types]
            if unknown:
                raise ApiError(400, "invalid_definition", f"unknown column {unknown[0]!r} for {parsed.feed}")
    elif parsed.ioc.type == "sha256" and not re.fullmatch(r"[A-Fa-f0-9]{64}", parsed.ioc.value):
        raise ApiError(400, "invalid_definition", "a SHA-256 has 64 hexadecimal characters")
    return parsed


def normalized(parsed: EventsDefinition | IocDefinition) -> dict[str, Any]:
    """The stored form: JSON types only, defaults written out, nothing empty."""
    out = parsed.model_dump(mode="json", by_alias=True, exclude_none=True)
    if out.get("kind") == "events":
        for key in ("filters", "columns"):
            if not out.get(key):
                out.pop(key, None)
        for f in out.get("filters", []):
            if f.get("op") == "exists":
                f.pop("value", None)
    return out


def validate_definition(raw: Any) -> dict[str, Any]:
    return normalized(parse_definition(raw))


def clean_tags(tags: list[str]) -> list[str]:
    out: list[str] = []
    for tag in tags:
        t = " ".join(str(tag).split())
        if not TAG_RE.match(t):
            raise ApiError(400, "invalid_request", "a tag has 1 to 32 letters, digits, spaces or _ . : / -")
        if t.lower() not in {x.lower() for x in out}:
            out.append(t)
    if len(out) > TAGS_MAX:
        raise ApiError(400, "invalid_request", f"at most {TAGS_MAX} tags")
    return out


def view(row: SavedSearch, *, owner_name: str | None, can_edit: bool) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "name": row.name,
        "description": row.description,
        "visibility": row.visibility,
        "kind": row.kind,
        "definition": row.definition,
        "tags": list(row.tags or []),
        "owner_id": str(row.owner_id),
        "owner_name": owner_name,
        "created_at": iso(row.created_at),
        "updated_at": iso(row.updated_at),
        "last_run_at": iso(row.last_run_at) if row.last_run_at else None,
        "run_count": row.run_count,
        "can_edit": can_edit,
    }


def audit_detail(row: SavedSearch) -> dict[str, Any]:
    """What an auditor needs to know a search changed: never the filter values (they can be indicators)."""
    d = row.definition or {}
    detail: dict[str, Any] = {"name": row.name, "visibility": row.visibility, "kind": row.kind, "tags": row.tags}
    if row.kind == "events":
        detail |= {"feed": d.get("feed"), "filters": [[f["field"], f["op"]] for f in d.get("filters", [])]}
    else:
        detail["ioc_type"] = (d.get("ioc") or {}).get("type")
    detail["range"] = (d.get("range") or {}).get("preset")
    return detail
