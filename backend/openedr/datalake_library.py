"""The catalog of ready-made data lake searches (``data/datalake_library.json``, docs/features/busca-no-data-lake.md).

Each entry is a saved-search definition (``openedr.saved_searches``) with typed parameters: ``{{name}}`` in a filter
value, in an ``in`` list or in the indicator value is replaced by what the analyst typed, after the value is checked
against its type (IP, CIDR, hash, domain...). An optional parameter left empty drops the filters that use it.

``live_discover`` names the Live Discover query that answers the same question on the endpoints *now* (online
devices only) and how the parameters map to its variables: the console links the two ("Conferir agora nos
endpoints"). The data lake never queries the agents and Live Discover never reads the data lake.

The file is versioned with the code and validated by tests/test_datalake_library.py against the search schema and
the Live Discover libraries.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from functools import cache
from pathlib import Path
from typing import Any

from openedr import search
from openedr.http import ApiError
from openedr.saved_searches import validate_definition

PATH = Path(__file__).with_name("data") / "datalake_library.json"
ID_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
PARAM_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
TEMPLATE_RE = re.compile(r"\{\{([a-z][a-z0-9_]{0,31})\}\}")
PARAM_TYPES = (
    "ip",
    "cidr",
    "sha256",
    "domain",
    "user",
    "process",
    "path",
    "text",
    "guid",
    "port",
    "image",
    "container",
)
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9-]{1,63}$")
_GUID_RE = re.compile(r"^[A-Za-z0-9{}_.:-]{1,64}$")
_CONTAINER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def check_param(kind: str, raw: str) -> str:
    """The value of one parameter, normalised, or 400 ``invalid_parameter``."""
    value = raw.strip()

    def bad(why: str) -> ApiError:
        return ApiError(400, "invalid_parameter", why)

    if not value:
        raise bad("empty value")
    if _CONTROL_RE.search(value) or len(value) > 1024:
        raise bad("the value has control characters or more than 1024 characters")
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise bad(f"{value!r} is not an IP address") from exc
    if kind == "cidr":
        return str(search.parse_cidr(value))
    if kind == "sha256":
        if not _SHA256_RE.match(value):
            raise bad("a SHA-256 has 64 hexadecimal characters")
        return value.lower()
    if kind == "domain":
        value = value.lower().rstrip(".")
        if not _DOMAIN_RE.match(value):
            raise bad(f"{value!r} is not a domain name")
        return value
    if kind == "port":
        if not value.isdigit() or not 1 <= int(value) <= 65535:
            raise bad("a port is a number from 1 to 65535")
        return str(int(value))
    if kind == "guid":
        if not _GUID_RE.match(value):
            raise bad("a process GUID has up to 64 letters, digits or { } _ . : -")
        return value
    if kind == "container":
        if not _CONTAINER_RE.match(value):
            raise bad("a container ID has letters, digits, _ . -")
        return value.lower()
    if kind == "path":
        if not (value.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", value)):
            raise bad("give an absolute path (/..., C:\\... or \\\\...)")
        return value
    if kind in {"user", "process", "image"} and len(value) > 256:
        raise bad("at most 256 characters")
    return value


def _templates(value: Any) -> set[str]:
    if isinstance(value, str):
        return set(TEMPLATE_RE.findall(value))
    if isinstance(value, list):
        return set().union(*(_templates(v) for v in value)) if value else set()
    if isinstance(value, dict):
        return set().union(*(_templates(v) for v in value.values())) if value else set()
    return set()


def _fill(value: Any, values: dict[str, str]) -> Any:
    if isinstance(value, str):
        return TEMPLATE_RE.sub(lambda m: values[m.group(1)], value)
    if isinstance(value, list):
        return [_fill(v, values) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, values) for k, v in value.items()}
    return value


def _sample(param: dict[str, Any]) -> str:
    return str(param.get("example") or "x")


def _check_entry(entry: dict[str, Any], categories: set[str]) -> None:
    sid = entry.get("id", "?")
    if not ID_RE.match(str(sid)):
        raise ValueError(f"{sid}: invalid id")
    if entry.get("category") not in categories:
        raise ValueError(f"{sid}: unknown category {entry.get('category')!r}")
    for key in ("title", "description"):
        if not isinstance(entry.get(key), str) or not 3 <= len(entry[key]) <= 300:
            raise ValueError(f"{sid}: {key} must have 3 to 300 characters")
    params = entry.get("params", [])
    names = [p.get("name") for p in params]
    if len(set(names)) != len(names):
        raise ValueError(f"{sid}: repeated parameter")
    for p in params:
        if not PARAM_RE.match(str(p.get("name"))) or p.get("type") not in PARAM_TYPES or not p.get("label"):
            raise ValueError(f"{sid}: invalid parameter {p!r}")
        check_param(p["type"], _sample(p))  # the example is a valid value of its type
    used = _templates(entry.get("definition"))
    if used != set(names):
        raise ValueError(f"{sid}: parameters {sorted(names)} and templates {sorted(used)} differ")
    live = entry.get("live_discover")
    if live is not None:
        if not isinstance(live.get("id"), str) or live.get("sistema") not in ("linux", "windows"):
            raise ValueError(f"{sid}: live_discover needs id and sistema")
        if not _templates(live.get("vars", {})) <= set(names):
            raise ValueError(f"{sid}: live_discover uses an unknown parameter")
    # Every entry, with its examples, is a search the API accepts.
    resolve(entry, {p["name"]: _sample(p) for p in params})


@cache
def library() -> dict[str, Any]:
    doc = json.loads(PATH.read_text(encoding="utf-8"))
    if doc.get("format") != 1 or doc.get("engine") != "datalake":
        raise ValueError("datalake_library.json: unsupported format")
    categories = {c["id"] for c in doc["categories"]}
    ids = [e["id"] for e in doc["searches"]]
    if len(set(ids)) != len(ids):
        raise ValueError("datalake_library.json: repeated id")
    for entry in doc["searches"]:
        entry.setdefault("params", [])
        entry["engine"] = "datalake"
        _check_entry(entry, categories)
    return doc


def entry(search_id: str) -> dict[str, Any]:
    for e in library()["searches"]:
        if e["id"] == search_id:
            return e
    raise ApiError(404, "not_found", "catalog search not found")


def resolve(item: dict[str, Any], raw_values: dict[str, str], range_preset: str | None = None) -> dict[str, Any]:
    """The definition of a catalog entry with these parameter values (validated like a saved search)."""
    values: dict[str, str] = {}
    missing: set[str] = set()
    for p in item.get("params", []):
        raw = raw_values.get(p["name"])
        if raw is None or not str(raw).strip():
            if p.get("required"):
                raise ApiError(400, "invalid_parameter", f"{p['name']} is required")
            missing.add(p["name"])
            continue
        try:
            values[p["name"]] = check_param(p["type"], str(raw))
        except ApiError as exc:
            raise ApiError(400, "invalid_parameter", f"{p['name']}: {exc.message}") from exc
    unknown = set(raw_values) - {p["name"] for p in item.get("params", [])}
    if unknown:
        raise ApiError(400, "invalid_parameter", f"unknown parameter {sorted(unknown)[0]!r}")
    definition = copy.deepcopy(item["definition"])
    if definition.get("kind") == "events":
        definition["filters"] = [f for f in definition.get("filters", []) if not (_templates(f) & missing)]
    if range_preset is not None:
        definition["range"] = {"preset": range_preset}
    return validate_definition(_fill(definition, values))


def live_discover_link(item: dict[str, Any], raw_values: dict[str, str]) -> dict[str, Any] | None:
    """The Live Discover query and variables for these values (None: no live equivalent or a value is missing)."""
    live = item.get("live_discover")
    if live is None:
        return None
    values = {
        p["name"]: check_param(p["type"], raw_values[p["name"]]) for p in item["params"] if raw_values.get(p["name"])
    }
    if not _templates(live.get("vars", {})) <= set(values):
        return None
    return {"id": live["id"], "sistema": live["sistema"], "vars": _fill(live.get("vars", {}), values)}
