"""Container inventory: the containers and images the Linux agents saw, fleet-wide and per host.

The data is the ``container_events`` telemetry (one row per lifecycle op: ``start``, ``seen``, ``stop``, and the
isolation timeline) joined with the network isolation state of ``container_isolation`` (Postgres):

* one aggregated data lake query per request groups the rows by (device, container) in the window: the latest
  name, image, runtime, pod and namespace, first and last seen, the last lifecycle op and the detections of the
  container (``feed='detections'`` rows carrying its id). The agents released before 22/11/2026 do not send
  ``runtime``, ``pod`` and ``namespace``: pod and namespace then come from the detections, the runtime from the
  isolation row (the agent's status), else empty;
* the isolation rows of the hosts in the window are joined to it, and the containers isolated (or with an action in
  flight) are listed also outside the window;
* the data lake being unavailable never fails the request: the isolation rows come back with ``data_incomplete``.

The filters that need the isolation state, the hostname or a substring search run in Python over the grouped rows,
which are capped (``SCAN_MAX``, newest first; ``truncated`` says the cap was hit). The facets are computed over the
same rows, each without its own filter (disjunctive, like the device facets).
"""

import re
import uuid
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Literal

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from openedr import container_isolation
from openedr.gateway.status_xml import CONTAINER_RUNTIME
from openedr.http import ApiError
from openedr.models import ContainerIsolation, Device, IsolationState
from openedr.timeutil import iso, to_utc, utc_now

DAYS = container_isolation.INVENTORY_DAYS
MAX_DAYS = 30
PAGE_MAX = 500
# (device, container) groups read per request (fleet list), per host (device summary) and images per request.
SCAN_MAX = 20_000
DEVICE_SCAN_MAX = 5_000
IMAGE_SCAN_MAX = 5_000
FACET_TOP = 10
SUMMARY_TOP = 5
# ``image=-`` filters the containers whose image is unknown (no image reference starts with "-").
UNKNOWN_IMAGE = "-"
StateName = Literal["isolated", "pending", "not_isolated"]
SortName = Literal["last_seen", "name", "image", "host"]
ImageSortName = Literal["containers", "hosts", "detections", "last_seen", "isolated"]
STATES: tuple[StateName, ...] = ("isolated", "pending", "not_isolated")

_ACTIVE = (
    IsolationState.ISOLATED.value,
    IsolationState.ISOLATION_PENDING.value,
    IsolationState.RELEASE_PENDING.value,
)
_ENDED = (IsolationState.NOT_ISOLATED.value, IsolationState.UNKNOWN.value)


# ---------------------------------------------------------------------------- data lake


def _per_container_sql(
    tenant_id: str,
    days: int,
    *,
    device_ids: list[str] | None = None,
    keys: list[str] | None = None,
    image: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """The grouped (device, container) SELECT, without ORDER BY nor LIMIT, and its bound parameters."""
    from openedr.search import Query, clickhouse_db

    since = utc_now() - timedelta(days=days)
    q = Query(tenant_id)
    q.where += [
        "feed IN ('container_events', 'detections')",
        "columns['container_id'] != ''",
        f"observed_at >= {q.bind(since, 'DateTime')}",
    ]
    if device_ids is not None:
        q.where.append(f"device_id IN {q.bind(device_ids, 'Array(String)')}")
    if keys is not None:
        q.where.append(f"concat(device_id, '/', columns['container_id']) IN {q.bind(keys, 'Array(String)')}")
    having = ["countIf(feed = 'container_events') > 0"]
    if image is not None:
        having.append(f"image = {q.bind('' if image == UNKNOWN_IMAGE else image, 'String')}")
    order = "(observed_at, received_at, event_id)"
    ev = "feed = 'container_events'"
    det = "feed = 'detections'"
    timeline = ", ".join(f"'{a}'" for a in container_isolation.TIMELINE_ACTIONS)

    def latest(column: str, where: str) -> str:
        return f"argMaxIf(columns['{column}'], {order}, {where} AND columns['{column}'] != '')"

    sql = (
        "SELECT device_id, columns['container_id'] AS cid, "  # noqa: S608 - every value is bound; the rest is literal
        f"{latest('name', ev)} AS name, {latest('image', ev)} AS image, {latest('runtime', ev)} AS runtime, "
        f"{latest('pod', ev)} AS t_pod, {latest('namespace', ev)} AS t_ns, "
        f"{latest('pod_name', det)} AS d_pod, {latest('namespace', det)} AS d_ns, "
        f"minIf(observed_at, {ev}) AS first_seen, maxIf(observed_at, {ev}) AS last_seen, "
        f"argMaxIf(columns['action'], {order}, {ev} AND columns['action'] NOT IN ({timeline})) AS lifecycle, "
        f"argMaxIf(columns['action'], {order}, {ev}) AS last_action, "
        f"countIf({det}) AS detections "
        f"FROM {clickhouse_db()}.events FINAL WHERE {' AND '.join(q.where)} "
        f"GROUP BY device_id, cid HAVING {' AND '.join(having)}"
    )
    return sql, q.params


def _text(value: Any, size: int) -> str | None:
    return str(value)[:size] or None


def _runtime(value: Any) -> str | None:
    text = str(value or "")
    return text if CONTAINER_RUNTIME.fullmatch(text) else None


def scan(
    tenant_id: str,
    days: int,
    *,
    device_ids: list[str] | None = None,
    keys: list[str] | None = None,
    image: str | None = None,
    limit: int = SCAN_MAX,
) -> tuple[list[dict[str, Any]], bool]:
    """Per (device, container) of the window, newest first, at most ``limit`` (``True`` when more exist).
    ``keys``: only these ``device_id/container_id``; ``image``: by the latest image (``UNKNOWN_IMAGE``: none)."""
    from openedr import clickhouse

    sql, params = _per_container_sql(tenant_id, days, device_ids=device_ids, keys=keys, image=image)
    sql += f" ORDER BY last_seen DESC, device_id, cid LIMIT {int(limit) + 1}"
    result = clickhouse.tenant_query(tenant_id, sql, params)
    items: list[dict[str, Any]] = []
    for row in result.result_rows:
        (did, cid, name, image_ref, runtime, t_pod, t_ns, d_pod, d_ns, first, last, lifecycle, last_action, dets) = row
        items.append(
            {
                "device_id": str(did),
                "container_id": str(cid)[:128],
                "name": _text(name, 128),
                "image": _text(image_ref, 256),
                "runtime": _runtime(runtime),
                # The agent's own (22/11/2026 on), else what its detections said.
                "pod": _text(t_pod, 256) or _text(d_pod, 256),
                "namespace": _text(t_ns, 256) or _text(d_ns, 256),
                "first_seen": to_utc(first),
                "last_seen": to_utc(last),
                "lifecycle": _text(lifecycle, 16),
                "last_action": _text(last_action, 32),
                "detections": int(dets),
            }
        )
    truncated = len(items) > limit
    return items[:limit], truncated


def image_scan(tenant_id: str, days: int, *, runtime: str | None = None) -> tuple[list[dict[str, Any]], bool]:
    """Per image of the window (``""``: unknown): containers, running, hosts, first and last seen, detections and the
    runtimes the agents reported; most containers first, at most ``IMAGE_SCAN_MAX``."""
    from openedr import clickhouse

    inner, params = _per_container_sql(tenant_id, days)
    where = ""
    if runtime is not None:
        params = {**params, "runtime_filter": runtime}
        where = "WHERE runtime = {runtime_filter:String} "
    running = "(lifecycle != '' AND lifecycle != 'stop' AND last_action != 'isolation_container_gone')"
    sql = (
        "SELECT image, count() AS containers, "  # noqa: S608 - the inner query binds every value
        f"countIf({running}) AS n_running, uniqExact(device_id) AS n_hosts, min(first_seen) AS f_seen, "
        "max(last_seen) AS l_seen, sum(detections) AS n_detections, "
        "groupUniqArrayIf(runtime, runtime != '') AS runtimes "
        f"FROM ({inner}) {where}GROUP BY image ORDER BY containers DESC, image LIMIT {IMAGE_SCAN_MAX + 1}"
    )
    result = clickhouse.tenant_query(tenant_id, sql, params)
    items = [
        {
            "image": str(image)[:256],
            "containers": int(containers),
            "running": int(run),
            "hosts": int(hosts),
            "first_seen": to_utc(first),
            "last_seen": to_utc(last),
            "detections": int(dets),
            "runtimes": sorted({r for r in (_runtime(x) for x in runtimes) if r}),
        }
        for image, containers, run, hosts, first, last, dets, runtimes in result.result_rows
    ]
    truncated = len(items) > IMAGE_SCAN_MAX
    return items[:IMAGE_SCAN_MAX], truncated


def _lake(call: Any, *args: Any, **kwargs: Any) -> tuple[list[dict[str, Any]], bool, bool]:
    """``(rows, truncated, available)``: an unavailable or busy data lake (503) is not an error here."""
    try:
        rows, truncated = call(*args, **kwargs)
    except ApiError as exc:
        if exc.status != 503:
            raise
        return [], False, False
    return rows, truncated, True


# ---------------------------------------------------------------------------- views


def split_image(ref: str | None) -> dict[str, str | None]:
    """``registry:5000/team/api:2.1@sha256:…`` → repository ``registry:5000/team/api``, tag ``2.1``, digest. A bare
    image id (``sha256:…``) is its own repository, without tag."""
    if not ref:
        return {"repository": None, "tag": None, "digest": None}
    name, _, digest = ref.partition("@")
    if re.fullmatch(r"sha256:[0-9a-f]{6,64}", name):
        return {"repository": name, "tag": None, "digest": digest or name}
    slash, colon = name.rfind("/"), name.rfind(":")
    if colon > slash:
        return {"repository": name[:colon], "tag": name[colon + 1 :] or None, "digest": digest or None}
    return {"repository": name, "tag": None, "digest": digest or None}


def _state_group(state: str) -> str:
    if state == IsolationState.ISOLATED.value:
        return "isolated"
    if state in container_isolation.PENDING:
        return "pending"
    return "not_isolated"


def _device_view(device: Device | None, hostname: str | None, os_name: str | None) -> dict[str, Any]:
    summary = container_isolation.summary(device) if device is not None else None
    return {
        "hostname": hostname,
        "os": os_name,
        "state": device.state if device is not None else None,
        # What the per-row actions need: the agent announces the isolation and the host supports it.
        "container_isolation": (
            {k: summary[k] for k in ("capability", "supported", "locked", "reason")} if summary is not None else None
        ),
    }


def _active_rows(db: Session, tenant_id: uuid.UUID, device_ids: list[uuid.UUID]) -> list[ContainerIsolation]:
    """Every isolation row of the hosts in the window (to join), and the isolated or in-flight ones of the others."""
    cond = ContainerIsolation.state.in_(_ACTIVE)
    if device_ids:
        cond = or_(cond, ContainerIsolation.device_id.in_(device_ids))
    return list(
        db.execute(
            select(ContainerIsolation)
            .where(ContainerIsolation.tenant_id == tenant_id, cond)
            .order_by(ContainerIsolation.device_id, ContainerIsolation.id)
        ).scalars()
    )


def _uuids(values: set[str]) -> list[uuid.UUID]:
    out: list[uuid.UUID] = []
    for v in values:
        try:
            out.append(uuid.UUID(v))
        except ValueError:
            continue
    return out


def _joined(
    db: Session, tenant_id: uuid.UUID, seen: list[dict[str, Any]], device_id: uuid.UUID | None
) -> list[dict[str, Any]]:
    """The fleet's containers: the window joined with the isolation rows (per host, like the device tab), the
    isolated ones outside the window included, each with its ``device_id`` and ``hostname``. Rows of hosts the tenant
    no longer has are dropped."""
    by_device: dict[str, list[dict[str, Any]]] = {}
    for s in seen:
        by_device.setdefault(s["device_id"], []).append(s)
    rows = _active_rows(db, tenant_id, _uuids(set(by_device)))
    if device_id is not None:
        rows = [r for r in rows if r.device_id == device_id]
    rows_by_device: dict[str, list[ContainerIsolation]] = {}
    for r in rows:
        rows_by_device.setdefault(str(r.device_id), []).append(r)
    ids = set(by_device) | set(rows_by_device)
    hosts = {
        str(did): (hostname, os_name)
        for did, hostname, os_name in db.execute(
            select(Device.id, Device.hostname, Device.os).where(
                Device.tenant_id == tenant_id, Device.id.in_(_uuids(ids)), Device.visible()
            )
        ).all()
    }
    items: list[dict[str, Any]] = []
    for did in ids:
        if did not in hosts:
            continue
        for item in container_isolation.inventory(rows_by_device.get(did, []), by_device.get(did, [])):
            # outside the window only what is isolated or in flight (the device tab lists the ended ones too)
            if item["first_seen"] is None and item["state"] in _ENDED:
                continue
            item["device_id"] = did
            item["hostname"] = hosts[did][0]
            items.append(item)
    return items


def _isolated_outside(
    db: Session, tenant_id: uuid.UUID, seen: list[dict[str, Any]], device_id: uuid.UUID | None, days: int
) -> list[dict[str, Any]]:
    """The window's telemetry of the isolated (or in flight) containers that ``seen`` does not have."""
    have = {(s["device_id"], s["container_id"]) for s in seen}
    query = select(ContainerIsolation.device_id, ContainerIsolation.container_id).where(
        ContainerIsolation.tenant_id == tenant_id, ContainerIsolation.state.in_(_ACTIVE)
    )
    if device_id is not None:
        query = query.where(ContainerIsolation.device_id == device_id)
    keys = [f"{d}/{c}" for d, c in db.execute(query).all() if (str(d), c) not in have]
    if not keys:
        return []
    found, _, _ = _lake(scan, str(tenant_id), days, keys=keys[:SCAN_MAX], limit=SCAN_MAX)
    return found


class FleetFilters:
    def __init__(
        self,
        *,
        q: str | None = None,
        image: str | None = None,
        runtime: str | None = None,
        namespace: str | None = None,
        state: str | None = None,
        running: bool | None = None,
    ) -> None:
        self.q = q.lower() if q else None
        self.image = image
        self.runtime = runtime
        self.namespace = namespace
        self.state = state
        self.running = running

    def match(self, item: dict[str, Any], skip: str | None = None) -> bool:
        if self.q and not any(
            self.q in (item.get(k) or "").lower() for k in ("name", "image", "container_id", "hostname", "pod")
        ):
            return False
        if self.image is not None:
            wanted = "" if self.image == UNKNOWN_IMAGE else self.image
            if (item.get("image") or "") != wanted:
                return False
        if self.runtime and skip != "runtime" and item.get("runtime") != self.runtime:
            return False
        if self.namespace and skip != "namespace" and item.get("namespace") != self.namespace:
            return False
        if self.state and skip != "state" and _state_group(item["state"]) != self.state:
            return False
        return not (self.running is not None and skip != "running" and item.get("running") is not self.running)


def _counts(values: list[Any], top: int | None = None) -> list[dict[str, Any]]:
    counted = Counter(v for v in values if v)
    ordered = sorted(counted.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"value": v, "count": n} for v, n in (ordered[:top] if top else ordered)]


def _facets(items: list[dict[str, Any]], f: FleetFilters) -> dict[str, list[dict[str, Any]]]:
    def within(skip: str) -> list[dict[str, Any]]:
        return [i for i in items if f.match(i, skip)]

    states = Counter(_state_group(i["state"]) for i in within("state"))
    running = Counter(i.get("running") for i in within("running"))
    return {
        "runtime": _counts([i.get("runtime") for i in within("runtime")]),
        "namespace": _counts([i.get("namespace") for i in within("namespace")], FACET_TOP),
        "state": [{"value": s, "count": states.get(s, 0)} for s in STATES],
        "running": [{"value": v, "count": running.get(flag, 0)} for v, flag in (("true", True), ("false", False))],
    }


def _ts(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _sort(items: list[dict[str, Any]], sort: str) -> None:
    def label(i: dict[str, Any]) -> str:
        return (i.get("name") or i.get("short_id") or "").lower()

    if sort == "name":
        items.sort(key=lambda i: (label(i), (i.get("hostname") or "").lower(), i["container_id"]))
    elif sort == "image":
        items.sort(key=lambda i: (i.get("image") is None, (i.get("image") or "").lower(), label(i), i["container_id"]))
    elif sort == "host":
        items.sort(key=lambda i: ((i.get("hostname") or "").lower(), -_ts(i.get("last_seen")), i["container_id"]))
    else:
        items.sort(key=lambda i: (-_ts(i.get("last_seen")), (i.get("hostname") or "").lower(), i["container_id"]))


def fleet(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    days: int = DAYS,
    device_id: uuid.UUID | None = None,
    filters: FleetFilters | None = None,
    sort: str = "last_seen",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """``GET /api/containers``: the fleet's containers of the window, filtered, sorted and paged, with the facets."""
    f = filters or FleetFilters()
    seen, truncated, available = _lake(
        scan,
        str(tenant_id),
        days,
        device_ids=[str(device_id)] if device_id is not None else None,
        image=f.image,
        limit=SCAN_MAX,
    )
    if f.image is not None and available:
        # The image filter ran in the data lake: an isolated container of the window with another image would come
        # back from its row alone (no image known) and pass for the unknown one. Its own telemetry decides.
        seen += _isolated_outside(db, tenant_id, seen, device_id, days)
    items = _joined(db, tenant_id, seen, device_id)
    facets = _facets(items, f)
    matched = [i for i in items if f.match(i)]
    _sort(matched, sort)
    page = matched[offset : offset + limit]
    devices = {
        str(d.id): d
        for d in db.execute(
            select(Device).where(Device.tenant_id == tenant_id, Device.id.in_(_uuids({i["device_id"] for i in page})))
        ).scalars()
    }
    for item in page:
        device = devices.get(item["device_id"])
        item["device"] = _device_view(device, item.get("hostname"), device.os if device is not None else None)
    return {
        "items": page,
        "total": len(matched),
        "limit": limit,
        "offset": offset,
        "window_days": days,
        "truncated": truncated,
        "datalake_available": available,
        # The data lake did not answer: only the isolated (or in flight) containers, from the platform's own state.
        "data_incomplete": not available,
        "facets": facets,
    }


# ---------------------------------------------------------------------------- images


def _image_key(image: str | None) -> str:
    return image or ""


def images(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    days: int = DAYS,
    q: str | None = None,
    runtime: str | None = None,
    sort: str = "containers",
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """``GET /api/container-images``: per image of the window, its containers, hosts and detections, and how many of
    its containers are isolated now (also those seen before the window). The unknown image comes apart."""
    groups, truncated, available = _lake(image_scan, str(tenant_id), days, runtime=runtime)
    by_image: dict[str, dict[str, Any]] = {g["image"]: {**g, "isolated": 0, "isolated_hosts": set()} for g in groups}
    isolated = list(
        db.execute(
            select(ContainerIsolation).where(
                ContainerIsolation.tenant_id == tenant_id,
                ContainerIsolation.state == IsolationState.ISOLATED.value,
            )
        ).scalars()
    )
    if runtime is not None:
        isolated = [r for r in isolated if r.runtime in (None, runtime)]
    missing = [f"{r.device_id}/{r.container_id}" for r in isolated if not r.image]
    looked: dict[str, str | None] = {}
    if missing and available:
        found, _, _ = _lake(scan, str(tenant_id), MAX_DAYS, keys=missing[:SCAN_MAX], limit=SCAN_MAX)
        looked = {f"{s['device_id']}/{s['container_id']}": s["image"] for s in found}
    for r in isolated:
        key = _image_key(r.image or looked.get(f"{r.device_id}/{r.container_id}"))
        entry = by_image.get(key)
        if entry is None:
            # isolated, not seen in the window: still counted (the operator came for it)
            entry = by_image[key] = {
                "image": key,
                "containers": 0,
                "running": 0,
                "hosts": 0,
                "first_seen": None,
                "last_seen": None,
                "detections": 0,
                "runtimes": [],
                "isolated": 0,
                "isolated_hosts": set(),
            }
        entry["isolated"] += 1
        entry["isolated_hosts"].add(r.device_id)
        if r.runtime and r.runtime not in entry["runtimes"]:
            entry["runtimes"] = sorted([*entry["runtimes"], r.runtime])

    def view(e: dict[str, Any]) -> dict[str, Any]:
        return {
            "image": e["image"] or None,
            **split_image(e["image"]),
            "containers": e["containers"],
            "running": e["running"],
            # hosts of the window; a host seen only through an isolation outside it still counts
            "hosts": max(e["hosts"], len(e["isolated_hosts"])),
            "first_seen": iso(e["first_seen"]),
            "last_seen": iso(e["last_seen"]),
            "isolated": e["isolated"],
            "detections": e["detections"],
            "runtimes": e["runtimes"],
        }

    unknown = by_image.pop("", None)
    needle = (q or "").lower()
    items = [view(e) for e in by_image.values() if not needle or needle in e["image"].lower()]
    key = {
        "hosts": lambda i: (-i["hosts"], -i["containers"]),
        "detections": lambda i: (-i["detections"], -i["containers"]),
        "isolated": lambda i: (-i["isolated"], -i["containers"]),
        "last_seen": lambda i: (-_ts(i["last_seen"]), -i["containers"]),
    }.get(sort, lambda i: (-i["containers"], -i["hosts"]))
    items.sort(key=lambda i: (*key(i), i["image"]))
    return {
        "items": items[offset : offset + limit],
        "total": len(items),
        "limit": limit,
        "offset": offset,
        # The containers whose image the agent did not know, apart (null when none).
        "unknown": view(unknown) if unknown is not None and not needle else None,
        "window_days": days,
        "truncated": truncated,
        "datalake_available": available,
        "data_incomplete": not available,
    }


# ---------------------------------------------------------------------------- one host


def device_summary(db: Session, device: Device, days: int = DAYS) -> dict[str, Any]:
    """``GET /api/devices/{id}/containers/summary``: the host's containers at a glance (the overview card)."""
    rows = container_isolation.device_rows(db, device)
    seen: list[dict[str, Any]] = []
    truncated, available = False, True
    if (device.os or "linux") == "linux":
        seen, truncated, available = _lake(
            scan, str(device.tenant_id), days, device_ids=[str(device.id)], limit=DEVICE_SCAN_MAX
        )
    items = container_isolation.inventory(rows, seen)
    window = [i for i in items if i["first_seen"] is not None]
    images = Counter(i.get("image") or "" for i in window)
    running_by_image = Counter(i.get("image") or "" for i in window if i["running"] is True)
    pods = Counter((i.get("namespace") or "", i["pod"]) for i in window if i.get("pod"))
    last = max((i["last_seen"] for i in window if i.get("last_seen")), key=_ts, default=None)
    return {
        "window_days": days,
        "seen": len(window),
        "running": sum(1 for i in window if i["running"] is True),
        "isolated": sum(1 for r in rows if r.state == IsolationState.ISOLATED.value),
        "pending": sum(1 for r in rows if r.state in container_isolation.PENDING),
        "detections": sum(i.get("detections") or 0 for i in window),
        "last_seen": last,
        "runtimes": _counts([i.get("runtime") for i in window]),
        "images": [
            {"image": image or None, **split_image(image), "containers": n, "running": running_by_image.get(image, 0)}
            for image, n in sorted(images.items(), key=lambda kv: (kv[0] == "", -kv[1], kv[0]))[:SUMMARY_TOP]
        ],
        "image_count": len([i for i in images if i]),
        "namespaces": _counts([i.get("namespace") for i in window], SUMMARY_TOP),
        "pods": [
            {"namespace": ns or None, "pod": pod, "containers": n}
            for (ns, pod), n in sorted(pods.items(), key=lambda kv: (-kv[1], kv[0]))[:SUMMARY_TOP]
        ],
        "truncated": truncated,
        "datalake_available": available,
        "data_incomplete": not available,
        "container_isolation": container_isolation.summary(device),
    }
