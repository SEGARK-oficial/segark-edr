"""Container inventory of the fleet (openedr/container_inventory.py): the containers, their images and one host's
summary. Viewer and above; every query is scoped to the caller's tenant (Postgres filter and the data lake's row
policy)."""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from openedr import container_inventory as inv
from openedr.api.routes_devices import tenant_device
from openedr.api.security import Principal, current_principal
from openedr.db import get_db
from openedr.gateway.status_xml import CONTAINER_RUNTIME
from openedr.http import ApiError

router = APIRouter(prefix="/api", tags=["containers"])

Days = Annotated[int, Query(ge=1, le=inv.MAX_DAYS)]
Limit = Annotated[int, Query(ge=1, le=inv.PAGE_MAX)]
Offset = Annotated[int, Query(ge=0, le=inv.SCAN_MAX)]


def _text(value: str | None, name: str, max_len: int) -> str | None:
    if value is None or value == "":
        return None
    if len(value) > max_len or not value.isprintable():
        raise ApiError(400, "invalid_request", f"{name} must be printable and at most {max_len} characters")
    return value


def _runtime(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if not CONTAINER_RUNTIME.fullmatch(value):
        raise ApiError(400, "invalid_request", "runtime must be a runtime name (docker, containerd, cri-o, podman…)")
    return value


@router.get("/containers")
def list_containers(
    days: Days = inv.DAYS,
    q: str | None = None,
    device_id: uuid.UUID | None = None,
    image: str | None = None,
    runtime: str | None = None,
    namespace: str | None = None,
    state: inv.StateName | None = None,
    running: bool | None = None,
    sort: inv.SortName = "last_seen",
    limit: Limit = 100,
    offset: Offset = 0,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The containers the Linux agents saw in the window (``container_events``), one row per (host, container), with
    their network isolation; the isolated ones (or with an action in flight) also outside the window. ``image=-``:
    the containers without a known image. ``q`` searches the name, image, id, hostname and pod."""
    if device_id is not None:
        tenant_device(db, principal, device_id)  # 404 for a host of another tenant
    filters = inv.FleetFilters(
        q=_text(q, "q", 128),
        image=_text(image, "image", 256),
        runtime=_runtime(runtime),
        namespace=_text(namespace, "namespace", 256),
        state=state,
        running=running,
    )
    return inv.fleet(
        db, principal.tenant_id, days=days, device_id=device_id, filters=filters, sort=sort, limit=limit, offset=offset
    )


@router.get("/container-images")
def list_container_images(
    days: Days = inv.DAYS,
    q: str | None = None,
    runtime: str | None = None,
    sort: inv.ImageSortName = "containers",
    limit: Limit = 100,
    offset: Offset = 0,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Per image of the window: containers, running, hosts, first and last seen, isolated now, detections and
    runtimes. The containers without a known image come apart (``unknown``)."""
    return inv.images(
        db,
        principal.tenant_id,
        days=days,
        q=_text(q, "q", 128),
        runtime=_runtime(runtime),
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/devices/{device_id}/containers/summary")
def device_containers_summary(
    device_id: uuid.UUID,
    days: Days = inv.DAYS,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The host's containers at a glance (the overview card): running, seen in the window, isolated, runtimes, top
    images, namespaces and pods, last seen."""
    return inv.device_summary(db, tenant_device(db, principal, device_id), days)
