"""Fleet updates (``GET /api/updates/fleet``): where the tenant's endpoints stand against what their rings offer.

The operator's question is "is my fleet where the policy says it should be, and if not, what is holding it?", not
"which build is selected". One row per release ring and platform answers it from three sources that are never mixed:

* what the ring **offers** for the platform (``release_rings.resolve``: the version, since when, whether it is
  pinned, and what holds the next version back: the previous ring's gate or a missing base);
* what the endpoints **report** (``device_update_status`` and the ``<update>`` element of their status): how many run
  the offered version, how many are behind, ahead, or have not said, how many updates are failing, staged
  (``pendingVersion``) or deferred by their policy (window, schedule, pause), and how they are configured to update;
* whether they **talk at all** (presence): a host that stopped reporting is not "behind", it is silent, and it is
  counted apart.

Counts are the caller's tenant's (audit M2); the gates' platform-wide host counts are shown to platform administrators
only. One GROUP BY over the tenant's active devices, never the devices loaded one by one.
"""

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import and_, case, func, literal, select
from sqlalchemy.orm import Session

from openedr import device_health, release_rings
from openedr.agent_release import TARGETS, target_os
from openedr.api.routes_devices import (
    UPDATE_STATES,
    _online_expr,
    _ring_expr,
    _update_expr,
    update_classes,
    update_targets,
)
from openedr.api.security import Principal, current_principal
from openedr.db import get_db
from openedr.models import Device, DeviceState, DeviceUpdateStatus, ReleaseRingGroup
from openedr.timeutil import iso, utc_now

router = APIRouter(prefix="/api/updates", tags=["updates"])

DEFERRED = ("window", "scheduled", "paused")
MODES = ("auto", "scheduled", "paused")


def _empty() -> dict[str, Any]:
    return {
        "devices": 0,
        "states": dict.fromkeys(UPDATE_STATES, 0),
        "failing": 0,
        "staged": 0,
        "deferred": dict.fromkeys(DEFERRED, 0),
        "modes": {**dict.fromkeys(MODES, 0), "unreported": 0},
        "silent": 0,
        "not_following": 0,
        "last_reported_at": None,
    }


def _add(total: dict[str, Any], part: dict[str, Any]) -> None:
    for key in ("devices", "failing", "staged", "silent", "not_following"):
        total[key] += part[key]
    for key in ("states", "deferred", "modes"):
        for name, n in part[key].items():
            total[key][name] += n
    newest = [t for t in (total["last_reported_at"], part["last_reported_at"]) if t is not None]
    total["last_reported_at"] = max(newest) if newest else None


def _counts(db: Session, principal: Principal, now: datetime) -> dict[tuple[str, str], dict[str, Any]]:
    """Per (ring, target), the tenant's active devices folded by what they report. One aggregate."""
    tid = principal.tenant_id
    targets = update_targets(db, tid)
    assign = targets.assign
    assert assign is not None  # update_targets always resolves the assignments
    ring = _ring_expr(assign.default)
    target = case(*((release_rings.target_hosts(t), literal(t)) for t in TARGETS), else_=None)
    state = _update_expr(targets, update_classes(db, tid, targets))
    failing = func.coalesce(device_health.update_bad_expr(), False)
    staged = func.coalesce(DeviceUpdateStatus.pending_version, "") != ""
    deferred = func.coalesce(DeviceUpdateStatus.product_deferred, "")
    mode = func.coalesce(Device.status_snapshot["update"]["productMode"].astext, "")
    online = _online_expr(now)
    following = release_rings.effective_ring_expr(assign.default, assign.names) == ring
    rows = db.execute(
        select(
            ring,
            target,
            state,
            failing,
            staged,
            deferred,
            mode,
            online,
            following,
            func.count(),
            func.max(Device.last_status_at),
        )
        .select_from(Device)
        .outerjoin(DeviceUpdateStatus, DeviceUpdateStatus.device_id == Device.id)
        .outerjoin(
            ReleaseRingGroup,
            and_(ReleaseRingGroup.tenant_id == Device.tenant_id, ReleaseRingGroup.group_name == Device.group_name),
        )
        .where(Device.tenant_id == tid, Device.state == DeviceState.ACTIVE.value, Device.superseded_by.is_(None))
        .group_by(ring, target, state, failing, staged, deferred, mode, online, following)
    ).all()
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r, t, st, bad, pending, why, how, on, follows, n, newest in rows:
        if t is None:
            continue  # no architecture reported yet: it belongs to no release target
        cell = out.setdefault((str(r), str(t)), _empty())
        cell["devices"] += n
        cell["states"][st if st in UPDATE_STATES else "unknown"] += n
        cell["failing"] += n if bad else 0
        cell["staged"] += n if pending else 0
        if why in DEFERRED:
            cell["deferred"][why] += n
        cell["modes"][how if how in MODES else "unreported"] += n
        cell["silent"] += 0 if on else n
        cell["not_following"] += 0 if follows else n
        if newest is not None and (cell["last_reported_at"] is None or newest > cell["last_reported_at"]):
            cell["last_reported_at"] = newest
    return out


def _offer(rr: release_rings.RingRelease | None, platform_admin: bool) -> dict[str, Any]:
    """What the ring offers for a target, and what is holding the next version back."""
    release = rr.release if rr is not None and rr.release is not None and rr.release.withdrawn_at is None else None
    notes = list(rr.notes) if rr is not None else []
    gate = rr.gate if rr is not None else None
    return {
        "release": (
            {"id": str(release.id), "version": release.version, "channel": release.channel}
            if release is not None
            else None
        ),
        "since": iso(rr.since) if rr is not None and release is not None else None,
        "pinned": bool(rr and rr.pinned),
        "downgrade_until": iso(rr.downgrade_until) if rr is not None else None,
        "notes": notes,
        # The candidate waiting in the previous ring and why it has not moved here (verdict and blockers for every
        # administrator; the host counts behind them are platform-wide, so platform administrators only).
        "held": gate.view(platform_admin) if gate is not None else None,
    }


def _view(cell: dict[str, Any]) -> dict[str, Any]:
    return {**cell, "last_reported_at": iso(cell["last_reported_at"])}


@router.get("/fleet")
def fleet(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    """The tenant's fleet against its rings: per ring and platform, what is offered and where the endpoints are."""
    now = utc_now()
    res = release_rings.resolve(db, apply=False)
    counts = _counts(db, principal, now)
    admin = principal.user.is_platform_admin
    groups: dict[str, list[str]] = {}
    for g in db.execute(
        select(ReleaseRingGroup)
        .where(ReleaseRingGroup.tenant_id == principal.tenant_id)
        .order_by(ReleaseRingGroup.group_name)
    ).scalars():
        groups.setdefault(g.ring, []).append(g.group_name)
    total = _empty()
    rings = []
    for ring in res.rings:
        rows = []
        ring_total = _empty()
        for target in TARGETS:
            rr = res.get(target, ring.name)
            cell = counts.get((ring.name, target), _empty())
            offer = _offer(rr, admin)
            if cell["devices"] == 0 and offer["release"] is None:
                continue  # a platform this installation neither ships nor runs in this ring
            _add(ring_total, cell)
            rows.append({"target": target, "os": target_os(target), **offer, **_view(cell)})
        _add(total, ring_total)
        rings.append(
            {
                "name": ring.name,
                "position": ring.position,
                "is_default": ring.is_default,
                "description": ring.description,
                "soak_hours": ring.soak_hours,
                "min_healthy_pct": ring.min_healthy_pct,
                "auto_progress": ring.auto_progress,
                "groups": groups.get(ring.name, []),
                "targets": rows,
                **_view(ring_total),
            }
        )
    return {"generated_at": iso(now), "default": res.default, "rings": rings, "totals": _view(total)}
