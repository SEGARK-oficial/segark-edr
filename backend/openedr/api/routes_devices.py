"""Devices and response actions. Every query is scoped to the caller's tenant."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import BigInteger, ColumnElement, Select, and_, case, cast, func, literal, not_, or_, select, true
from sqlalchemy.orm import Session

from openedr import (
    agent_updates,
    app_control_native,
    audit,
    container_isolation,
    deregistration,
    device_activity,
    device_health,
    device_identity,
    device_users,
    file_transfers,
    prevention,
    release_rings,
    seats,
    second_approval,
    terminal,
)
from openedr import alerts as alert_rules
from openedr import presence as presence_rows
from openedr.actions import (
    OPERATOR_KINDS,
    RANSOMWARE_KINDS,
    UPLOAD_KINDS,
    agent_payload,
    network_block_ready,
    network_block_reason,
    notify_signer,
    on_created,
    platform_payload_code,
    platform_payload_error,
    public_payload,
    require_platform_payload,
    require_supported,
    supported_on,
    transition,
    validate_payload,
)
from openedr.agent_release import TARGETS as RELEASE_TARGETS
from openedr.agent_release import device_target, version_key
from openedr.api.paging import decode_cursor, encode_cursor, parse_time
from openedr.api.people import user_names
from openedr.api.routes_admin import page
from openedr.api.routes_cases import case_for_action, record_event
from openedr.api.security import Principal, current_principal, require_independent_approver, require_role
from openedr.db import get_db
from openedr.gateway.identity import MAX_TAGS, TAG_KEY_RE, revoke_sessions
from openedr.http import ApiError, client_ip
from openedr.models import (
    SEVERITY_RANK,
    Action,
    ActionEvent,
    ActionState,
    Alert,
    AlertStatus,
    Device,
    DeviceIdentity,
    DevicePresence,
    DeviceState,
    DeviceUpdateStatus,
    IsolationState,
    ReleaseRingGroup,
)
from openedr.policy.compiler import ChunkCache, compile_device, load_blocklist, load_policies
from openedr.settings import get_settings
from openedr.timeutil import iso, to_utc, utc_now

router = APIRouter(prefix="/api", tags=["devices"])
OPEN_ALERT_STATUSES = (AlertStatus.NEW.value, AlertStatus.IN_PROGRESS.value)
SEVERITY_BY_RANK = {rank: name for name, rank in SEVERITY_RANK.items()}
FACET_TOP = 20


def _online(device: Device) -> bool:
    """Heard from within the presence window, and not silenced (a silenced device is quiet past its threshold,
    openedr/silence.py, even when that is shorter than the window)."""
    if device.last_seen_at is None or device.state != DeviceState.ACTIVE.value or device_health.is_silenced(device):
        return False
    age = (utc_now() - to_utc(device.last_seen_at)).total_seconds()
    return age <= get_settings().presence_timeout_s


# Why a device cannot take a Live Response session now (contract §10.3), shown by the console.
PRESENCE_REASONS = {
    DeviceState.SUPERSEDED.value: "superseded",
    DeviceState.DEREGISTERED.value: "removed",
    DeviceState.REVOKED.value: "revoked",
    DeviceState.BLOCKED.value: "blocked",
}


def presence(device: Device, seen: DevicePresence | None, now: datetime | None = None) -> tuple[bool, str | None]:
    """Contract §10.3: ``(present, reason)``. Present = ``active`` and its agent reached for commands (poll
    or push stream: ``device_presence``, ``seen``) within ``command_presence_window_s``. Reasons:
    ``superseded``, ``removed``, ``revoked``, ``blocked``, ``never_polled`` or ``offline``."""
    reason = PRESENCE_REASONS.get(device.state)
    if reason is not None:
        return False, reason
    if device.state != DeviceState.ACTIVE.value:
        return False, "offline"
    last = presence_rows.command_contact(seen)
    if last is None:
        return False, "never_polled"
    age = ((now or utc_now()) - last).total_seconds()
    if age > get_settings().command_presence_window_s:
        return False, "offline"
    return True, None


UPDATE_STATES = ("outdated", "current", "ahead", "unknown")
PLATFORMS = ("linux", "windows")
# The update check of the device's last status (device_health.update_check): ``bad`` = never checked, no catalog for
# 72 h or failing; ``ok`` = every other device. The fleet view's "com falha" pivot, the same expression it counts.
UPDATE_CHECKS = ("bad", "ok")
# The states the SQL filter needs the version list of; any other reported version is "outdated".
_LISTED_STATES = ("current", "ahead")


@dataclass
class UpdateTargets:
    """What hosts should run (Onda 4 round 2, contract §16): per (ring, arch), the version of that ring's
    catalog (release_rings.resolve), and how the caller's tenant's devices map to rings."""

    by_key: dict[tuple[str, str], str] = field(default_factory=dict)
    assign: release_rings.Assignments | None = None

    def __bool__(self) -> bool:
        return bool(self.by_key)

    def ring_of(self, d: Device) -> str | None:
        return self.assign.ring_of(d) if self.assign is not None else None

    def target(self, d: Device) -> str | None:
        """The version the device's ring offers for its release target (the Linux architecture, or
        ``windows-x86_64``: the rings carry every target, ``agent_release.device_target``)."""
        ring = self.ring_of(d)
        key = device_target(d.os or "linux", d.arch)
        return self.by_key.get((ring, key)) if ring is not None and key is not None else None


def update_targets(db: Session, tenant_id: uuid.UUID | None = None) -> UpdateTargets:
    """Per (ring, arch), the agent version that ring's catalog lists (with one ring: the selection's)."""
    res = release_rings.resolve(db, apply=False)
    by_key = {(ring, arch): rr.release.version for (arch, ring), rr in res.by_key.items() if rr.release is not None}
    return UpdateTargets(by_key, release_rings.assignments(db, tenant_id))


def update_state(installed: str | None, target: str | None) -> str:
    """The installed version (the agent's ``<update agentVersion>``) against the one its ring's catalog lists
    for the device's architecture, in the signed-version order of ``agent_release.version_key`` (the order
    ``promote`` applies; ``+build`` ignored): lower = ``outdated``, equal = ``current``, higher = ``ahead``
    (after the ring went back: ``promote`` never downgrades without an authorisation, contract §8.8);
    ``unknown`` without either."""
    if not installed or target is None:
        return "unknown"
    have, want = version_key(installed), version_key(target)
    if have == want:
        return "current"
    return "ahead" if have > want else "outdated"


def update_classes(db: Session, tenant_id: uuid.UUID, targets: UpdateTargets) -> dict[tuple[str, str, str], list[str]]:
    """For the SQL filter and facets: per ``(ring, arch, state)`` of :data:`_LISTED_STATES`, the distinct
    installed versions of the tenant's devices in that state, classified by :func:`update_state` (the version
    order lives in Python only). One query over the distinct (ring inputs, version), not the devices."""
    if not targets:
        return {}
    rows = db.execute(
        select(Device.os, Device.arch, Device.release_ring, Device.group_name, DeviceUpdateStatus.installed_version)
        .join(Device, Device.id == DeviceUpdateStatus.device_id)
        .where(
            DeviceUpdateStatus.tenant_id == tenant_id,
            Device.tenant_id == tenant_id,
            DeviceUpdateStatus.installed_version.isnot(None),
            Device.arch.isnot(None),
        )
        .distinct()
    ).all()
    out: dict[tuple[str, str, str], set[str]] = {}
    for os_name, arch, own_ring, group, installed in rows:
        probe = Device(tenant_id=tenant_id, os=os_name, arch=arch, release_ring=own_ring, group_name=group)
        ring = targets.ring_of(probe)
        key = device_target(os_name or "linux", arch)
        if ring is None or key is None or (ring, key) not in targets.by_key:
            continue
        state = update_state(installed, targets.by_key[(ring, key)])
        if state in _LISTED_STATES:
            out.setdefault((ring, key, state), set()).add(installed)
    return {k: sorted(v) for k, v in out.items()}


def update_view(
    d: Device, status: DeviceUpdateStatus | None, targets: UpdateTargets, detail: bool = False
) -> dict[str, Any]:
    installed = status.installed_version if status else None
    # Onda 4 (F12 §1/§6): a host whose update check is bad (never checked, no catalog for 72 h, failing) is
    # "outdated" whatever its version says: it is not getting updates. The same rule as _update_expr.
    check = device_health.update_check(d)
    target = targets.target(d)
    state = "outdated" if check.state == device_health.BAD else update_state(installed, target)
    ring, how = targets.assign.source_of(d) if targets.assign is not None else (None, None)
    view: dict[str, Any] = {
        "state": state,
        "installed_version": installed,
        "target_version": target,
        # Contract §16: the device's release ring and where it comes from (device | group | default), and the
        # ring whose catalog the agent last read (None: the ring-less URL, or an agent before §16).
        "ring": ring,
        "ring_source": how,
        "reported_ring": status.ring if status else None,
        # Audit M3: the ring whose catalog the agent really reads (an agent before §16 assigned to another ring
        # still reads the ring-less URL, the default ring's: "segue o catálogo padrão" on the console).
        "effective_ring": targets.assign.effective_of(d) if targets.assign is not None else None,
        "pending_version": status.pending_version if status else None,
        "last_result": status.last_result if status else None,
        "health": {"state": check.state, "codes": check.codes},
    }
    if detail:
        view.update(
            {
                "content_sequence": status.content_sequence if status else None,
                "content": (status.content or {}) if status else {},
                "last_check_at": iso(status.last_check_at) if status else None,
                "last_error": status.last_error if status else None,
                "last_error_at": iso(status.last_error_at) if status else None,
                "reported_at": iso(status.reported_at) if status else None,
                # Onda 4 health attributes (contract §8.6), as the check read them from the last status;
                # None from an agent that does not send them.
                "last_success_at": _unix_iso(check.metrics.get("lastSuccess")),
                "fail_streak": check.metrics.get("failStreak"),
                "install_fail_streak": check.metrics.get("installFailStreak"),
                "product_mode": check.metrics.get("productMode"),
                # Why the product was deferred in the last run, and the last "Atualizar agora" (contract §8.6).
                "product_deferred": status.product_deferred if status else None,
                "update_now": status.update_now if status else None,
            }
        )
    return view


def _unix_iso(value: Any) -> str | None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return None
    try:
        return iso(datetime.fromtimestamp(value, UTC))
    except (ValueError, OverflowError, OSError):
        return None


def _update_rows(db: Session, tenant_id: uuid.UUID, ids: list[uuid.UUID]) -> dict[uuid.UUID, DeviceUpdateStatus]:
    if not ids:
        return {}
    rows = db.execute(
        select(DeviceUpdateStatus).where(
            DeviceUpdateStatus.tenant_id == tenant_id, DeviceUpdateStatus.device_id.in_(ids)
        )
    ).scalars()
    return {r.device_id: r for r in rows}


def device_view(
    d: Device,
    detail: bool = False,
    *,
    now: datetime | None = None,
    open_alerts: dict[str, Any] | None = None,
    update: dict[str, Any] | None = None,
    seen: DevicePresence | None = None,
    fim_expected: bool = False,
    feeds_published: "frozenset[str] | device_health.PublishedContent" = frozenset(),
    identity: DeviceIdentity | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """``seen``: the device's ``device_presence`` row (None = it never fetched commands). ``identity``: its
    ``device_identity`` row (detail only; None = legacy device without a key). ``extra``: detail-only fields the
    caller computed with the database (prevention indicator, crash peers). ``feeds_published``:
    device_health.published_feeds (the ``av_content`` check)."""
    now = now or utc_now()
    health = device_health.evaluate(
        d, now, get_settings().presence_timeout_s, fim_expected=fim_expected, feeds_published=feeds_published
    )
    present, presence_reason = presence(d, seen, now)
    view: dict[str, Any] = {
        "id": str(d.id),
        "hostname": d.hostname,
        "state": d.state,
        # The agent asked to deregister without a proof the platform could verify (openedr/deregistration.py):
        # not null = an administrator must confirm or dismiss it (``/devices/{id}/deregister/confirm|dismiss``).
        "deregister_requested_at": iso(d.deregister_requested_at),
        "online": _online(d),
        # Contract §10.3: Live Response only for a present device; the reason otherwise.
        "present": present,
        "presence_reason": presence_reason,
        # The agent's last command poll or open push stream (device_presence), as before migration 0020.
        "last_command_poll_at": iso(presence_rows.command_contact(seen)),
        "group": d.group_name,
        "tags": d.tags,
        "agent_version": d.agent_version,
        "arch": d.arch,
        "os": d.os,
        "os_version": d.os_version,
        "os_name": d.os_name,
        "kernel_version": d.kernel_version,
        "isolation_state": d.isolation_state,
        "isolation_changed_at": iso(d.isolation_changed_at),
        # Network isolation of single containers (Linux agents that announce it; openedr/container_isolation.py).
        "container_isolation": container_isolation.summary(d),
        "enrolled_at": iso(d.enrolled_at),
        "last_seen_at": iso(d.last_seen_at),
        "last_status_at": iso(d.last_status_at),
        # The account most recently seen logged in (openedr/device_users.py); null = no logon seen yet.
        "last_user": device_users.last_user(d),
        "possible_clone_of": str(d.possible_clone_of) if d.possible_clone_of else None,
        "superseded_by": str(d.superseded_by) if d.superseded_by else None,
        "health": health.view(now) if detail else health.summary(),
        # Sensor silenced (openedr/silence.py): the console's "Silenciado" badge and "desde HH:MM".
        "silenced": device_health.is_silenced(d),
        "silenced_since": iso(d.silenced_since) if device_health.is_silenced(d) else None,
        "silenced_kind": d.silenced_kind if device_health.is_silenced(d) else None,
        "silence_alert_id": str(d.silence_alert_id) if d.silence_alert_id and device_health.is_silenced(d) else None,
    }
    if open_alerts is not None:
        view["open_alerts"] = open_alerts
    if update is not None:
        view["update"] = update
    if extra:
        view.update(extra)
    if detail:
        view["status"] = d.status_snapshot
        view["cloud_provider"] = d.cloud_provider
        view["instance_id"] = d.instance_id
        # Agent package D: proof of possession on session refresh and the clone verdict.
        view["identity"] = device_identity.view(identity)
        # Contract §12.1: what the agent reported in its last computerStatus (validated by the gateway).
        snap = d.status_snapshot or {}
        view["ip_addresses"] = [a for a in snap.get("ipAddresses") or [] if isinstance(a, str)]
        view["mac_addresses"] = [a for a in snap.get("macAddresses") or [] if isinstance(a, str)]
        # Windows com o controle de aplicativos do próprio sistema: fase, negações e o que ele não aplica.
        view["app_control_native"] = app_control_native.report(d)
        view["is_server"] = (
            d.is_server
            if d.is_server is not None
            else (snap.get("isServer") if isinstance(snap.get("isServer"), bool) else None)
        )
    return view


def tenant_device(db: Session, principal: Principal, device_id: uuid.UUID, lock: bool = False) -> Device:
    """The caller's device; 404 for another tenant's, an unknown or a deleted one (openedr/deletion.py: a deleted
    device answers exactly like an unknown id, on every route that names it)."""
    query = select(Device).where(Device.id == device_id, Device.tenant_id == principal.tenant_id, Device.visible())
    if lock:
        query = query.with_for_update()
    device = db.execute(query).scalar_one_or_none()
    if device is None:
        raise ApiError(404, "not_found", "device not found")
    return device


def detection_device(db: Session, principal: Principal, device_id: uuid.UUID) -> Device:
    """The device of a visible detection, deleted or not: a deleted device's detections stay in the queue and their
    story still reads the device's telemetry (the data lake keeps it). Never a route that names the device itself."""
    device = db.execute(
        select(Device).where(Device.id == device_id, Device.tenant_id == principal.tenant_id)
    ).scalar_one_or_none()
    if device is None:
        raise ApiError(404, "not_found", "device not found")
    return device


# ------------------------------------------------------------------------------ list, filters, facets


def _csv(value: str | None, allowed: tuple[str, ...], name: str) -> list[str]:
    items = [v.strip() for v in (value or "").split(",") if v.strip()]
    bad = [v for v in items if v not in allowed]
    if bad:
        raise ApiError(400, "invalid_request", f"unknown {name}: {', '.join(bad[:5])}")
    return items


def _text_param(value: str | None, name: str, max_len: int) -> str | None:
    if value is None or value == "":
        return None
    if len(value) > max_len or not value.isprintable():
        raise ApiError(400, "invalid_request", f"{name} must be printable and at most {max_len} characters")
    return value


@dataclass
class DeviceFilters:
    """Validated list filters. Each one is also a facet (see :func:`device_facets`)."""

    states: list[str] = field(default_factory=list)
    health: list[str] = field(default_factory=list)
    online: bool | None = None
    isolation: list[str] = field(default_factory=list)
    os: str | None = None
    platform: list[str] = field(default_factory=list)  # linux | windows (Device.os, contract C4)
    group: str | None = None
    agent_version: str | None = None
    tag: tuple[str, str | None] | None = None
    q: str | None = None
    include_superseded: bool = False
    update: list[str] = field(default_factory=list)  # outdated | current | ahead | unknown
    # The release ring the device is assigned to (its own, its group's or the default): the fleet view's pivot.
    ring: str | None = None
    # The release target (the Linux architecture, or ``windows-x86_64``: agent_release.TARGETS), as the fleet view
    # groups its rows (release_rings.target_hosts), so a platform pivot opens exactly the hosts it counted.
    target: str | None = None
    update_check: str | None = None  # bad | ok (UPDATE_CHECKS)
    user: str | None = None  # an account seen logged in on the device: "name" or "domain\\name"
    # Lookups (API v1, a SOAR starts from what the alert says): the exact hostname (case-insensitive) and an
    # address the agent reports on its interfaces (``ipAddresses``) or the source address the platform last saw.
    hostname: str | None = None
    ip: str | None = None
    # Per (ring, arch), the version that ring's catalog lists, and the reported versions per (ring, arch, state)
    # (update_classes): filled by the route, from the database.
    targets: UpdateTargets = field(default_factory=UpdateTargets)
    classes: dict[tuple[str, str, str], list[str]] = field(default_factory=dict)
    # The AV content the platform publishes (device_health.published_feeds: feeds slots, and per ring what the
    # Windows catalog lists): filled by the route, so the health filter, the sort and the facet judge av_content
    # exactly like the rows on screen.
    feeds: "frozenset[str] | device_health.PublishedContent" = frozenset()


def device_filters(
    state: str | None = None,
    health: str | None = None,
    online: bool | None = None,
    isolation: str | None = None,
    os: str | None = None,
    group: str | None = None,
    agent_version: str | None = None,
    tag: str | None = None,
    q: str | None = None,
    include_superseded: bool = False,
    update: str | None = None,
    platform: str | None = None,
    ring: str | None = None,
    user: str | None = None,
    target: str | None = None,
    update_check: str | None = None,
    hostname: str | None = None,
    ip: str | None = None,
) -> DeviceFilters:
    """FastAPI dependency shared by the list and the facets."""
    if ip:
        try:
            ip = str(ip_address(ip.strip()))
        except ValueError as exc:
            raise ApiError(400, "invalid_request", "ip must be an IPv4 or IPv6 address") from exc
    parsed_tag: tuple[str, str | None] | None = None
    if tag:
        key, sep, value = tag.partition(":")
        if not TAG_KEY_RE.match(key) or len(value) > 128 or not value.isprintable():
            raise ApiError(400, "invalid_request", "tag must be key or key:value")
        parsed_tag = (key, value if sep else None)
    if target not in (None, "", *RELEASE_TARGETS):
        raise ApiError(400, "invalid_request", f"target must be one of {', '.join(RELEASE_TARGETS)}")
    if update_check not in (None, "", *UPDATE_CHECKS):
        raise ApiError(400, "invalid_request", f"update_check must be one of {', '.join(UPDATE_CHECKS)}")
    return DeviceFilters(
        states=_csv(state, tuple(s.value for s in DeviceState), "state"),
        health=_csv(health, device_health.STATES, "health"),
        online=online,
        isolation=_csv(isolation, tuple(s.value for s in IsolationState), "isolation"),
        os=_text_param(os, "os", 255),
        group=_text_param(group, "group", 128),
        agent_version=_text_param(agent_version, "agent_version", 64),
        tag=parsed_tag,
        q=(q or "")[:64] or None,
        include_superseded=include_superseded,
        update=_csv(update, UPDATE_STATES, "update"),
        platform=_csv(platform, PLATFORMS, "platform"),
        ring=_ring_param(ring),
        user=_text_param(user, "user", 256),
        target=target or None,
        update_check=update_check or None,
        hostname=_text_param(hostname, "hostname", 255),
        ip=ip or None,
    )


def _ring_param(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if not release_rings.valid_ring(value):
        raise ApiError(400, "invalid_request", "ring must be a release ring name")
    return value


def _health_expr(
    now: datetime, feeds: "frozenset[str] | device_health.PublishedContent" = frozenset()
) -> ColumnElement[str]:
    return device_health.state_expr(now, get_settings().presence_timeout_s, feeds)


def _online_expr(now: datetime) -> ColumnElement[bool]:
    cutoff = now - timedelta(seconds=get_settings().presence_timeout_s)
    return and_(
        Device.state == DeviceState.ACTIVE.value,
        Device.last_seen_at.isnot(None),
        Device.last_seen_at >= cutoff,
        not_(device_health.silenced_expr()),
    )


def _ring_expr(default: str) -> ColumnElement[str]:
    """SQL twin of ``release_rings.Assignments.ring_of``: the device's own ring, else its group's, else the
    default (the foreign keys keep both names valid)."""
    group_ring = (
        select(ReleaseRingGroup.ring)
        .where(ReleaseRingGroup.tenant_id == Device.tenant_id, ReleaseRingGroup.group_name == Device.group_name)
        .correlate(Device)
        .scalar_subquery()
    )
    return func.coalesce(Device.release_ring, group_ring, literal(default))


def _update_expr(targets: UpdateTargets, classes: dict[tuple[str, str, str], list[str]]) -> ColumnElement[str]:
    """SQL twin of :func:`update_view`'s ``state``: a bad update check is ``outdated`` (Onda 4); otherwise
    :func:`update_state` against the device's ring's version, where the versions in ``classes``
    (update_classes) were classified in Python with ``version_key`` and every other reported version of a
    (ring, arch) with a target is older."""
    installed = (
        select(DeviceUpdateStatus.installed_version)
        .where(DeviceUpdateStatus.device_id == Device.id)
        .correlate(Device)
        .scalar_subquery()
    )
    failing = device_health.update_bad_expr()
    if not targets or targets.assign is None:
        return case((failing, literal("outdated")), else_=literal("unknown"))
    ring = _ring_expr(targets.assign.default)
    target = case(
        *(
            (and_(ring == r, release_rings.target_hosts(arch)), literal(v))
            for (r, arch), v in sorted(targets.by_key.items())
        ),
        else_=None,
    )
    listed = [
        (and_(ring == r, release_rings.target_hosts(arch), installed.in_(versions)), literal(state))
        for (r, arch, state), versions in sorted(classes.items())
        if (r, arch) in targets.by_key and versions
    ]
    return case(
        (failing, literal("outdated")),
        (installed.is_(None), literal("unknown")),
        (target.is_(None), literal("unknown")),
        *listed,
        else_=literal("outdated"),
    )


def _conditions(
    f: DeviceFilters, tenant_id: uuid.UUID, now: datetime, skip: str | None = None
) -> list[ColumnElement[bool]]:
    """WHERE clauses for the filters; ``skip`` leaves one facet's own filter out (disjunctive facets)."""
    where: list[ColumnElement[bool]] = [Device.tenant_id == tenant_id, Device.visible()]
    if not f.include_superseded:
        where.append(Device.superseded_by.is_(None))
    if f.states and skip != "state":
        where.append(Device.state.in_(f.states))
    if f.health and skip != "health":
        where.append(_health_expr(now, f.feeds).in_(f.health))
    if f.online is not None and skip != "online":
        where.append(_online_expr(now) if f.online else not_(_online_expr(now)))
    if f.isolation and skip != "isolation":
        where.append(Device.isolation_state.in_(f.isolation))
    if f.os and skip != "os":
        where.append(Device.os_name == f.os)
    if f.platform and skip != "platform":
        where.append(Device.os.in_(f.platform))
    if f.group and skip != "group":
        where.append(Device.group_name == f.group)
    if f.agent_version and skip != "agent_version":
        where.append(Device.agent_version == f.agent_version)
    if f.update and skip != "update":
        where.append(_update_expr(f.targets, f.classes).in_(f.update))
    if f.ring and skip != "ring":
        # An unknown ring name matches nothing (the route fills ``targets``; without it the default is the fallback).
        default = f.targets.assign.default if f.targets.assign is not None else "broad"
        where.append(_ring_expr(default) == f.ring)
    if f.target:
        where.append(release_rings.target_hosts(f.target))
    if f.update_check:
        bad = func.coalesce(device_health.update_bad_expr(), False)
        where.append(bad if f.update_check == "bad" else not_(bad))
    if f.tag and skip != "tag":
        key, value = f.tag
        where.append(Device.tags.has_key(key) if value is None else Device.tags.contains({key: value}))
    if f.user:
        where.append(Device.id.in_(device_users.devices_of(tenant_id, f.user)))
    if f.hostname:
        where.append(func.lower(Device.hostname) == f.hostname.lower())
    if f.ip:
        where.append(or_(Device.last_ip == f.ip, Device.status_snapshot.contains({"ipAddresses": [f.ip]})))
    if f.q:
        needle = f.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        # The search box finds an endpoint by its name or by who was last logged in on it.
        where.append(
            or_(
                Device.hostname.ilike(f"%{needle}%", escape="\\"),
                Device.last_user.ilike(f"%{needle}%", escape="\\"),
            )
        )
    return where


SORTS = ("hostname", "-last_seen", "health")


def _open_alerts(db: Session, tenant_id: uuid.UUID, device_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
    """Open alert count and worst severity per device, in one query for the whole page."""
    if not device_ids:
        return {}
    rows = db.execute(
        select(Alert.device_id, func.count(), func.max(Alert.severity_rank))
        .where(Alert.tenant_id == tenant_id, Alert.device_id.in_(device_ids), Alert.status.in_(OPEN_ALERT_STATUSES))
        .group_by(Alert.device_id)
    ).all()
    return {d: {"count": n, "max_severity": SEVERITY_BY_RANK.get(rank, "unknown")} for d, n, rank in rows}


@router.get("/devices")
def list_devices(
    limit: int = 50,
    offset: int = 0,
    sort: str = "hostname",
    filters: DeviceFilters = Depends(device_filters),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    if sort not in SORTS:
        raise ApiError(400, "invalid_request", f"sort must be one of {', '.join(SORTS)}")
    now = utc_now()
    filters.targets = update_targets(db, principal.tenant_id)
    filters.feeds = device_health.published_feeds(db)
    if filters.update:
        filters.classes = update_classes(db, principal.tenant_id, filters.targets)
    base = select(Device).where(*_conditions(filters, principal.tenant_id, now))
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    if sort == "-last_seen":
        order: list[Any] = [Device.last_seen_at.desc().nulls_last(), Device.hostname, Device.id]
    elif sort == "health":
        order = [device_health.rank_expr(_health_expr(now, filters.feeds)), Device.hostname, Device.id]
    else:
        order = [Device.hostname, Device.id]
    rows = db.execute(base.order_by(*order).limit(limit).offset(offset)).scalars().all()
    empty = {"count": 0, "max_severity": None}
    alerts = _open_alerts(db, principal.tenant_id, [d.id for d in rows])
    updates = _update_rows(db, principal.tenant_id, [d.id for d in rows])
    seen = presence_rows.rows(db, [d.id for d in rows])
    fim_expected = device_health.fim_expected_ids(db, [d.id for d in rows])
    return {
        "items": [
            device_view(
                d,
                now=now,
                open_alerts=alerts.get(d.id, empty),
                update=update_view(d, updates.get(d.id), filters.targets),
                seen=seen.get(d.id),
                fim_expected=d.id in fim_expected,
                feeds_published=filters.feeds,
            )
            for d in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _counts(db: Session, query: Select[Any]) -> list[dict[str, Any]]:
    return [{"value": v, "count": n} for v, n in db.execute(query).all() if v is not None and v != ""]


def _zero_filled(found: list[dict[str, Any]], domain: tuple[str, ...]) -> list[dict[str, Any]]:
    counts = {f["value"]: f["count"] for f in found}
    return [{"value": v, "count": counts.get(v, 0)} for v in domain]


@router.get("/devices/facets")
def device_facets(
    filters: DeviceFilters = Depends(device_filters),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Counts per value of each filter, within the other filters (the facet panel).

    A constant number of GROUP BY queries (one per facet), whatever the number of devices."""
    now = utc_now()
    tid = principal.tenant_id
    filters.targets = update_targets(db, tid)
    filters.classes = update_classes(db, tid, filters.targets)
    filters.feeds = device_health.published_feeds(db)

    def grouped(column: ColumnElement[Any], skip: str, top: bool = False) -> list[dict[str, Any]]:
        sub = select(column.label("v")).where(*_conditions(filters, tid, now, skip)).subquery()
        query = select(sub.c.v, func.count()).group_by(sub.c.v).order_by(func.count().desc(), sub.c.v)
        return _counts(db, query.limit(FACET_TOP) if top else query)

    online = grouped(_online_expr(now), "online")
    tag_rows = select(Device.tags).where(*_conditions(filters, tid, now, "tag")).subquery()
    kv = func.jsonb_each_text(tag_rows.c.tags).table_valued("key", "value").lateral("kv")
    tags = db.execute(
        select(kv.c.key, kv.c.value, func.count())
        .select_from(tag_rows)
        .join(kv, true())
        .group_by(kv.c.key, kv.c.value)
        .order_by(func.count().desc(), kv.c.key, kv.c.value)
        .limit(FACET_TOP)
    ).all()
    total = db.execute(
        select(func.count()).select_from(select(Device.id).where(*_conditions(filters, tid, now)).subquery())
    ).scalar_one()
    return {
        "total": total,
        "facets": {
            "health": _zero_filled(grouped(_health_expr(now, filters.feeds), "health"), device_health.STATES),
            "online": [
                {"value": v, "count": next((f["count"] for f in online if f["value"] is flag), 0)}
                for v, flag in (("true", True), ("false", False))
            ],
            "state": _zero_filled(grouped(Device.state, "state"), tuple(s.value for s in DeviceState)),
            "isolation": _zero_filled(
                grouped(Device.isolation_state, "isolation"), tuple(s.value for s in IsolationState)
            ),
            "os": grouped(Device.os_name, "os", top=True),
            "platform": _zero_filled(grouped(Device.os, "platform"), PLATFORMS),
            "group": grouped(Device.group_name, "group", top=True),
            "agent_version": grouped(Device.agent_version, "agent_version", top=True),
            "update": _zero_filled(grouped(_update_expr(filters.targets, filters.classes), "update"), UPDATE_STATES),
            "tag": [{"value": f"{k}:{v}", "count": n} for k, v, n in tags],
        },
    }


def _device_alert_summary(db: Session, device: Device) -> dict[str, Any]:
    by_severity = dict(
        db.execute(
            select(Alert.severity, func.count())
            .where(
                Alert.tenant_id == device.tenant_id,
                Alert.device_id == device.id,
                Alert.status.in_(OPEN_ALERT_STATUSES),
            )
            .group_by(Alert.severity)
        ).all()
    )
    worst = db.execute(
        select(Alert.id, Alert.title, Alert.severity, Alert.last_seen)
        .where(
            Alert.tenant_id == device.tenant_id,
            Alert.device_id == device.id,
            Alert.status.in_(OPEN_ALERT_STATUSES),
        )
        .order_by(Alert.severity_rank.desc(), Alert.last_seen.desc())
        .limit(1)
    ).first()
    return {
        "count": sum(by_severity.values()),
        "by_severity": by_severity,
        "max_severity": worst.severity if worst else None,
        "top": (
            {"id": str(worst.id), "title": worst.title, "severity": worst.severity, "last_seen": iso(worst.last_seen)}
            if worst
            else None
        ),
    }


# Crash reporting (agent docs/contratos/crash-reporting.md §3): the same panic on several hosts. The agent reports
# its newest panic only, so a device counts in the group of that one.
CRASH_GROUP_KEYS = ("lastComponent", "lastVersion", "lastLocation")
CRASH_GROUPS_TOP = 50


def _crash_key(element: str) -> ColumnElement[Any]:
    return Device.status_snapshot["crashes"][element].astext


def _crash_where(tenant_id: uuid.UUID) -> list[ColumnElement[bool]]:
    count = _crash_key("count")
    return [
        Device.tenant_id == tenant_id,
        Device.superseded_by.is_(None),
        Device.visible(),
        case((count.op("~")("^[0-9]{1,18}$"), cast(count, BigInteger)), else_=0) > 0,
        _crash_key("lastComponent").isnot(None),
    ]


def crash_peers(db: Session, device: Device) -> int | None:
    """Devices of the tenant (this one included) whose newest panic has the same component, version and location;
    None when this device reports none."""
    crashes = (device.status_snapshot or {}).get("crashes")
    count = crashes.get("count") if isinstance(crashes, dict) else None
    if not isinstance(count, str) or not count.isascii() or not count.isdigit() or int(count) == 0:
        return None
    if not isinstance(crashes.get("lastComponent"), str):
        return None
    where = _crash_where(device.tenant_id)
    for key in CRASH_GROUP_KEYS:
        value = crashes.get(key)
        where.append(_crash_key(key) == value if isinstance(value, str) else _crash_key(key).is_(None))
    return db.execute(select(func.count()).select_from(Device).where(*where)).scalar_one()


@router.get("/devices/crash-groups")
def crash_groups(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    """The agents' newest panics grouped by component, version and location, most devices first."""
    keys = [_crash_key(k).label(k) for k in CRASH_GROUP_KEYS]
    last_at = _crash_key("lastAt")
    rows = db.execute(
        select(
            *keys,
            func.count().label("devices"),
            func.max(case((last_at.op("~")("^[0-9]{1,12}$"), cast(last_at, BigInteger)), else_=None)),
        )
        .where(*_crash_where(principal.tenant_id))
        .group_by(*keys)
        .order_by(func.count().desc(), *keys)
        .limit(CRASH_GROUPS_TOP)
    ).all()
    return {
        "items": [
            {
                "component": component,
                "version": version,
                "location": location,
                "devices": devices,
                "last_at": _unix_iso(newest) if newest else None,
            }
            for component, version, location, devices, newest in rows
        ]
    }


@router.get("/devices/{device_id}")
def get_device(
    device_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id)
    status = _update_rows(db, principal.tenant_id, [device.id]).get(device.id)
    upd = update_view(device, status, update_targets(db, principal.tenant_id), detail=True)
    # The ``behavior-rules`` channel for a Linux host: its announced scale, the pack its ring offers and why a newer
    # one is held back (agent_updates.rules_delivery). Absent without a pack of the channel or on Windows.
    rules = agent_updates.rules_delivery(db, device)
    if rules is not None:
        upd["behavior_rules"] = rules
    return device_view(
        device,
        detail=True,
        open_alerts=_device_alert_summary(db, device),
        update=upd,
        seen=db.get(DevicePresence, device.id),
        fim_expected=device.id in device_health.fim_expected_ids(db, [device.id]),
        feeds_published=device_health.published_feeds(db),
        identity=db.get(DeviceIdentity, device.id),
        extra={
            "prevention": prevention.device_prevention(db, device),
            "crash_peers": crash_peers(db, device),
        },
    )


@router.get("/devices/{device_id}/containers")
def device_containers(
    device_id: uuid.UUID,
    days: Annotated[int, Query(ge=1, le=30)] = container_isolation.INVENTORY_DAYS,
    limit: Annotated[int, Query(ge=1, le=container_isolation.INVENTORY_MAX)] = container_isolation.INVENTORY_MAX,
    state: Literal["isolated"] | None = None,
    running: bool | None = None,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The containers the agent saw on the device in the window (``container_events``: latest name and image, first
    and last seen, running by the last lifecycle op; pod and namespace from its detections) with their network
    isolation state (``container_isolation``; isolated ones are listed also outside the window). If the data lake
    is unavailable the isolation rows still come back (``datalake_available`` false)."""
    device = tenant_device(db, principal, device_id)
    rows = container_isolation.device_rows(db, device)
    seen: list[dict[str, Any]] = []
    truncated, available = False, True
    if (device.os or "linux") == "linux":
        try:
            seen, truncated = container_isolation.seen_containers(str(principal.tenant_id), str(device.id), days, limit)
        except ApiError as exc:
            if exc.status != 503:
                raise
            available = False
    items = container_isolation.inventory(rows, seen, state=state, running=running)
    holding = sum(1 for r in rows if r.state in container_isolation.HOLDING)
    return {
        "items": items,
        "window_days": days,
        "truncated": truncated,
        "datalake_available": available,
        "isolated_count": holding,
        "container_isolation": container_isolation.summary(device),
    }


@router.get("/devices/{device_id}/users")
def device_logged_users(
    device_id: uuid.UUID,
    limit: Annotated[int, Query(ge=1, le=device_users.MAX_USERS)] = 50,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The accounts seen logged in on the device, most recent first (openedr/device_users.py): what the agent's
    session telemetry said, with the times. Never a live session list."""
    device = tenant_device(db, principal, device_id)
    return {"last_user": device_users.last_user(device), "os": device.os, **device_users.users(db, device, limit)}


@router.get("/devices/{device_id}/activity")
def device_activity_list(
    device_id: uuid.UUID,
    limit: Annotated[int, Query(ge=1, le=device_activity.MAX_PAGE)] = 50,
    kind: Literal["install_window", "authorized_stop"] | None = None,
    cursor: Annotated[str | None, Query(max_length=400)] = None,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The agent's lifecycle notices on the device, newest first (openedr/device_activity.py): the authorized install
    window and the stops the platform confirmed, which are the device's activity and not alerts."""
    device = tenant_device(db, principal, device_id)
    after = None
    if values := decode_cursor(cursor, 2):
        at = parse_time(values[0], "cursor")
        try:
            last = uuid.UUID(values[1])
        except ValueError as exc:
            raise ApiError(400, "invalid_cursor", "malformed cursor") from exc
        if at is None:
            raise ApiError(400, "invalid_cursor", "malformed cursor")
        after = (at, last)
    rows, more = device_activity.device_page(db, principal.tenant_id, device.id, limit, after, kind)
    next_cursor = encode_cursor(iso(rows[-1].observed_at), str(rows[-1].id)) if more and rows else None
    return {"items": [device_activity.view(r) for r in rows], "next_cursor": next_cursor}


class DevicePatch(BaseModel):
    group: str | None = Field(default=None, min_length=1, max_length=128)
    tags: dict[str, str] | None = None

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return None if value is None else _check_tags(value)


@router.patch("/devices/{device_id}")
def patch_device(
    device_id: uuid.UUID,
    body: DevicePatch,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id, lock=True)
    if body.group is not None:
        device.group_name = body.group
    if body.tags is not None:
        device.tags = body.tags
    if body.group is not None or body.tags is not None:
        db.flush()
        compile_device(db, device)  # group and tag targets (policy first match)
    audit.record(
        db,
        action="device.update",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=client_ip(request),
        detail=body.model_dump(exclude_none=True),
    )
    db.commit()
    return device_view(
        device,
        detail=True,
        seen=db.get(DevicePresence, device.id),
        fim_expected=device.id in device_health.fim_expected_ids(db, [device.id]),
        feeds_published=device_health.published_feeds(db),
        identity=db.get(DeviceIdentity, device.id),
    )


def _check_tags(value: dict[str, str]) -> dict[str, str]:
    if len(value) > MAX_TAGS:
        raise ValueError(f"at most {MAX_TAGS} tags")
    for k, v in value.items():
        if not TAG_KEY_RE.match(k) or len(v) > 128 or not v.isprintable():
            raise ValueError("invalid tag")
    return value


BULK_MAX = 200


class DeviceBulkUpdate(BaseModel):
    device_ids: list[uuid.UUID] = Field(min_length=1, max_length=BULK_MAX)
    group: str | None = Field(default=None, min_length=1, max_length=128)
    add_tags: dict[str, str] | None = None
    remove_tags: list[str] | None = Field(default=None, max_length=MAX_TAGS)

    @field_validator("add_tags")
    @classmethod
    def _add(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        return None if value is None else _check_tags(value)

    @field_validator("remove_tags")
    @classmethod
    def _remove(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and not all(TAG_KEY_RE.match(k) for k in value):
            raise ValueError("invalid tag key")
        return value

    @model_validator(mode="after")
    def _something(self) -> "DeviceBulkUpdate":
        if self.group is None and not self.add_tags and not self.remove_tags:
            raise ValueError("give group, add_tags or remove_tags")
        return self


def _locked_devices(db: Session, principal: Principal, ids: list[uuid.UUID]) -> list[Device]:
    """The caller's devices, locked in id order (no deadlock between two bulk requests); 404 if any is missing."""
    wanted = set(ids)
    devices = list(
        db.execute(
            select(Device)
            .where(Device.tenant_id == principal.tenant_id, Device.id.in_(wanted), Device.visible())
            .order_by(Device.id)
            .with_for_update()
        ).scalars()
    )
    if len(devices) != len(wanted):
        raise ApiError(404, "not_found", "one or more devices were not found")
    return devices


@router.post("/devices/bulk-update")
def bulk_update_devices(
    body: DeviceBulkUpdate,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Group and tag changes on many devices at once (tags are merged, not replaced)."""
    devices = _locked_devices(db, principal, body.device_ids)
    new_tags: dict[uuid.UUID, dict[str, str]] = {}
    for d in devices:
        tags = {**(d.tags or {}), **(body.add_tags or {})}
        for key in body.remove_tags or []:
            tags.pop(key, None)
        if len(tags) > MAX_TAGS:
            raise ApiError(400, "invalid_request", f"{d.hostname} would have more than {MAX_TAGS} tags")
        new_tags[d.id] = tags
    touched: list[Device] = []
    for d in devices:
        changed_here = False
        if body.group is not None and body.group != d.group_name:
            d.group_name = body.group
            changed_here = True
        if new_tags[d.id] != (d.tags or {}):
            d.tags = new_tags[d.id]
            changed_here = True
        if changed_here:
            touched.append(d)
    changed = len(touched)
    if touched:
        # Group and tag targets select policies (first match): compile only after every change is in, so a
        # device never keeps a manifest built from its old tags. Policies are loaded once for the batch.
        db.flush()
        loaded = load_policies(db, principal.tenant_id)
        blocklist = load_blocklist(db, principal.tenant_id)
        cache: ChunkCache = {}
        for d in touched:
            compile_device(db, d, loaded, cache, blocklist)
    audit.record(
        db,
        action="device.bulk_update",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        ip=client_ip(request),
        detail={
            "devices": [str(d.id) for d in devices],
            "updated": changed,
            **body.model_dump(exclude_none=True, exclude={"device_ids"}),
        },
    )
    db.commit()
    return {"updated": changed, "matched": len(devices)}


def _set_state(
    db: Session, principal: Principal, request: Request, device_id: uuid.UUID, new_state: str, allowed_from: set[str]
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id, lock=True)
    if device.state not in allowed_from:
        raise ApiError(409, "invalid_state", f"device is {device.state}")
    # Seat accounting (openedr/seats.py): the transition goes through the installation lock (device lock first, then
    # the installation lock, as everywhere). Unblock does not change occupancy: a blocked device keeps its seat.
    if new_state in seats.OCCUPYING_STATES:  # retiring (revoke) only frees a seat and takes no installation lock
        try:
            decision = seats.check_transition(
                db,
                occupies_before=device.state in seats.OCCUPYING_STATES,
                occupies_after=True,
                path="unblock" if new_state == DeviceState.ACTIVE.value else "block",
            )
        except seats.LockUnavailable as exc:
            raise ApiError(
                503, "enrollment_unavailable", "try again in a moment", headers={"Retry-After": "5"}
            ) from exc
        if decision is not None and decision.refuse:
            raise decision.error()
    device.state = new_state
    device.state_changed_at = utc_now()
    if new_state == DeviceState.REVOKED.value:
        revoke_sessions(db, device.id, "revoked_by_operator")
    audit.record(
        db,
        action=f"device.{new_state}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=client_ip(request),
    )
    db.commit()
    return device_view(
        device,
        detail=True,
        seen=db.get(DevicePresence, device.id),
        fim_expected=device.id in device_health.fim_expected_ids(db, [device.id]),
        feeds_published=device_health.published_feeds(db),
        identity=db.get(DeviceIdentity, device.id),
    )


@router.post("/devices/{device_id}/block")
def block_device(
    device_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _set_state(db, principal, request, device_id, DeviceState.BLOCKED.value, {DeviceState.ACTIVE.value})


@router.post("/devices/{device_id}/unblock")
def unblock_device(
    device_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _set_state(db, principal, request, device_id, DeviceState.ACTIVE.value, {DeviceState.BLOCKED.value})


@router.post("/devices/{device_id}/revoke")
def revoke_device(
    device_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return _set_state(
        db,
        principal,
        request,
        device_id,
        DeviceState.REVOKED.value,
        {DeviceState.ACTIVE.value, DeviceState.BLOCKED.value},
    )


class DeregisterReview(BaseModel):
    reason: str = Field(min_length=4, max_length=500)


def _review_deregister(
    db: Session, principal: Principal, request: Request, device_id: uuid.UUID, body: DeregisterReview, confirm: bool
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id, lock=True)
    if device.deregister_requested_at is None or device.state not in (
        DeviceState.ACTIVE.value,
        DeviceState.BLOCKED.value,
    ):
        raise ApiError(409, "no_deregister_request", "the device has no deregistration request to review")
    requested_at = device.deregister_requested_at
    if confirm:
        deregistration.complete(db, device, utc_now(), "admin", client_ip(request))
    else:
        device.deregister_requested_at = None
    audit.record(
        db,
        action="device.deregister_confirmed" if confirm else "device.deregister_dismissed",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=client_ip(request),
        detail={"reason": body.reason, "requested_at": iso(requested_at)},
    )
    db.commit()
    return device_view(
        device,
        detail=True,
        seen=db.get(DevicePresence, device.id),
        fim_expected=device.id in device_health.fim_expected_ids(db, [device.id]),
        feeds_published=device_health.published_feeds(db),
        identity=db.get(DeviceIdentity, device.id),
    )


@router.post("/devices/{device_id}/deregister/confirm")
def confirm_deregister(
    device_id: uuid.UUID,
    body: DeregisterReview,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """The agent's unproven deregistration was the planned uninstall: close the device (410 ``device_removed`` on
    every agent route, sessions revoked)."""
    return _review_deregister(db, principal, request, device_id, body, True)


@router.post("/devices/{device_id}/deregister/dismiss")
def dismiss_deregister(
    device_id: uuid.UUID,
    body: DeregisterReview,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """It was not planned: the device stays as it was; the request is cleared (a new one raises a new alert)."""
    return _review_deregister(db, principal, request, device_id, body, False)


# ------------------------------------------------------------------------------ identity (agent package D)


class IdentityChange(BaseModel):
    """``rebaseline``: accept the hardware of the last different fingerprint (a hardware swap) and clear the clone
    state. ``reset``: forget the key and the baseline; the next valid proof registers them again (key lost, or
    rotation). Both are audited with the reason."""

    action: Literal["rebaseline", "reset"]
    reason: str = Field(min_length=4, max_length=500)


@router.post("/devices/{device_id}/identity")
def change_identity(
    device_id: uuid.UUID,
    body: IdentityChange,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    device = tenant_device(db, principal, device_id, lock=True)
    ident = db.get(DeviceIdentity, device.id)
    if ident is None:
        raise ApiError(409, "invalid_state", "device has no identity registered")
    now = utc_now()
    before = {"state": ident.state, "public_key": (ident.public_key or "")[:16], "baseline": ident.baseline_fingerprint}
    if body.action == "rebaseline":
        if ident.changed_components is not None:
            ident.baseline_components = device_identity.rebaselined(ident.baseline_components, ident.changed_components)
            ident.baseline_fingerprint = ident.changed_fingerprint
            ident.baseline_set_at = now
            ident.baseline_seen_at = ident.changed_seen_at
    else:
        ident.public_key = None
        ident.key_source = None
        ident.key_registered_at = None
        ident.baseline_components = None
        ident.baseline_fingerprint = None
        ident.baseline_set_at = None
        ident.baseline_seen_at = None
    ident.changed_components = None
    ident.changed_fingerprint = None
    ident.changed_seen_at = None
    ident.last_pop_failure = None
    ident.last_pop_failure_at = None
    if ident.state != device_identity.STATE_OK:
        ident.state = device_identity.STATE_OK
        ident.state_changed_at = now
    audit.record(
        db,
        action=f"device.identity_{body.action}",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="device",
        target_id=str(device.id),
        ip=client_ip(request),
        detail={"reason": body.reason, "before": before},
    )
    db.commit()
    return device_view(
        device,
        detail=True,
        seen=db.get(DevicePresence, device.id),
        fim_expected=device.id in device_health.fim_expected_ids(db, [device.id]),
        feeds_published=device_health.published_feeds(db),
        identity=ident,
    )


# ------------------------------------------------------------------------------ actions


class ActionCreate(BaseModel):
    app_id: str = Field(min_length=1, max_length=32)
    kind: str = Field(min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=4, max_length=500)
    ttl_seconds: int = Field(default=900, ge=60, le=900)
    case_id: uuid.UUID | None = None


def action_view(
    a: Action, events: list[ActionEvent] | None = None, names: dict[str, str] | None = None
) -> dict[str, Any]:
    """``names`` (people.user_names) adds who requested and who approved by name; without it, or for
    someone who is no longer a user of the tenant, the name is null and the id stands alone."""
    names = names or {}
    view: dict[str, Any] = {
        "id": str(a.id),
        "device_id": str(a.device_id),
        "case_id": str(a.case_id) if a.case_id else None,
        "app_id": a.app_id,
        "kind": a.kind,
        "payload": public_payload(a),
        "state": a.state,
        "reason": a.reason,
        "requested_by": str(a.requested_by) if a.requested_by else None,
        "requested_by_name": names.get(str(a.requested_by)),
        "approved_by": str(a.approved_by) if a.approved_by else None,
        "approved_by_name": names.get(str(a.approved_by)),
        "created_at": iso(a.created_at),
        "expires_at": iso(a.expires_at),
        "delivered_at": iso(a.delivered_at),
        "accepted_at": iso(a.accepted_at),
        "completed_at": iso(a.completed_at),
        "delivery_count": a.delivery_count,
        "result": {k: v for k, v in a.result.items() if k not in ("prior_isolation_state", "prior_container_state")},
        "signed": a.envelope is not None,
    }
    if events is not None:
        view["events"] = [
            {"at": iso(e.at), "from": e.from_state, "to": e.to_state, "actor": e.actor, "detail": e.detail}
            for e in events
        ]
    return view


def require_ransomware_alert(db: Session, device: Device, detection_id: int) -> None:
    """A RansomGuard action names a detection this device reported (``ransomware_detected`` alert with that
    ``rg_detection_id``): the console never sends an id the platform has not seen on that host."""
    found = db.execute(
        select(Alert.id).where(
            Alert.tenant_id == device.tenant_id,
            Alert.device_id == device.id,
            Alert.source == "av",
            Alert.external_id == alert_rules.ransom_external_id(detection_id),
        )
    ).first()
    if found is None:
        raise ApiError(404, "detection_not_found", f"no ransomware detection {detection_id} on this device")


@router.post("/devices/{device_id}/actions", status_code=201)
def create_action(
    device_id: uuid.UUID,
    body: ActionCreate,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    payload, min_role, needs_approval = validate_payload(body.app_id, body.kind, body.payload)
    if not principal.has_role(min_role):
        raise ApiError(403, "forbidden", f"{body.app_id}/{body.kind} requires role {min_role}")
    # The catalog marks the sensitive kinds; they wait for a second administrator only when the tenant asks
    # (second_approval.py). Off (the default), the role decides, as for every other action.
    needs_approval = needs_approval and second_approval.required(db, principal.tenant_id)
    case = case_for_action(db, principal, body.case_id, device_id) if body.case_id else None
    device = tenant_device(db, principal, device_id, lock=True)
    if device.state != DeviceState.ACTIVE.value:
        raise ApiError(409, "invalid_state", f"device is {device.state}")
    require_supported(device.os, body.app_id, body.kind, device.status_snapshot.get("capabilities") or {})
    require_platform_payload(
        device.os, body.app_id, body.kind, payload, device.status_snapshot.get("capabilities") or {}
    )
    if body.app_id == "AV" and body.kind in RANSOMWARE_KINDS:
        require_ransomware_alert(db, device, payload["detectionId"])
    if (body.app_id, body.kind) == (container_isolation.APP_ID, container_isolation.KIND):
        container_isolation.require_ready(db, device, payload)
    if (body.app_id, body.kind) == ("ISOLATION", "NetworkBlock"):
        # Só a quem executa a operação com a política ligada (contrato do agente bloqueio-rede.md §2.2); o motivo da
        # ação vai no payload assinado (o agente o guarda com o bloqueio).
        if (why := network_block_ready(device.status_snapshot, payload["op"])) is not None:
            raise ApiError(409, "network_block_unavailable", why)
        if "reason" not in payload and (text := network_block_reason(body.reason)) is not None:
            payload = agent_payload(body.app_id, body.kind, {**payload, "reason": text})
    if (body.app_id, body.kind) in OPERATOR_KINDS:
        # who asked, for the agent's local audit (contract resposta-remota.md §2); never the console's word
        payload = agent_payload(body.app_id, body.kind, {**payload, "operator": terminal.operator_name(principal.user)})
    action = Action(
        tenant_id=principal.tenant_id,
        device_id=device.id,
        case_id=case.id if case else None,
        app_id=body.app_id,
        kind=body.kind,
        payload=payload,
        reason=body.reason,
        requested_by=principal.user.id,
        state=(ActionState.REQUESTED if needs_approval else ActionState.QUEUED).value,
        expires_at=utc_now() + timedelta(seconds=body.ttl_seconds),
    )
    db.add(action)
    db.flush()
    if body.app_id == "CORE" and body.kind in UPLOAD_KINDS:
        # the single-use upload URL is bound to this action (file_transfers.py)
        action.payload = agent_payload(
            body.app_id, body.kind, file_transfers.mint_upload(db, action, payload, principal.user.id)
        )
    if body.app_id == "CORE" and body.kind == "DownloadFile" and "stagedFileId" in payload:
        from openedr.staged_files import mint_download

        action.payload = agent_payload(body.app_id, body.kind, mint_download(db, action, payload, principal.user.id))
    db.add(
        ActionEvent(
            action_id=action.id,
            tenant_id=action.tenant_id,
            from_state=None,
            to_state=action.state,
            actor=principal.actor,
            detail={"reason": body.reason},
        )
    )
    on_created(db, action, device)
    if action.state == ActionState.QUEUED.value:
        notify_signer(db)
    audit.record(
        db,
        action="action.create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="action",
        target_id=str(action.id),
        ip=client_ip(request),
        detail={
            "device": str(device.id),
            "kind": f"{body.app_id}/{body.kind}",
            **(
                {"container": action.result.get("container_key"), "enabled": bool(payload.get("enabled"))}
                if container_isolation.is_container_action(action)
                else {}
            ),
            **(
                {"op": payload["op"], "ips": list(payload["ips"]), "ttl_secs": payload.get("ttlSecs")}
                if (body.app_id, body.kind) == ("ISOLATION", "NetworkBlock")
                else {}
            ),
        },
    )
    if case:
        record_event(
            db,
            principal,
            request,
            case,
            "linked_action",
            {"id": str(action.id), "app_id": action.app_id, "kind": action.kind, "state": action.state},
        )
    db.commit()
    return action_view(action)


# Response actions that can be sent to many devices at once (the device list's bulk menu).
BULK_ACTIONS = {("ISOLATION", "Isolation"), ("AV", "ScanNow"), ("CORE", "UpdateNow")}


class BulkActionCreate(ActionCreate):
    device_ids: list[uuid.UUID] = Field(min_length=1, max_length=BULK_MAX)


@router.post("/devices/bulk-actions", status_code=201)
def create_bulk_actions(
    body: BulkActionCreate,
    request: Request,
    principal: Principal = Depends(require_role("analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.case_id:
        raise ApiError(400, "invalid_request", "case-linked actions require one explicit device")
    """One action per device, in one transaction, with the same validation and roles as a single action.

    Devices that are not active are skipped (reported), not an error for the whole request."""
    if (body.app_id, body.kind) not in BULK_ACTIONS:
        raise ApiError(400, "unsupported_action", f"{body.app_id}/{body.kind} cannot be sent in bulk")
    payload, min_role, needs_approval = validate_payload(body.app_id, body.kind, body.payload)
    if not principal.has_role(min_role):
        raise ApiError(403, "forbidden", f"{body.app_id}/{body.kind} requires role {min_role}")
    needs_approval = needs_approval and second_approval.required(db, principal.tenant_id)
    devices = _locked_devices(db, principal, body.device_ids)
    state = (ActionState.REQUESTED if needs_approval else ActionState.QUEUED).value
    expires = utc_now() + timedelta(seconds=body.ttl_seconds)
    created: list[tuple[Device, Action]] = []
    skipped = []
    for device in devices:
        if device.state != DeviceState.ACTIVE.value:
            skipped.append({"device_id": str(device.id), "reason": f"device is {device.state}"})
            continue
        if not supported_on(device.os, body.app_id, body.kind, device.status_snapshot.get("capabilities") or {}):
            skipped.append({"device_id": str(device.id), "reason": "unsupported_on_windows"})
            continue
        if platform_payload_error(
            device.os, body.app_id, body.kind, payload, device.status_snapshot.get("capabilities") or {}
        ):
            caps = device.status_snapshot.get("capabilities") or {}
            reason = platform_payload_code(device.os, body.app_id, body.kind, payload, caps)
            skipped.append({"device_id": str(device.id), "reason": reason})
            continue
        action = Action(
            tenant_id=principal.tenant_id,
            device_id=device.id,
            app_id=body.app_id,
            kind=body.kind,
            payload=payload,
            reason=body.reason,
            requested_by=principal.user.id,
            state=state,
            expires_at=expires,
        )
        db.add(action)
        created.append((device, action))
    db.flush()
    for device, action in created:
        db.add(
            ActionEvent(
                action_id=action.id,
                tenant_id=action.tenant_id,
                from_state=None,
                to_state=action.state,
                actor=principal.actor,
                detail={"reason": body.reason, "bulk": True},
            )
        )
        on_created(db, action, device)
    if created and state == ActionState.QUEUED.value:
        notify_signer(db)
    audit.record(
        db,
        action="action.bulk_create",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="action",
        ip=client_ip(request),
        detail={
            "kind": f"{body.app_id}/{body.kind}",
            "actions": [[str(d.id), str(a.id)] for d, a in created],
            "skipped": [s["device_id"] for s in skipped],
        },
    )
    db.commit()
    return {"created": [action_view(a) for _, a in created], "skipped": skipped}


@router.get("/actions")
def list_actions(
    device_id: uuid.UUID | None = None,
    state: str | None = None,
    case_id: uuid.UUID | None = None,
    queue: Literal["pending", "failed", "confirmed"] | None = None,
    limit: int = 50,
    offset: int = 0,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limit, offset = page(limit, offset)
    base = (
        select(Action, Device.hostname)
        .join(Device, and_(Device.id == Action.device_id, Device.tenant_id == Action.tenant_id))
        .where(Action.tenant_id == principal.tenant_id, Device.visible())
    )
    if device_id:
        base = base.where(Action.device_id == device_id)
    if case_id:
        base = base.where(Action.case_id == case_id)
    if state:
        base = base.where(Action.state == state)
    states = {
        "pending": ("requested", "queued", "delivered", "accepted"),
        "failed": ("failed", "rejected", "expired", "cancelled"),
        "confirmed": ("succeeded",),
    }
    if queue:
        base = base.where(Action.state.in_(states[queue]))
    total = db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    rows = db.execute(base.order_by(Action.created_at.desc(), Action.id.desc()).limit(limit).offset(offset)).all()
    names = user_names(db, principal.tenant_id, [who for a, _ in rows for who in (a.requested_by, a.approved_by)])
    return {
        "items": [{**action_view(a, names=names), "hostname": host} for a, host in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def _tenant_action(db: Session, principal: Principal, action_id: uuid.UUID) -> Action:
    action = db.execute(
        select(Action).where(Action.id == action_id, Action.tenant_id == principal.tenant_id).with_for_update()
    ).scalar_one_or_none()
    if action is None:
        raise ApiError(404, "not_found", "action not found")
    return action


@router.get("/actions/{action_id}")
def get_action(
    action_id: uuid.UUID, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> dict[str, Any]:
    action = _tenant_action(db, principal, action_id)
    events = (
        db.execute(select(ActionEvent).where(ActionEvent.action_id == action.id).order_by(ActionEvent.id))
        .scalars()
        .all()
    )
    names = user_names(db, principal.tenant_id, [action.requested_by, action.approved_by])
    return action_view(action, list(events), names)


@router.post("/actions/{action_id}/approve")
def approve_action(
    action_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _tenant_action(db, principal, action_id)
    # With the tenant's second approval off, an action still waiting from before is released by any
    # administrator (as a policy version); the signer then signs it without a second operator too.
    if second_approval.required(db, principal.tenant_id):
        require_independent_approver(db, principal.user, action.requested_by, action.created_at)
    if action.state != ActionState.REQUESTED.value:
        raise ApiError(409, "invalid_state", f"action is {action.state}")
    transition(db, action, ActionState.QUEUED, actor=principal.actor)
    action.approved_by = principal.user.id
    action.approved_at = utc_now()
    notify_signer(db)
    audit.record(
        db,
        action="action.approve",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="action",
        target_id=str(action.id),
        ip=client_ip(request),
    )
    db.commit()
    return action_view(action)


@router.post("/actions/{action_id}/cancel")
def cancel_action(
    action_id: uuid.UUID,
    request: Request,
    principal: Principal = Depends(require_role("responder")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = _tenant_action(db, principal, action_id)
    if action.state not in (ActionState.REQUESTED.value, ActionState.QUEUED.value):
        raise ApiError(409, "invalid_state", "only actions that have not reached the agent can be cancelled")
    transition(db, action, ActionState.CANCELLED, actor=principal.actor)
    audit.record(
        db,
        action="action.cancel",
        actor_type="user",
        actor_id=str(principal.user.id),
        tenant_id=principal.tenant_id,
        target_type="action",
        target_id=str(action.id),
        ip=client_ip(request),
    )
    db.commit()
    return action_view(action)
