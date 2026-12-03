"""Who may download agent packages from the gateway (``GET /pkg/...``; security review 11/2026).

The agent's updater (crates 15 and Windows 14) calls the catalog and the package routes without a credential:
integrity comes from the Ed25519 signatures, not from the transport. The packages are the closed vendor payload and
the MSI, though, so they are not for strangers who merely reach a customer's gateway. ``OPENEDR_PKG_ACCESS``:

* ``strict`` (default): a package is served only to

  1. a request carrying an agent session bearer of an enrolled, active device of an enabled tenant, or
  2. a request carrying an unexpired, unused install grant of a link that was not revoked (the installer), or
  3. a request whose source address is the one an enrolled, active device of an enabled tenant was last seen from
     within ``OPENEDR_PKG_KNOWN_HOST_DAYS`` (the updater sends no credential: this is what recognizes it).

* ``open``: the legacy behavior, anyone (an operator's rollback).

The GPL source offer (``/pkg/gpl/...``) stays public: it is owed to anyone who received the binaries. The catalogs
stay anonymous (they are signed and name only hashes the updater already knows how to ask for).

A refusal is always the same 404 as an unknown package (no oracle for the existence of a package). Refusals are
audited and rate-limited per source address: past ``OPENEDR_PKG_DENIED_PER_MINUTE`` the address gets 429 and the audit
trail records one ``pkg.rate_limited`` event per minute instead of one per request.

The source address is a /64 for IPv6. Behind a NAT every host shares one address: a stranger on the same egress as
an enrolled host is recognized as that host (a soft control, which is why a bearer or a grant is checked first).
"""

import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv6Address, ip_address, ip_network

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from openedr.credentials import hash_credential
from openedr.gateway.identity import bearer_from_header
from openedr.models import Device, DeviceSession, DeviceState, InstallGrant, InstallLink, Tenant
from openedr.settings import get_settings
from openedr.timeutil import to_utc, utc_now

logger = logging.getLogger("openedr.gateway.pkg_access")

#: Audited refusals the whole gateway process records per minute, whatever the sources (the audit chain of the
#: platform is a single lock: an anonymous flood must not queue on it).
GLOBAL_AUDIT_PER_MINUTE = 300
WINDOW_S = 60.0
MAX_TRACKED_SOURCES = 20_000


def source_key(ip: str | None) -> str | None:
    """The address as the ``device.last_ip`` column stores it: IPv4 as is, IPv6 as its /64 network."""
    if not ip:
        return None
    try:
        addr = ip_address(ip.strip())
    except ValueError:
        return None
    if isinstance(addr, IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ip_network(f"{addr}/64", strict=False).network_address) + "/64"
    return str(addr)


def trusted_source(ip: str | None) -> str | None:
    """:func:`source_key` of an address that can stand for a device, else None. Never an address of the edge: inside
    ``trusted_proxies`` or ``pkg_edge_networks``, loopback, link-local or unspecified. If the proxy list does not
    cover nginx, every request resolves to nginx's address; such an address vouches for nobody and is never
    recorded as a device's (fail closed: the known-host path is simply off, bearers and grants still work)."""
    key = source_key(ip)
    if key is None:
        return None
    addr = ip_address(key.split("/")[0])
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return None
    s = get_settings()
    for cidr in (*s.trusted_proxies, *s.pkg_edge_networks):
        if addr in ip_network(cidr, strict=False):
            return None
    return key


_warned_forwarding = False


def warn_untrusted_forwarding(peer: str | None, forwarded_for: str | None) -> None:
    """One WARNING per process when a request carries X-Forwarded-For from a peer outside ``trusted_proxies``: the
    proxy is probably not listed, so client addresses cannot be told apart (the known-host check stays closed)."""
    global _warned_forwarding
    if _warned_forwarding or not forwarded_for or not peer:
        return
    try:
        addr = ip_address(peer)
        trusted = any(addr in ip_network(c, strict=False) for c in get_settings().trusted_proxies)
    except ValueError:
        return
    if not trusted:
        _warned_forwarding = True
        logger.warning(
            "X-Forwarded-For from %s, which is not in OPENEDR_TRUSTED_PROXIES: client addresses are the proxy's; "
            "/pkg known-host matching is disabled until the proxy is listed",
            peer,
        )


@dataclass(frozen=True)
class Verdict:
    """What a refused request costs its source: ``audit`` = record it, ``limited`` = answer 429."""

    audit: bool
    limited: bool
    rate_event: bool = False  # the first request over the limit in this window: one ``pkg.rate_limited`` event


class DenialLimiter:
    """Sliding window of refusals per source (in memory, per gateway process; nginx rate-limits ``/pkg/`` too)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}
        self._global: deque[float] = deque()

    def hit(self, key: str, limit: int, now: float | None = None) -> Verdict:
        t = time.monotonic() if now is None else now
        with self._lock:
            if len(self._hits) > MAX_TRACKED_SOURCES:
                self._hits = {k: q for k, q in self._hits.items() if q and q[-1] > t - WINDOW_S}
                if len(self._hits) > MAX_TRACKED_SOURCES:  # still full of live sources: forget the oldest half
                    for k in list(self._hits)[: len(self._hits) // 2]:
                        del self._hits[k]
            queue = self._hits.setdefault(key, deque())
            while queue and queue[0] <= t - WINDOW_S:
                queue.popleft()
            queue.append(t)
            while self._global and self._global[0] <= t - WINDOW_S:
                self._global.popleft()
            if len(queue) > limit:
                return Verdict(audit=False, limited=True, rate_event=len(queue) == limit + 1)
            if len(self._global) >= GLOBAL_AUDIT_PER_MINUTE:
                return Verdict(audit=False, limited=False)
            self._global.append(t)
            return Verdict(audit=True, limited=False)

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()
            self._global.clear()


DENIALS = DenialLimiter()


def _device_of_bearer(db: Session, bearer: str) -> bool:
    now = utc_now()
    row = db.execute(
        select(DeviceSession.expires_at, DeviceSession.revoked_at, Device.state, Tenant.disabled_at)
        .join(Device, Device.id == DeviceSession.device_id)
        .join(Tenant, Tenant.id == Device.tenant_id)
        .where(DeviceSession.token_hash == hash_credential(bearer))
    ).first()
    if row is None:
        return False
    expires_at, revoked_at, state, disabled_at = row
    ok = revoked_at is None and to_utc(expires_at) > now and state == DeviceState.ACTIVE.value and disabled_at is None
    if ok:
        # A package fetched with the bearer is a use of the session: the lost-answer retry of ``POST /enroll`` (gateway/
        # enroll_retry.py) must not take an identity that is already running. At most once a minute per session.
        db.execute(
            update(DeviceSession)
            .where(
                DeviceSession.token_hash == hash_credential(bearer),
                (DeviceSession.last_used_at.is_(None)) | (DeviceSession.last_used_at < now - timedelta(seconds=60)),
            )
            .values(last_used_at=now)
        )
        db.commit()
    return ok


def _grant_of_bearer(db: Session, bearer: str) -> bool:
    now = utc_now()
    row = db.execute(
        select(
            InstallGrant.expires_at,
            InstallGrant.used_at,
            InstallLink.revoked_at,
            InstallLink.expires_at,
            Tenant.disabled_at,
        )
        .join(InstallLink, InstallLink.id == InstallGrant.link_id)
        .join(Tenant, Tenant.id == InstallGrant.tenant_id)
        .where(InstallGrant.token_hash == hash_credential(bearer))
    ).first()
    if row is None:
        return False
    grant_expires, used_at, link_revoked, link_expires, disabled_at = row
    return (
        used_at is None
        and to_utc(grant_expires) > now
        and link_revoked is None
        and to_utc(link_expires) > now
        and disabled_at is None
    )


def _known_host(db: Session, ip: str | None) -> bool:
    key = trusted_source(ip)
    if key is None:
        return False
    cutoff = utc_now() - timedelta(days=get_settings().pkg_known_host_days)
    return (
        db.execute(
            select(Device.id)
            .join(Tenant, Tenant.id == Device.tenant_id)
            .where(
                Device.last_ip == key,
                Device.state == DeviceState.ACTIVE.value,
                Device.last_seen_at >= cutoff,
                Tenant.disabled_at.is_(None),
                Tenant.purged_at.is_(None),
            )
            .limit(1)
        ).first()
        is not None
    )


def authorize(db: Session, authorization: str | None, ip: str | None) -> str | None:
    """Why this request may read a package (``device``, ``grant``, ``known_host``, ``open``), None to refuse it."""
    if get_settings().pkg_access == "open":
        return "open"
    bearer = bearer_from_header(authorization)
    if bearer is not None:
        if _device_of_bearer(db, bearer):
            return "device"
        if _grant_of_bearer(db, bearer):
            return "grant"
    if _known_host(db, ip):
        return "known_host"
    return None
